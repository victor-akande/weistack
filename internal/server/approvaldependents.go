package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// taken is what a call destroys, releases or attaches besides its own
// target.
type taken struct {
	// actions would do the same to those resources by themselves.
	actions []string
	// inBody limits this to a request whose JSON body has one of these
	// names. Every version of the API counts: one that is forgotten is a
	// way round a rule.
	inBody []string
	// orWhen meets inBody too, for what a name in the body cannot say. It
	// must answer true when it cannot tell.
	orWhen func(approval.Request) bool
	// when is another condition; nil means none. It must answer true when
	// it cannot tell.
	when func(approval.Request, approval.Target) bool
}

// dependents lists what else a target's action destroys, releases,
// attaches or uses. whole says that the request's body was read to its
// end: otherwise it may name anything.
//
// An action's lister is asked first. For one without, takesAlong gives the
// actions alone. They have no URN: a rule then matches them whatever
// resources it is limited to, and pinTargets refuses them. The same is
// said for a lister that has no whole body to read.
func (s *Server) dependents(whole bool) func(context.Context, approval.Request, approval.Target) ([]approval.Target, error) {
	return func(ctx context.Context, r approval.Request, t approval.Target) ([]approval.Target, error) {
		if s.listers[t.Action] == nil {
			return unlisted(takesAlong, whole, r, t), nil
		}
		if !whole {
			return unlisted(alsoHolds, whole, r, t), nil
		}
		w := approval.Where{AccountID: s.accountOf(ctx), Region: reqctx.From(ctx).Region, ProjectID: chi.URLParamFromCtx(ctx, "project_id")}
		out, err := approval.Dependents(w, s.listers)(ctx, r, t)
		if err == nil && len(out) == 0 {
			var gone bool
			if gone, err = s.gone(ctx, t); gone {
				return nil, nil // the service says so better
			}
			if err == nil {
				err = apierr.Internal(fmt.Errorf("approval: the lister of %s gave nothing, and did not say that nothing goes along", t.Action))
			}
			err = &approval.UnlistedError{Err: err}
		}
		if err != nil {
			s.log.ErrorContext(ctx, "listing what goes with a call", "action", t.Action, "error", err)
			if un := (*approval.UnlistedError)(nil); errors.As(err, &un) {
				// Its row has all that it may give, as another action is
				// an error below. A lister that mixed up its targets could
				// mean anything, and its error refuses the call.
				un.Actions = alsoHolds[t.Action].actions
			}
			return nil, err
		}
		for _, d := range out {
			if d.Action != "" && !slices.Contains(alsoHolds[t.Action].actions, d.Action) {
				return nil, apierr.Internal(fmt.Errorf("approval: the lister of %s gave %s, which its row in holds does not have", t.Action, d.Action))
			}
		}
		return out, nil
	}
}

// gone reports whether t is sure not to exist, so that there is nothing to
// list. It is false for something that the call makes, and when nobody can
// tell.
func (s *Server) gone(ctx context.Context, t approval.Target) (bool, error) {
	snap, err := s.inventory.Collect(ctx)
	if err != nil {
		return false, apierr.Internal(err)
	}
	// Only whether it is there matters, and not whether it is pinned.
	_, _, err = pinTarget(ctx, snap, s.accountOf(ctx), &t, !policy.NamesNone(t.URN), false)
	return errors.Is(err, approval.ErrMissing), nil
}

// unlisted gives the actions that table has for t.
func unlisted(table map[string]taken, whole bool, r approval.Request, t approval.Target) []approval.Target {
	along, ok := table[t.Action]
	if !ok || whole && !along.applies(r, t) {
		return nil
	}
	out := make([]approval.Target, len(along.actions))
	for i, a := range along.actions {
		out[i] = approval.Target{Action: a, Of: t.URN}
	}
	return out
}

// forced reports whether a delete's path goes on after the resource's ID,
// as ELB's /force-elb, /force and /delete-cascade do. The ordinary deletes
// refuse while something is left.
func forced(r approval.Request, t approval.Target) bool {
	path, err := url.PathUnescape(r.Path)
	id := t.URN[strings.LastIndex(t.URN, ":")+1:]
	return err != nil || id == "" || !strings.HasSuffix(strings.TrimRight(path, "/"), "/"+id)
}

func (k taken) applies(r approval.Request, t approval.Target) bool {
	return (k.inBody == nil || bodyNames(r.Body, k.inBody) || k.orWhen != nil && k.orWhen(r)) && (k.when == nil || k.when(r, t))
}

// v3EIP is the path of an EIP in v3, below its service's name if any.
var v3EIP = regexp.MustCompile(`/v3/[^/]+/eip/publicips/[^/]+/?$`)

// setsNothing reports whether an update of an EIP names no port and still
// lets go of the one it has: v1 takes a body that sets neither alias nor
// ip_version for that. The body is decoded as the service does it, so that
// a null or a name given twice has the same meaning here.
func setsNothing(r approval.Request) bool {
	if v3EIP.MatchString(r.Path) {
		return false
	}
	var b struct {
		PublicIP struct {
			Alias     *string `json:"alias"`
			IPVersion *int    `json:"ip_version"`
		} `json:"publicip"`
	}
	return json.Unmarshal(r.Body, &b) != nil || b.PublicIP.Alias == nil && b.PublicIP.IPVersion == nil
}

// setsDefault reports whether a new version of a policy becomes the one
// that applies.
func setsDefault(r approval.Request, _ approval.Target) bool {
	var b struct {
		SetAsDefault *bool `json:"set_as_default"`
	}
	return json.Unmarshal(r.Body, &b) != nil || b.SetAsDefault != nil && *b.SetAsDefault
}

// bodyNames reports whether a JSON body has one of these names. It looks
// at every string, in any case, as encoding/json does for names.
func bodyNames(body []byte, names []string) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	for {
		tok, err := dec.Token()
		if err != nil {
			return !errors.Is(err, io.EOF)
		}
		s, ok := tok.(string)
		if ok && slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(s, n) }) {
			return true
		}
	}
}
