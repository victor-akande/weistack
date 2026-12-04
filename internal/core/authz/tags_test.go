package authz

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/identity"
)

// Tag condition keys at the gate (#178). Each case names the design
// review finding it guards, where there is one.

// tagWorld is a gate whose principal holds doc, with lookups that
// count their calls.
type tagWorld struct {
	t     *testing.T
	doc   string
	tags  map[string][]Tag // by URN
	err   error
	calls []URN
	gate  *Gate
}

func newTagWorld(t *testing.T, doc string) *tagWorld {
	w := &tagWorld{t: t, doc: doc, tags: map[string][]Tag{}}
	lookup := func(_ context.Context, u URN) ([]Tag, bool, error) {
		w.calls = append(w.calls, u)
		if w.err != nil {
			return nil, false, w.err
		}
		urn := u.Service + ":" + u.Region + ":" + u.Account + ":" + u.Type + ":" + u.Path
		tags, ok := w.tags[urn]
		return tags, ok, nil
	}
	w.gate = NewGate(GateOptions{
		Principal: identity.Principal{UserID: "u1", UserName: "alice", AccountID: "acct"},
		Account:   "acct", Provider: &fakeProvider{grants: Grants{Sources: mustPolicy(t, doc)}}, Now: time.Now(),
		ResourceTags: map[TagSource]TagLookup{
			{"vpc", "vpc"}: lookup, {"vpc", "subnet"}: lookup, {"vpc", "publicip"}: lookup, {"kms", "keyid"}: lookup,
		},
	})
	return w
}

// do runs one checking handler as service svc and returns the status.
func (w *tagWorld) do(svc string, check func(r *http.Request) error) int {
	h := chi.NewRouter()
	h.Use(Service(ServiceOptions{Name: svc, Style: apierr.StyleFlat}))
	h.With(Defer()).Post("/v1/{project_id}/x", func(rw http.ResponseWriter, r *http.Request) {
		if err := check(r); err != nil {
			apierr.Write(rw, r, apierr.StyleFlat, err)
			return
		}
		rw.WriteHeader(http.StatusOK)
	})
	return serve(h, w.gate, http.MethodPost, "/v1/proj/x").Code
}

const allowTeamX = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:*:*","eip:*:*","obs:*:*","kms:*:*"],"Resource":["*"],
	"Condition":{"StringEquals":{"g:ResourceTag/team":["x"]}}}]}`

func TestGateLooksUpParentTags(t *testing.T) {
	t.Parallel()
	w := newTagWorld(t, allowTeamX)
	w.tags["vpc:ap-southeast-1:acct:vpc:v1"] = []Tag{{"team", "x"}}
	w.tags["vpc:ap-southeast-1:acct:vpc:v2"] = []Tag{{"Team", "y"}}
	create := func(vpc string) func(*http.Request) error {
		return func(r *http.Request) error {
			return CheckRequest(r, "vpc:subnets:create", Request{Resources: []Resource{{Type: "vpc", Path: vpc}, {Type: "subnet", Path: "*"}}})
		}
	}
	if c := w.do("vpc", create("v1")); c != http.StatusOK {
		t.Errorf("subnet in a team=x VPC = %d", c)
	}
	if c := w.do("vpc", create("v2")); c != http.StatusForbidden {
		t.Errorf("subnet in a Team=y VPC = %d", c)
	}
	if c := w.do("vpc", create("gone")); c != http.StatusForbidden {
		t.Errorf("subnet in a missing VPC = %d (R3-3: not found is absent, so 403)", c)
	}
	// The new subnet ("*") is never looked up.
	for _, u := range w.calls {
		if u.Type == "subnet" {
			t.Errorf("looked up the new subnet: %+v", u)
		}
	}
	if !slices.Equal(w.gate.Checked(), []string{"vpc:subnets:create", "vpc:subnets:create", "vpc:subnets:create"}) {
		t.Errorf("lookups changed Checked(): %v", w.gate.Checked())
	}
}

// R2-1: EIP's routes declare vpc, so its URNs are vpc:…:publicip and
// its lookup is found by the URN, not by the action's eip: prefix.
func TestGateEIPUnderVPCURNs(t *testing.T) {
	t.Parallel()
	w := newTagWorld(t, allowTeamX)
	w.tags["vpc:ap-southeast-1:acct:publicip:e1"] = []Tag{{"team", "x"}}
	w.tags["vpc:ap-southeast-1:acct:publicip:e2"] = []Tag{{"team", "y"}}
	get := func(id string) func(*http.Request) error {
		return func(r *http.Request) error {
			return Check(r, "eip:publicIps:get", Resource{Type: "publicip", Path: id})
		}
	}
	if c := w.do("vpc", get("e1")); c != http.StatusOK {
		t.Errorf("R2-1: team=x EIP = %d", c)
	}
	if c := w.do("vpc", get("e2")); c != http.StatusForbidden {
		t.Errorf("R2-1: team=y EIP = %d", c)
	}
}

// R1-2: a dependency check finds the KMS key from its URN although its
// scope has no project.
func TestGateDependencyLooksUpByURN(t *testing.T) {
	t.Parallel()
	w := newTagWorld(t, `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["obs:*:*","kms:*:*"]},
		{"Effect":"Deny","Action":["kms:cmk:createDataKey"],"Condition":{"StringEquals":{"g:ResourceTag/class":["secret"]}}}]}`)
	key := "kms:ap-southeast-1:acct:KeyId:k1"
	w.tags["kms:ap-southeast-1:acct:KeyId:k1"] = []Tag{{"class", "secret"}}
	c := w.do("obs", func(r *http.Request) error {
		return CheckDependency(r, "kms", "kms:cmk:createDataKey", Resource{URN: key})
	})
	if c != http.StatusForbidden {
		t.Errorf("R1-2: Deny on the key's tag through OBS = %d", c)
	}
	if len(w.calls) != 1 || w.calls[0].Path != "k1" || w.calls[0].Account != "acct" {
		t.Errorf("lookups = %+v", w.calls)
	}
}

// C-2: a resource of another account is refused, never looked up.
func TestGateRefusesAnotherAccountsResource(t *testing.T) {
	t.Parallel()
	w := newTagWorld(t, allowTeamX)
	c := w.do("obs", func(r *http.Request) error {
		return CheckDependency(r, "kms", "kms:cmk:createDataKey", Resource{URN: "kms:ap-southeast-1:other:KeyId:k1"})
	})
	if c != http.StatusForbidden || len(w.calls) != 0 {
		t.Errorf("C-2: another account's key = %d, lookups %v", c, w.calls)
	}
}

// Review 2 #7: a lookup error refuses; it never reads as untagged.
func TestGateLookupErrorRefuses(t *testing.T) {
	t.Parallel()
	w := newTagWorld(t, `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:*:*"]},
		{"Effect":"Deny","Action":["vpc:vpcs:delete"],"Condition":{"StringEquals":{"g:ResourceTag/keep":["true"]}}}]}`)
	w.err = errors.New("store down")
	c := w.do("vpc", func(r *http.Request) error { return Check(r, "vpc:vpcs:delete", Resource{Type: "vpc", Path: "v1"}) })
	if c != http.StatusInternalServerError {
		t.Errorf("lookup error = %d", c)
	}
}

// R2-17: lookups per check are bounded.
func TestGateBoundsLookups(t *testing.T) {
	t.Parallel()
	w := newTagWorld(t, allowTeamX)
	res := make([]Resource, MaxTagLookups+1)
	for i := range res {
		res[i] = Resource{Type: "vpc", Path: "v" + strconv.Itoa(i)}
	}
	c := w.do("vpc", func(r *http.Request) error { return Check(r, "vpc:vpcs:delete", res...) })
	if c != http.StatusForbidden || len(w.calls) != MaxTagLookups {
		t.Errorf("R2-17: %d resources = %d after %d lookups", len(res), c, len(w.calls))
	}
}

// R3-5: tags the handler read under its lock are used as given; the gate
// does not call back into the locked service.
func TestGateUsesHandlerTags(t *testing.T) {
	t.Parallel()
	w := newTagWorld(t, allowTeamX)
	c := w.do("vpc", func(r *http.Request) error {
		return CheckRequest(r, "vpc:vpcs:deleteTags", Request{
			Resources: []Resource{{Type: "vpc", Path: "v1", Tags: []Tag{{"team", "x"}}, HasTags: true}},
			Tags:      []RequestTag{{Key: "team", Value: "x", HasValue: true}},
		})
	})
	if c != http.StatusOK || len(w.calls) != 0 {
		t.Errorf("handler tags = %d, lookups %v", c, w.calls)
	}
}

// Request tags: g:RequestTag only for keys with values, g:TagKeys for all,
// and only for actions that list them.
func TestGateRequestTags(t *testing.T) {
	t.Parallel()
	w := newTagWorld(t, `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:*:*"],
		"Condition":{"StringEquals":{"g:RequestTag/team":["x"]},"ForAllValues:StringEquals":{"g:TagKeys":["team"]}}}]}`)
	tags := func(ts ...RequestTag) func(*http.Request) error {
		return func(r *http.Request) error {
			return CheckRequest(r, "vpc:vpcs:create", Request{Resources: []Resource{{Type: "vpc", Path: "*"}}, Tags: ts})
		}
	}
	if c := w.do("vpc", tags(RequestTag{Key: "team", Value: "x", HasValue: true})); c != http.StatusOK {
		t.Errorf("team=x = %d", c)
	}
	if c := w.do("vpc", tags(RequestTag{Key: "team", Value: "x", HasValue: true}, RequestTag{Key: "env", Value: "p", HasValue: true})); c != http.StatusForbidden {
		t.Errorf("an extra key = %d", c)
	}
	if c := w.do("vpc", tags(RequestTag{Key: "TEAM", Value: "x", HasValue: true}, RequestTag{Key: "team", Value: "y", HasValue: true})); c != http.StatusForbidden {
		t.Errorf("Q5: TEAM=x and team=y = %d", c)
	}
	if c := w.do("vpc", tags()); c != http.StatusForbidden {
		t.Errorf("no tags = %d (the key is absent)", c)
	}
}
