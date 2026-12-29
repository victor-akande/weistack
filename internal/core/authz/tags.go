package authz

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/policy"
)

// Tag condition keys (#178). A 5.0 policy may name g:ResourceTag/<key>,
// g:RequestTag/<key> and g:TagKeys. The gate supplies them only for the
// actions whose table lists them (actions.TagKeysOf), and only when a
// policy the principal holds refers to them:
//
//   - g:ResourceTag comes from the resource's own service, through the
//     lookup registered for the URN's service and type, or from the
//     handler, which passes the tags it read under its lock
//     (Resource.HasTags).
//   - g:RequestTag and g:TagKeys come from the handler, through
//     CheckRequest: every tag the request stores, adds or removes.

// Tag is a resource tag.
type Tag struct{ Key, Value string }

// URN is a resource name split into its parts:
// service:region:account:type:path. ProjectID is not part of the name:
// the gate resolves it, for lookups, as the project the account uses in
// the region, so that a lookup needs nothing from the request's scope
// (a dependency check's scope has no project).
type URN struct {
	Service, Region, Account, Type, Path string
	ProjectID                            string
}

// ParseURN splits a resource name; ok is false if it has fewer than five
// parts. The path may itself contain colons.
func ParseURN(s string) (URN, bool) {
	p := strings.SplitN(s, ":", 5)
	if len(p) != 5 {
		return URN{}, false
	}
	return URN{Service: p[0], Region: p[1], Account: p[2], Type: p[3], Path: p[4]}, true
}

// TagSource names a kind of resource by its URN's service and type,
// lower case: {vpc, subnet}; EIP's addresses are {vpc, publicip}.
type TagSource struct{ Service, Type string }

// SourceOf returns the tag source of a URN.
func SourceOf(u URN) TagSource {
	return TagSource{Service: strings.ToLower(u.Service), Type: strings.ToLower(u.Type)}
}

// TagLookup returns the tags of the resource a URN names, and whether it
// exists. It resolves the resource from the URN alone (region, account
// and path), not from the request's scope, so that a dependency check,
// whose scope has no project, finds it. It must have no side effects,
// take no lock but its own service's read lock, and never authorize. An
// error refuses the request.
type TagLookup func(ctx context.Context, u URN) (tags []Tag, found bool, err error)

// TagLookuper is implemented by services that hold tagged resources.
// A service hosting another (VPC hosts EIP) includes its guest's.
type TagLookuper interface {
	TagLookups() map[TagSource]TagLookup
}

// MaxTagLookups bounds the resources whose tags one check looks up: the
// largest batch any service accepts (ECS's batch actions, OBS's batch
// delete). A check that would need more is refused.
const MaxTagLookups = 1000

// RequestTag is a tag the request makes the service store, add or
// remove, as it will be stored. A delete presents the stored value; an
// overwrite presents both the stored value and the new one.
type RequestTag struct {
	Key, Value string
	// HasValue is false for a delete by key of a key not stored.
	HasValue bool
}

// Request is what a handler checks under Rule H: the resources it acts
// on (the new resource as "*", the parents the body or the store names,
// the path's), and the tags it passes.
type Request struct {
	Resources []Resource
	// Tags are the request's tags; nil or empty: it passes none.
	Tags []RequestTag
	// Keys are the request's service condition keys, such as
	// rms:TrackerBucketName, by name; a key the request does not supply
	// is left out.
	Keys map[string][]string
}

// CheckRequest is Check for routes whose actions supply g:RequestTag or
// g:TagKeys, or g:ResourceTag for a resource the path does not name: the
// handler decodes the body, resolves the resources under its lock, and
// checks before validating fields and before any side effect.
func CheckRequest(r *http.Request, name string, req Request) error {
	a := actions.MustLookup(name)
	if GateFrom(r.Context()) == nil {
		notChecked(r, a.Name)
		return nil
	}
	return checkIn(r, a, req.Resources, nil, req.Tags, req.Keys)
}

// needsTagKeys reports which tag keys the sources refer to.
func needsTagKeys(sources ...[]policy.Source) (resource, request bool) {
	for _, ss := range sources {
		for _, s := range ss {
			res, req := s.Policy.NeedsTagKeys()
			resource = resource || res
			request = request || req
		}
	}
	return resource, request
}

// requestTagKeys returns the g:RequestTag and g:TagKeys keys of tags, as
// far as the action supplies them. Keys are matched without regard to
// case, so env and ENV give g:requesttag/env two values: ambiguous.
func requestTagKeys(tk actions.TagKeys, tags []RequestTag, keys map[string][]string) {
	if len(tags) == 0 {
		return
	}
	var names []string
	seen := map[string]bool{}
	for _, t := range tags {
		if tk.RequestTag && t.HasValue {
			k := policy.RequestTagPrefix + strings.ToLower(t.Key)
			if !contains(keys[k], t.Value) {
				keys[k] = append(keys[k], t.Value)
			}
		}
		if !seen[t.Key] {
			seen[t.Key] = true
			names = append(names, t.Key)
		}
	}
	if tk.Keys {
		keys[policy.TagKeysKey] = names
	}
}

func contains(vs []string, v string) bool {
	for _, x := range vs {
		if x == v {
			return true
		}
	}
	return false
}

// resourceTagKeys returns a resource's g:ResourceTag keys. Two stored
// keys that differ only in case give one key two values: ambiguous.
func resourceTagKeys(tags []Tag) map[string][]string {
	if len(tags) == 0 {
		return nil
	}
	out := make(map[string][]string, len(tags))
	for _, t := range tags {
		k := policy.ResourceTagPrefix + strings.ToLower(t.Key)
		if !contains(out[k], t.Value) {
			out[k] = append(out[k], t.Value)
		}
	}
	return out
}

type lookupResult struct {
	tags  []Tag
	found bool
}

// resourceTags fills req's per-resource keys for the action: tags of the
// listed types, and the resources of other types out of play when the
// action lists some type and the request presents one of it. scope is
// the request's: a resource in its region is looked up in its project
// (the path's), whether the gate or the handler named it; a resource in
// another region, or any resource when the scope has no project (a
// dependency check), is looked up in the project the account uses in its
// region. It returns an error that refuses the request.
func (g *Gate) resourceTags(ctx context.Context, o *ServiceOptions, a actions.Action, tk actions.TagKeys, res []Resource, urns []string, scope Scope, req *policy.Request) error {
	if len(tk.ResourceTag) == 0 {
		// The action supplies no g:ResourceTag: the key is absent for
		// every resource (R3-1).
		return nil
	}
	// Out of play needs a resource of a listed type beside it: when the
	// request presents none (an optional parent left out), the keys are
	// absent instead, so a tag-conditioned Allow fails (R5-8).
	anyListed := false
	for i, x := range res {
		if u, ok := ParseURN(urns[i]); ok && len(x.URIs) == 0 && tk.Lists(u.Type) {
			anyListed = true
			break
		}
	}
	// The cache lives for one check only, so a check that runs again
	// inside a store update sees the version it then reads (R5-4).
	cache := map[string]lookupResult{}
	lookups := 0
	for i, x := range res {
		if len(x.URIs) > 0 {
			continue
		}
		u, ok := ParseURN(urns[i])
		if !ok {
			continue
		}
		if !tk.Lists(u.Type) {
			if !anyListed {
				continue
			}
			if req.OutOfPlay == nil {
				req.OutOfPlay = map[string]bool{}
			}
			req.OutOfPlay[urns[i]] = true
			continue
		}
		var tags []Tag
		switch {
		case x.Missing:
			// A stored parent that does not exist: absent (R3-3).
		case x.HasTags:
			tags = x.Tags
		case strings.ContainsAny(u.Path, "*?") || u.Path == "":
			// A resource being created has no tags yet.
		default:
			if u.Account != "" && g.account != "" && u.Account != g.account {
				// Only a grant lets one account use another's resource, and
				// its check brings the tags (Granted): refuse rather than
				// look in the wrong place (C-2).
				return g.deny(ctx, o, a, urns, audit.ByRefusal, "the resource belongs to another account")
			}
			if u.Account == "" {
				u.Account = g.account
			}
			switch {
			case scope.ProjectID != "" && u.Region == scope.Region:
				// The handler acts in the path's project, which need not
				// be the account's own one in the region, and so do the
				// parents it names in that region (R5-1).
				u.ProjectID = scope.ProjectID
			case g.projectOf != nil && u.Region != "":
				u.ProjectID = g.projectOf(u.Account, u.Region)
			}
			lookups++
			if lookups > MaxTagLookups {
				return g.deny(ctx, o, a, urns, audit.ByRefusal, "too many resources to authorize at once")
			}
			lr, err := g.lookupTags(ctx, cache, u)
			if err != nil {
				return apierr.Internal(fmt.Errorf("authz: tags of %s: %w", urns[i], err))
			}
			if lr.found {
				tags = lr.tags
			}
		}
		if k := resourceTagKeys(tags); k != nil {
			if req.ResourceKeys == nil {
				req.ResourceKeys = map[string]map[string][]string{}
			}
			req.ResourceKeys[urns[i]] = k
		}
	}
	return nil
}

// lookupTags runs the lookup registered for u's source, once per
// resource and project for the check. A source with no lookup has no
// tags in WeiStack.
func (g *Gate) lookupTags(ctx context.Context, cache map[string]lookupResult, u URN) (lookupResult, error) {
	key := strings.Join([]string{u.Service, u.Region, u.Account, u.ProjectID, u.Type, u.Path}, ":")
	if lr, ok := cache[key]; ok {
		return lr, nil
	}
	f := g.tagLookups[SourceOf(u)]
	if f == nil {
		return lookupResult{}, nil
	}
	tags, found, err := f(ctx, u)
	if err != nil {
		return lookupResult{}, err
	}
	lr := lookupResult{tags: tags, found: found}
	cache[key] = lr
	return lr, nil
}
