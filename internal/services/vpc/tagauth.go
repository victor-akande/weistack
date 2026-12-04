package vpc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Tag condition keys (#178). VPC registers the lookups of its tagged
// resources, and the routes whose actions supply g:RequestTag or
// g:TagKeys, or g:ResourceTag for a parent the body names, check in
// their handler (Rule H): after decoding the body and applying count
// limits, before validating fields and before any side effect. A tag
// write checks inside the store's compare-and-swap update, on the
// version it writes.

// handlerChecks is authz.Defer for a route whose one action its handler
// checks under Rule H. Without a gate it also records the action, as
// authz.Action would, so the operations catalogue (and the MCP server's
// "allowed") still names the route's action: the catalogue is built by
// running each route's middleware with no gate. The handler's own check
// records the same action again, which the event keeps once.
func handlerChecks(name string) func(http.Handler) http.Handler {
	a := actions.MustLookup(name)
	deferred := authz.Defer()
	return func(next http.Handler) http.Handler {
		inner := deferred(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !authz.Enforced(r) {
				reqctx.From(r.Context()).AddAction(a.Name)
			}
			inner.ServeHTTP(w, r)
		})
	}
}

// Tag sources of VPC's own resources: the URN's service and type,
// lower case.
var (
	tagSourceVPC      = authz.TagSource{Service: "vpc", Type: "vpc"}
	tagSourceSubnet   = authz.TagSource{Service: "vpc", Type: "subnet"}
	tagSourceSecGroup = authz.TagSource{Service: "vpc", Type: "securitygroup"}
)

// TagLookups implements authz.TagLookuper: VPCs, subnets and security
// groups, and the resources of every extension that has tagged
// resources (EIP, NAT and ELB share VPC's endpoint and URNs). Each
// resolves the resource from the URN alone and only reads. Two lookups
// for one source are a programming error: it panics at start-up.
func (s *Service) TagLookups() map[authz.TagSource]authz.TagLookup {
	out := map[authz.TagSource]authz.TagLookup{
		tagSourceVPC: func(ctx context.Context, u authz.URN) ([]authz.Tag, bool, error) {
			if !isUUID(u.Path) {
				return nil, false, nil
			}
			v, err := s.vpcs(urnTenant(u)).Get(ctx, u.Path)
			return foundTags(v.Tags, err)
		},
		tagSourceSubnet: func(ctx context.Context, u authz.URN) ([]authz.Tag, bool, error) {
			if !isUUID(u.Path) {
				return nil, false, nil
			}
			rec, err := s.subnets(urnTenant(u)).Get(ctx, u.Path)
			return foundTags(rec.Tags, err)
		},
		tagSourceSecGroup: func(ctx context.Context, u authz.URN) ([]authz.Tag, bool, error) {
			if u.Path == "" {
				return nil, false, nil
			}
			g, err := s.secGroups(urnTenant(u)).Get(ctx, u.Path)
			return foundTags(g.Tags, err)
		},
	}
	for _, ext := range s.exts {
		tl, ok := ext.(authz.TagLookuper)
		if !ok {
			continue
		}
		for src, f := range tl.TagLookups() {
			if _, dup := out[src]; dup {
				panic(fmt.Sprintf("vpc: tag source %v registered twice (by an extension %T)", src, ext))
			}
			out[src] = f
		}
	}
	return out
}

// urnTenant is the tenant a lookup's URN names: its region, and the
// project the gate resolved for the URN's account there.
func urnTenant(u authz.URN) Tenant {
	return Tenant{Region: u.Region, ProjectID: u.ProjectID}
}

// foundTags maps a store read to a lookup's result: not found is
// (nil, false, nil); any other error refuses the request.
func foundTags(tags []Tag, err error) ([]authz.Tag, bool, error) {
	if errors.Is(err, store.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return toAuthzTags(tags), true, nil
}

func toAuthzTags(tags []Tag) []authz.Tag {
	if len(tags) == 0 {
		return nil
	}
	out := make([]authz.Tag, len(tags))
	for i, t := range tags {
		out[i] = authz.Tag{Key: t.Key, Value: t.Value}
	}
	return out
}

// storedValue returns the value stored under key, matched exactly as
// upsertTags and deleteTags match.
func storedValue(stored []Tag, key string) (string, bool) {
	for _, t := range stored {
		if t.Key == key {
			return t.Value, true
		}
	}
	return "", false
}

// createRequestTags presents tags a create stores.
func createRequestTags(tags []Tag) []authz.RequestTag {
	out := make([]authz.RequestTag, 0, len(tags))
	for _, t := range tags {
		out = append(out, authz.RequestTag{Key: t.Key, Value: t.Value, HasValue: true})
	}
	return out
}

// upsertRequestTags presents tags an upsert writes over stored: each new
// value, and the stored value it replaces when that differs (R3-2).
func upsertRequestTags(stored, add []Tag) []authz.RequestTag {
	out := make([]authz.RequestTag, 0, 2*len(add))
	for _, t := range add {
		out = append(out, authz.RequestTag{Key: t.Key, Value: t.Value, HasValue: true})
		if v, ok := storedValue(stored, t.Key); ok && v != t.Value {
			out = append(out, authz.RequestTag{Key: t.Key, Value: v, HasValue: true})
		}
	}
	return out
}

// deleteRequestTags presents the keys a delete removes, with the value
// stored, whatever value the request sent (Q7); a key not stored is
// presented by key only.
func deleteRequestTags(stored []Tag, keys []string) []authz.RequestTag {
	out := make([]authz.RequestTag, 0, len(keys))
	for _, k := range keys {
		if v, ok := storedValue(stored, k); ok {
			out = append(out, authz.RequestTag{Key: k, Value: v, HasValue: true})
		} else {
			out = append(out, authz.RequestTag{Key: k})
		}
	}
	return out
}

// v1CreateRequestTags presents the v1 "key*value" tags of a create body,
// as parseCreateTags will store them. Over limit, the count is refused
// before anything is checked: it presents none.
func v1CreateRequestTags(raw *[]string, limit int) []authz.RequestTag {
	if raw == nil || len(*raw) > limit {
		return nil
	}
	out := make([]authz.RequestTag, 0, len(*raw))
	for _, entry := range *raw {
		k, v, _ := strings.Cut(entry, "*")
		out = append(out, authz.RequestTag{Key: k, Value: v, HasValue: true})
	}
	return out
}

// tagWrite authorizes and applies a tag write on the resource id of fam
// (Rule H). The check runs inside the store's update, with the tags of
// the version being written, so a concurrent write makes it run again
// on the new version (R3-5). reqTags presents the request's tags against
// the stored ones; validate checks the request's fields, after the
// check; apply computes the new tags. When the resource does not exist,
// or its ID is malformed, it is checked as missing (R3-3): a denial
// hides the 404 or 400.
func (s *Service) tagWrite(r *http.Request, fam tagFamily, t Tenant, id, action string,
	reqTags func(stored []Tag) []authz.RequestTag, validate func() error, apply func(cur []Tag) ([]Tag, error)) error {
	checked := false
	err := fam.mutate(r.Context(), t, id, func(cur []Tag) ([]Tag, error) {
		checked = true
		if err := authz.CheckRequest(r, action, authz.Request{
			Resources: []authz.Resource{{Type: fam.resourceType, Path: id, Tags: toAuthzTags(cur), HasTags: true}},
			Tags:      reqTags(cur),
		}); err != nil {
			return nil, err
		}
		if err := validate(); err != nil {
			return nil, err
		}
		return apply(cur)
	})
	if checked {
		return err
	}
	if denied := authz.CheckRequest(r, action, authz.Request{
		Resources: []authz.Resource{{Type: fam.resourceType, Path: id, Missing: true}},
		Tags:      reqTags(nil),
	}); denied != nil {
		return denied
	}
	if verr := validate(); verr != nil {
		return verr
	}
	return err
}

// checkPathOnly checks action on the path's resource with no request
// tags, for a body that cannot be decoded or that a count limit refuses.
func checkPathOnly(r *http.Request, fam tagFamily, id, action string) error {
	return authz.CheckRequest(r, action, authz.Request{Resources: []authz.Resource{{Type: fam.resourceType, Path: id}}})
}

// parentResource reads a create's parent under Rule H: its stored tags,
// or missing when it does not exist or its ID is malformed.
func parentResource[T any](ctx context.Context, col store.Collection[T], typ, id string, valid bool, tags func(T) []Tag) (authz.Resource, error) {
	if !valid {
		return authz.Resource{Type: typ, Path: id, Missing: true}, nil
	}
	v, err := col.Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return authz.Resource{Type: typ, Path: id, Missing: true}, nil
	}
	if err != nil {
		return authz.Resource{}, err
	}
	return authz.Resource{Type: typ, Path: id, Tags: toAuthzTags(tags(v)), HasTags: true}, nil
}

// checkSubnetCreate authorizes vpc:subnets:create: the parent VPC the
// body names, the new subnet, and the body's tags.
func (s *Service) checkSubnetCreate(r *http.Request, t Tenant, opt *CreateSubnetOption) error {
	var res []authz.Resource
	var tags []authz.RequestTag
	if opt != nil {
		parent, err := parentResource(r.Context(), s.vpcs(t), "vpc", opt.VPCID, isUUID(opt.VPCID), func(v VPC) []Tag { return v.Tags })
		if err != nil {
			return err
		}
		res = append(res, parent)
		tags = v1CreateRequestTags(opt.Tags, maxTagsPerSubnet)
	}
	res = append(res, authz.Resource{Type: "subnet", Path: "*"})
	return authz.CheckRequest(r, "vpc:subnets:create", authz.Request{Resources: res, Tags: tags})
}

// checkRuleCreate authorizes vpc:securityGroupRules:create: the parent
// security group the body names and the new rule.
func (s *Service) checkRuleCreate(r *http.Request, t Tenant, groupID string, named bool) error {
	var res []authz.Resource
	if named {
		parent, err := parentResource(r.Context(), s.secGroups(t), "securityGroup", groupID, groupID != "",
			func(g SecurityGroup) []Tag { return g.Tags })
		if err != nil {
			return err
		}
		res = append(res, parent)
	}
	res = append(res, authz.Resource{Type: "securityGroupRule", Path: "*"})
	return authz.CheckRequest(r, "vpc:securityGroupRules:create", authz.Request{Resources: res})
}

// checkGroupCreate authorizes vpc:securityGroups:create: the new group
// and the body's tags (the v3 API's; the v1 API takes none).
func checkGroupCreate(r *http.Request, tags *[]Tag) error {
	var rt []authz.RequestTag
	if tags != nil && len(*tags) <= maxTags {
		rt = createRequestTags(*tags)
	}
	return authz.CheckRequest(r, "vpc:securityGroups:create", authz.Request{
		Resources: []authz.Resource{{Type: "securityGroup", Path: "*"}},
		Tags:      rt,
	})
}
