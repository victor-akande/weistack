package elb

import (
	"context"
	"errors"
	"net/http"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Tag condition keys (#178). ELB registers the lookups of its tagged
// resources (loadbalancers and listeners), and routes whose actions
// supply g:RequestTag or g:TagKeys, or g:ResourceTag for a resource or
// parent not named in the path, check in their handler (Rule H): after
// decoding the body and applying count limits, before validating fields
// and before any side effect.

// Tag sources of ELB's tagged resources: the URN's service and type,
// lower case.
var (
	tagSourceLoadBalancer = authz.TagSource{Service: "elb", Type: "loadbalancer"}
	tagSourceListener     = authz.TagSource{Service: "elb", Type: "listener"}
)

// TagLookups implements authz.TagLookuper for ELB's tagged resources
// (loadbalancer and listener). Each resolves the resource from the URN
// alone and only reads.
func (s *Service) TagLookups() map[authz.TagSource]authz.TagLookup {
	return map[authz.TagSource]authz.TagLookup{
		tagSourceLoadBalancer: func(ctx context.Context, u authz.URN) ([]authz.Tag, bool, error) {
			if u.Path == "" {
				return nil, false, nil
			}
			lb, err := s.loadBalancers(urnTenant(u)).Get(ctx, u.Path)
			return foundTags(lb.Tags, err)
		},
		tagSourceListener: func(ctx context.Context, u authz.URN) ([]authz.Tag, bool, error) {
			if u.Path == "" {
				return nil, false, nil
			}
			lsn, err := s.listeners(urnTenant(u)).Get(ctx, u.Path)
			return foundTags(lsn.Tags, err)
		},
	}
}

// urnTenant is the tenant a lookup's URN names: its region, and the
// project the gate resolved for the URN's account there.
func urnTenant(u authz.URN) Tenant {
	return Tenant{Region: u.Region, ProjectID: u.ProjectID}
}

// foundTags maps a store read to a lookup's result: not found is
// (nil, false, nil); any other error refuses the request.
func foundTags(tags []tag, err error) ([]authz.Tag, bool, error) {
	if errors.Is(err, store.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return toAuthzTags(tags), true, nil
}

func toAuthzTags(tags []tag) []authz.Tag {
	if len(tags) == 0 {
		return nil
	}
	out := make([]authz.Tag, len(tags))
	for i, t := range tags {
		out[i] = authz.Tag{Key: t.Key, Value: t.Value}
	}
	return out
}

// createRequestTags presents tags a create stores.
func createRequestTags(tags []tag) []authz.RequestTag {
	if len(tags) == 0 {
		return nil
	}
	out := make([]authz.RequestTag, 0, len(tags))
	for _, t := range tags {
		out = append(out, authz.RequestTag{Key: t.Key, Value: t.Value, HasValue: true})
	}
	return out
}

// parentResource reads a parent under Rule H: its stored tags, or
// missing when it does not exist or its ID is empty.
func parentResource[T any](ctx context.Context, col store.Collection[T], typ, id string, valid bool, tags func(T) []tag) (authz.Resource, error) {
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

// checkLoadBalancerCreate authorizes elb:loadbalancers:create: the new
// loadbalancer and the body's tags (within the count limit).
func checkLoadBalancerCreate(r *http.Request, opt *createLoadBalancerOptionWire) error {
	var rt []authz.RequestTag
	if opt != nil && len(opt.Tags) <= maxTags {
		rt = createRequestTags(opt.Tags)
	}
	return authz.CheckRequest(r, "elb:loadbalancers:create", authz.Request{
		Resources: []authz.Resource{{Type: "loadbalancer", Path: "*"}},
		Tags:      rt,
	})
}

// checkListenerCreate authorizes elb:listeners:create: the parent
// loadbalancer the body names, the new listener, and the body's tags.
func (s *Service) checkListenerCreate(r *http.Request, t Tenant, opt *createListenerOption) error {
	var res []authz.Resource
	var tags []authz.RequestTag
	if opt != nil {
		parent, err := parentResource(r.Context(), s.loadBalancers(t), "loadbalancer", opt.LoadBalancerID, opt.LoadBalancerID != "",
			func(lb loadBalancer) []tag { return lb.Tags })
		if err != nil {
			return err
		}
		res = append(res, parent)
		if len(opt.Tags) <= maxTags {
			tags = createRequestTags(opt.Tags)
		}
	}
	res = append(res, authz.Resource{Type: "listener", Path: "*"})
	return authz.CheckRequest(r, "elb:listeners:create", authz.Request{Resources: res, Tags: tags})
}

// checkPoolCreate authorizes elb:pools:create: the parent listener
// and/or loadbalancer (resolving the listener's loadbalancer when only
// listener_id is given) and the new pool.
func (s *Service) checkPoolCreate(r *http.Request, t Tenant, opt *createPoolOptionReq) error {
	var res []authz.Resource
	if opt != nil {
		listenerID := poolDerefString(opt.ListenerID)
		lbID := poolDerefString(opt.LoadBalancerID)
		if listenerID != "" {
			lsn, err := s.listeners(t).Get(r.Context(), listenerID)
			switch {
			case errors.Is(err, store.ErrNotFound):
				res = append(res, authz.Resource{Type: "listener", Path: listenerID, Missing: true})
			case err != nil:
				return err
			default:
				res = append(res, authz.Resource{Type: "listener", Path: listenerID, Tags: toAuthzTags(lsn.Tags), HasTags: true})
				if lbID == "" {
					lbID = lsn.LoadBalancerID
				}
			}
		}
		if lbID != "" {
			lbRes, err := parentResource(r.Context(), s.loadBalancers(t), "loadbalancer", lbID, true,
				func(lb loadBalancer) []tag { return lb.Tags })
			if err != nil {
				return err
			}
			res = append(res, lbRes)
		}
	}
	res = append(res, authz.Resource{Type: "pool", Path: "*"})
	return authz.CheckRequest(r, "elb:pools:create", authz.Request{Resources: res})
}

// checkL7PolicyCreate authorizes elb:l7policies:create: the parent
// listener the body names and the new L7 policy.
func (s *Service) checkL7PolicyCreate(r *http.Request, t Tenant, opt *l7CreatePolicyOptionReq) error {
	var res []authz.Resource
	if opt != nil {
		parent, err := parentResource(r.Context(), s.listeners(t), "listener", opt.ListenerID, opt.ListenerID != "",
			func(lsn listener) []tag { return lsn.Tags })
		if err != nil {
			return err
		}
		res = append(res, parent)
	}
	res = append(res, authz.Resource{Type: "l7policy", Path: "*"})
	return authz.CheckRequest(r, "elb:l7policies:create", authz.Request{Resources: res})
}

// checkL7PolicyUpdate authorizes elb:l7policies:update: the policy's
// stored parent listener (or missing when the policy or listener does
// not exist) and the policy in the path.
func (s *Service) checkL7PolicyUpdate(r *http.Request, t Tenant, id string) error {
	var res []authz.Resource
	pol, err := s.l7Policies(t).Get(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		res = append(res, authz.Resource{Type: "listener", Path: "*", Missing: true})
	case err != nil:
		return err
	default:
		parent, err := parentResource(r.Context(), s.listeners(t), "listener", pol.ListenerID, pol.ListenerID != "",
			func(lsn listener) []tag { return lsn.Tags })
		if err != nil {
			return err
		}
		res = append(res, parent)
	}
	res = append(res, authz.Resource{Type: "l7policy", Path: id})
	return authz.CheckRequest(r, "elb:l7policies:update", authz.Request{Resources: res})
}
