package nat

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Tag condition keys (#178). NAT registers the lookups of its tagged
// resources, and the routes whose actions supply g:RequestTag or
// g:TagKeys, or g:ResourceTag for a parent not named in the URL path,
// check in their handler (Rule H): after decoding the body and applying
// count limits, before validating fields and before any side effect.

var (
	tagSourceGateway          = authz.TagSource{Service: "nat", Type: "gateway"}
	tagSourcePrivateGateway   = authz.TagSource{Service: "nat", Type: "privategateway"}
	tagSourceTransitSubnet    = authz.TagSource{Service: "nat", Type: "transitsubnet"}
	tagSourcePrivateTransitIP = authz.TagSource{Service: "nat", Type: "privatetransitip"}
)

// TagLookups implements authz.TagLookuper for NAT's tagged resources.
// Registered on *Service (not on VPCExtension) so server.addTagLookups
// does not register any TagSource twice.
func (s *Service) TagLookups() map[authz.TagSource]authz.TagLookup {
	return map[authz.TagSource]authz.TagLookup{
		tagSourceGateway: func(ctx context.Context, u authz.URN) ([]authz.Tag, bool, error) {
			if u.Path == "" {
				return nil, false, nil
			}
			g, err := s.gateways(urnTenant(u)).Get(ctx, u.Path)
			return foundTags(g.Tags, err)
		},
		tagSourcePrivateGateway: func(ctx context.Context, u authz.URN) ([]authz.Tag, bool, error) {
			if u.Path == "" {
				return nil, false, nil
			}
			g, err := s.privateGateways(urnTenant(u)).Get(ctx, u.Path)
			return foundTags(g.Tags, err)
		},
		tagSourceTransitSubnet: func(ctx context.Context, u authz.URN) ([]authz.Tag, bool, error) {
			if u.Path == "" {
				return nil, false, nil
			}
			ts, err := s.transitSubnets(urnTenant(u)).Get(ctx, u.Path)
			return foundTags(ts.Tags, err)
		},
		tagSourcePrivateTransitIP: func(ctx context.Context, u authz.URN) ([]authz.Tag, bool, error) {
			if u.Path == "" {
				return nil, false, nil
			}
			ti, err := s.transitIPs(urnTenant(u)).Get(ctx, u.Path)
			return foundTags(ti.Tags, err)
		},
	}
}

func urnTenant(u authz.URN) Tenant {
	return Tenant{Region: u.Region, ProjectID: u.ProjectID}
}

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

func storedTagValue(stored []tag, key string) (string, bool) {
	for _, t := range stored {
		if t.Key == key {
			return t.Value, true
		}
	}
	return "", false
}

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

func v1CreateRequestTags(raw []string) []authz.RequestTag {
	if len(raw) == 0 {
		return nil
	}
	out := make([]authz.RequestTag, 0, len(raw))
	for _, s := range raw {
		k, v, _ := strings.Cut(s, "*")
		out = append(out, authz.RequestTag{Key: k, Value: v, HasValue: true})
	}
	return out
}

func upsertRequestTags(stored, add []tag) []authz.RequestTag {
	out := make([]authz.RequestTag, 0, 2*len(add))
	for _, t := range add {
		out = append(out, authz.RequestTag{Key: t.Key, Value: t.Value, HasValue: true})
		if v, ok := storedTagValue(stored, t.Key); ok && v != t.Value {
			out = append(out, authz.RequestTag{Key: t.Key, Value: v, HasValue: true})
		}
	}
	return out
}

func deleteRequestTags(stored []tag, keys []string) []authz.RequestTag {
	out := make([]authz.RequestTag, 0, len(keys))
	for _, k := range keys {
		if v, ok := storedTagValue(stored, k); ok {
			out = append(out, authz.RequestTag{Key: k, Value: v, HasValue: true})
		} else {
			out = append(out, authz.RequestTag{Key: k})
		}
	}
	return out
}

func checkTagPathOnly(r *http.Request, resType, id, action string) error {
	return authz.CheckRequest(r, action, authz.Request{
		Resources: []authz.Resource{{Type: resType, Path: id}},
	})
}

// checkNatCreate authorizes creating a resource of resType with tags, in
// the VPC and subnets the body names.
func checkNatCreate(r *http.Request, action, resType string, tags []authz.RequestTag, parents ...authz.Resource) error {
	return authz.CheckRequest(r, action, authz.Request{
		Resources: append(parents, authz.Resource{Type: resType, Path: "*"}),
		Tags:      tags,
	})
}

// vpcResource is the VPC's resource of the given type ("vpc" or
// "subnet") in the caller's account; without an ID, every one of them.
func vpcResource(r *http.Request, region, typ, id string) authz.Resource {
	account := ""
	if id := auth.FromContext(r.Context()); id.Known {
		account = id.Principal.AccountID
	}
	return authz.Resource{URN: strings.Join([]string{"vpc", region, account, typ, cmp.Or(id, "*")}, ":")}
}

func parentResource[T any](ctx context.Context, col store.Collection[T], typ, id string, tags func(T) []tag) (authz.Resource, error) {
	if id == "" {
		return authz.Resource{Type: typ, Path: "*", Missing: true}, nil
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

func missingResource(typ string) authz.Resource {
	return authz.Resource{Type: typ, Path: "*", Missing: true}
}

// checkPublicRuleOnGateway authorizes a public SNAT/DNAT rule operation
// against its gateway parent(s) and rule resource.
func (s *Service) checkPublicRuleOnGateway(r *http.Request, t Tenant, action, ruleType, ruleID string, gwIDs []string) error {
	res := make([]authz.Resource, 0, len(gwIDs)+1)
	seen := make(map[string]bool, len(gwIDs))
	for _, gwID := range gwIDs {
		if gwID != "" && seen[gwID] {
			continue
		}
		if gwID != "" {
			seen[gwID] = true
		}
		gwRes, err := parentResource(r.Context(), s.gateways(t), "gateway", gwID, func(g gateway) []tag { return g.Tags })
		if err != nil {
			return err
		}
		res = append(res, gwRes)
	}
	res = append(res, authz.Resource{Type: ruleType, Path: ruleID})
	return authz.CheckRequest(r, action, authz.Request{Resources: res})
}

func (s *Service) lookupPublicSnatGatewayID(ctx context.Context, t Tenant, id string) ([]string, error) {
	if id == "" {
		return []string{""}, nil
	}
	rule, err := s.snatRules(t).Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return []string{""}, nil
	}
	if err != nil {
		return nil, err
	}
	return []string{rule.GatewayID}, nil
}

func (s *Service) lookupPublicDnatGatewayID(ctx context.Context, t Tenant, id string) ([]string, error) {
	if id == "" {
		return []string{""}, nil
	}
	rule, err := s.dnatRules(t).Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return []string{""}, nil
	}
	if err != nil {
		return nil, err
	}
	return []string{rule.GatewayID}, nil
}

// checkPrivateRule authorizes a private SNAT/DNAT rule operation against
// its privateGateway parent, optional privateTransitIp parents, and rule resource.
func (s *Service) checkPrivateRule(r *http.Request, t Tenant, action, ruleType, ruleID, gwID string, hasGW bool, tipIDs []string, includeMissingTIP bool) error {
	var res []authz.Resource
	if hasGW {
		gwRes, err := parentResource(r.Context(), s.privateGateways(t), "privateGateway", gwID, func(g privateGateway) []tag { return g.Tags })
		if err != nil {
			return err
		}
		res = append(res, gwRes)
	}
	if len(tipIDs) > 0 {
		seen := make(map[string]bool, len(tipIDs))
		for _, tipID := range tipIDs {
			if tipID != "" && seen[tipID] {
				continue
			}
			if tipID != "" {
				seen[tipID] = true
			}
			tipRes, err := parentResource(r.Context(), s.transitIPs(t), "privateTransitIp", tipID, func(ti transitIP) []tag { return ti.Tags })
			if err != nil {
				return err
			}
			res = append(res, tipRes)
		}
	} else if includeMissingTIP {
		res = append(res, missingResource("privateTransitIp"))
	}
	res = append(res, authz.Resource{Type: ruleType, Path: ruleID})
	return authz.CheckRequest(r, action, authz.Request{Resources: res})
}

func uniqueNonEmpty(vals []string) []string {
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		if v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}
