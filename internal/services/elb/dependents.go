package elb

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/services/eip"
)

// The actions that ELB's listers and Confirm calls know.
const (
	actionCreateLB        = "elb:loadbalancers:create"
	actionDeleteLB        = "elb:loadbalancers:delete"
	actionDeleteListener  = "elb:listeners:delete"
	actionDeletePool      = "elb:pools:delete"
	actionDeleteMember    = "elb:members:delete"
	actionDeleteMonitor   = "elb:healthmonitors:delete"
	actionDeleteL7Policy  = "elb:l7policies:delete"
	actionUpdateL7Policy  = "elb:l7policies:update"
	actionDeleteL7Rule    = "elb:l7rules:delete"
	actionAttachEIP       = "eip:publicIps:associateInstance"
	actionInsertBandwidth = "eip:bandwidths:insertPublicIps"
)

// ApprovalListers implements approval.DependentLister.
func (s *Service) ApprovalListers() map[string]approval.Lister {
	return map[string]approval.Lister{
		actionCreateLB:       s.listCreateLoadBalancer,
		actionDeleteLB:       s.listDeleteLoadBalancer,
		actionDeleteListener: s.listDeleteListener,
		actionDeletePool:     s.listDeletePool,
		actionDeleteL7Policy: s.listDeleteL7Policy,
		actionUpdateL7Policy: s.listUpdateL7Policy,
	}
}

func tenantOf(w approval.Where) Tenant { return Tenant{Region: w.Region, ProjectID: w.ProjectID} }

func loadBalancerURN(region, account, id string) string {
	return authz.BuildURN(serviceOptions, region, account, "loadbalancer", id)
}

// reads decodes a body as the handler does. The handler refuses one that
// it cannot read.
func reads(body []byte, dst any) bool {
	return json.NewDecoder(bytes.NewReader(body)).Decode(dst) == nil
}

// unread stands for a body that is not what the handler reads: it makes
// the call one that cannot be approved.
func unread(of string, actions ...string) []approval.Target {
	out := make([]approval.Target, len(actions))
	for i, a := range actions {
		out[i] = approval.Target{Action: a, Of: of}
	}
	return out
}

// forcedPath reports whether a delete path goes on after the resource's ID,
// as /force-elb, /force and /delete-cascade do.
func forcedPath(rawPath, id string) bool {
	path, err := url.PathUnescape(rawPath)
	return err != nil || id == "" || !strings.HasSuffix(strings.TrimRight(path, "/"), "/"+id)
}

// l7RuleName says all that a rule matches, as in PATH STARTS_WITH /api. The
// inventory does not hold L7 rules, so this is what a person sees of one, and
// a change of any part needs a new approval. A key or value that could be
// read as two is quoted.
func l7RuleName(r l7Rule) string {
	conditions := r.Conditions
	if len(conditions) == 0 {
		conditions = []ruleCondition{{Key: r.Key, Value: r.Value}}
	}
	parts := make([]string, 0, len(conditions))
	for _, c := range conditions {
		part := quotedIfUnclear(c.Value)
		if c.Key != "" {
			part = quotedIfUnclear(c.Key) + "=" + part
		}
		parts = append(parts, part)
	}
	return strings.Join([]string{r.Type, r.CompareType, strings.Join(parts, ", ")}, " ")
}

func quotedIfUnclear(s string) string {
	if s == "" || strings.ContainsAny(s, " ,=\"\\") {
		return strconv.Quote(s)
	}
	return s
}

func createLBPublicIPRefs(opt *createLoadBalancerOptionWire) (bindEIPID, wholeBWID string) {
	if len(opt.PublicIPIDs) > 0 {
		bindEIPID = opt.PublicIPIDs[0]
	}
	if opt.PublicIP != nil && opt.PublicIP.Bandwidth != nil {
		bw := opt.PublicIP.Bandwidth
		if bw.ID != nil && *bw.ID != "" && (bw.ShareType == nil || *bw.ShareType == "" || *bw.ShareType == eip.ShareTypeWhole) {
			wholeBWID = *bw.ID
		}
	}
	return bindEIPID, wholeBWID
}

func createLBEntries(w approval.Where, bindEIPID, wholeBWID, of string) []approval.Target {
	var out []approval.Target
	if bindEIPID != "" {
		out = append(out, approval.Target{
			Action: actionAttachEIP,
			URN:    eip.PublicIPURN(w.Region, w.AccountID, bindEIPID),
			Of:     of,
			Effect: approval.EffectAttached,
		})
	}
	if wholeBWID != "" {
		out = append(out, approval.Target{
			Action: actionInsertBandwidth,
			URN:    eip.BandwidthURN(w.Region, w.AccountID, wholeBWID),
			Of:     of,
			Effect: approval.EffectUses,
		})
	}
	return out
}

func listenerEntries(w approval.Where, lsns []listener, of string) []approval.Target {
	out := make([]approval.Target, 0, len(lsns))
	for _, l := range lsns {
		out = append(out, approval.Target{
			Action: actionDeleteListener,
			URN:    ListenerURN(w.Region, w.AccountID, l.ID),
			Of:     of,
			Effect: approval.EffectDeleted,
		})
	}
	return out
}

func l7PolicyEntries(w approval.Where, policies []l7Policy, of string) []approval.Target {
	out := make([]approval.Target, 0, len(policies))
	for _, p := range policies {
		out = append(out, approval.Target{
			Action: actionDeleteL7Policy,
			URN:    L7PolicyURN(w.Region, w.AccountID, p.ID),
			Of:     of,
			Effect: approval.EffectDeleted,
		})
	}
	return out
}

func l7RuleEntries(w approval.Where, rules []l7Rule, of string) []approval.Target {
	out := make([]approval.Target, 0, len(rules))
	for _, r := range rules {
		out = append(out, approval.Target{
			Action:  actionDeleteL7Rule,
			URN:     L7RuleURN(w.Region, w.AccountID, r.PolicyID, r.ID),
			Of:      of,
			Effect:  approval.EffectDeleted,
			ID:      r.ID,
			Name:    l7RuleName(r),
			Created: r.CreatedAt,
		})
	}
	return out
}

func poolEntries(w approval.Where, pls []pool, of string) []approval.Target {
	out := make([]approval.Target, 0, len(pls))
	for _, p := range pls {
		out = append(out, approval.Target{
			Action: actionDeletePool,
			URN:    PoolURN(w.Region, w.AccountID, p.ID),
			Of:     of,
			Effect: approval.EffectDeleted,
		})
	}
	return out
}

func memberEntries(w approval.Where, mems []member, of string) []approval.Target {
	out := make([]approval.Target, 0, len(mems))
	for _, m := range mems {
		out = append(out, approval.Target{
			Action: actionDeleteMember,
			URN:    MemberURN(w.Region, w.AccountID, m.PoolID, m.ID),
			Of:     of,
			Effect: approval.EffectDeleted,
		})
	}
	return out
}

func healthMonitorEntries(w approval.Where, hms []healthMonitor, of string) []approval.Target {
	out := make([]approval.Target, 0, len(hms))
	for _, hm := range hms {
		out = append(out, approval.Target{
			Action: actionDeleteMonitor,
			URN:    HealthMonitorURN(w.Region, w.AccountID, hm.ID),
			Of:     of,
			Effect: approval.EffectDeleted,
		})
	}
	return out
}

// lbCascade holds every record that a forced load balancer delete removes.
type lbCascade struct {
	listeners []listener
	policies  []l7Policy
	rules     []l7Rule
	pools     []pool
	members   []member
	monitors  []healthMonitor
}

func (c lbCascade) entries(w approval.Where, of string) []approval.Target {
	out := make([]approval.Target, 0, len(c.listeners)+len(c.policies)+len(c.rules)+len(c.pools)+len(c.members)+len(c.monitors))
	out = append(out, listenerEntries(w, c.listeners, of)...)
	out = append(out, l7PolicyEntries(w, c.policies, of)...)
	out = append(out, l7RuleEntries(w, c.rules, of)...)
	out = append(out, poolEntries(w, c.pools, of)...)
	out = append(out, memberEntries(w, c.members, of)...)
	out = append(out, healthMonitorEntries(w, c.monitors, of)...)
	return out
}

// loadBalancerCascade lists every resource that a forced delete of lbID
// removes. A policy redirects only to listeners of its own load balancer, so
// those on its listeners are all. It takes no lock, as listers must not.
func (s *Service) loadBalancerCascade(ctx context.Context, t Tenant, lbID string) (lbCascade, error) {
	var c lbCascade
	lsns, err := s.listeners(t).List(ctx, func(l listener) bool {
		return l.LoadBalancerID == lbID
	})
	if err != nil {
		return lbCascade{}, err
	}
	c.listeners = lsns
	if len(lsns) > 0 {
		lsnSet := make(map[string]struct{}, len(lsns))
		for _, l := range lsns {
			lsnSet[l.ID] = struct{}{}
		}
		policies, err := s.l7Policies(t).List(ctx, func(p l7Policy) bool {
			_, ok := lsnSet[p.ListenerID]
			return ok
		})
		if err != nil {
			return lbCascade{}, err
		}
		c.policies = policies
		if len(policies) > 0 {
			polSet := make(map[string]struct{}, len(policies))
			for _, pol := range policies {
				polSet[pol.ID] = struct{}{}
			}
			rules, err := s.l7Rules(t).List(ctx, func(r l7Rule) bool {
				_, ok := polSet[r.PolicyID]
				return ok
			})
			if err != nil {
				return lbCascade{}, err
			}
			c.rules = rules
		}
	}

	pls, err := s.pools(t).List(ctx, func(p pool) bool {
		return p.LoadBalancerID == lbID
	})
	if err != nil {
		return lbCascade{}, err
	}
	c.pools = pls
	if len(pls) > 0 {
		poolSet := make(map[string]struct{}, len(pls))
		for _, p := range pls {
			poolSet[p.ID] = struct{}{}
		}
		mems, err := s.members(t).List(ctx, func(m member) bool {
			_, ok := poolSet[m.PoolID]
			return ok
		})
		if err != nil {
			return lbCascade{}, err
		}
		c.members = mems
		hms, err := s.healthMonitors(t).List(ctx, func(hm healthMonitor) bool {
			_, ok := poolSet[hm.PoolID]
			return ok
		})
		if err != nil {
			return lbCascade{}, err
		}
		for _, p := range pls {
			if p.HealthMonitorID == "" || slices.ContainsFunc(hms, func(hm healthMonitor) bool { return hm.ID == p.HealthMonitorID }) {
				continue
			}
			hm, err := s.healthMonitors(t).Get(ctx, p.HealthMonitorID)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				return lbCascade{}, err
			}
			hms = append(hms, hm)
		}
		c.monitors = hms
	}
	return c, nil
}

// listenerCascade holds every record that a forced listener delete removes.
type listenerCascade struct {
	policies []l7Policy
	rules    []l7Rule
}

func (c listenerCascade) entries(w approval.Where, of string) []approval.Target {
	out := make([]approval.Target, 0, len(c.policies)+len(c.rules))
	out = append(out, l7PolicyEntries(w, c.policies, of)...)
	out = append(out, l7RuleEntries(w, c.rules, of)...)
	return out
}

// listenerCascadeOf lists the L7 policies on or redirecting to listenerID,
// and their rules. It takes no lock, as listers must not.
func (s *Service) listenerCascadeOf(ctx context.Context, t Tenant, listenerID string) (listenerCascade, error) {
	policies, err := s.l7Policies(t).List(ctx, func(p l7Policy) bool {
		return p.ListenerID == listenerID || p.RedirectListenerID == listenerID
	})
	if err != nil {
		return listenerCascade{}, err
	}
	var rules []l7Rule
	if len(policies) > 0 {
		polSet := make(map[string]struct{}, len(policies))
		for _, p := range policies {
			polSet[p.ID] = struct{}{}
		}
		rules, err = s.l7Rules(t).List(ctx, func(r l7Rule) bool {
			_, ok := polSet[r.PolicyID]
			return ok
		})
		if err != nil {
			return listenerCascade{}, err
		}
	}
	return listenerCascade{policies: policies, rules: rules}, nil
}

// poolCascade holds every record that a cascade pool delete removes.
type poolCascade struct {
	members  []member
	monitors []healthMonitor
}

func (c poolCascade) entries(w approval.Where, of string) []approval.Target {
	out := make([]approval.Target, 0, len(c.members)+len(c.monitors))
	out = append(out, memberEntries(w, c.members, of)...)
	out = append(out, healthMonitorEntries(w, c.monitors, of)...)
	return out
}

// poolCascadeOf loads poolID and lists the members and health monitors that
// a cascade delete removes. It takes no lock, as listers must not.
func (s *Service) poolCascadeOf(ctx context.Context, t Tenant, poolID string) (pool, bool, poolCascade, error) {
	p, err := s.pools(t).Get(ctx, poolID)
	if errors.Is(err, store.ErrNotFound) {
		return pool{}, false, poolCascade{}, nil
	}
	if err != nil {
		return pool{}, false, poolCascade{}, err
	}
	mems, err := s.members(t).List(ctx, func(m member) bool { return m.PoolID == poolID })
	if err != nil {
		return pool{}, false, poolCascade{}, err
	}
	hms, err := s.healthMonitors(t).List(ctx, func(hm healthMonitor) bool { return hm.PoolID == poolID })
	if err != nil {
		return pool{}, false, poolCascade{}, err
	}
	if p.HealthMonitorID != "" && !slices.ContainsFunc(hms, func(hm healthMonitor) bool { return hm.ID == p.HealthMonitorID }) {
		hm, err := s.healthMonitors(t).Get(ctx, p.HealthMonitorID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return pool{}, false, poolCascade{}, err
		}
		if err == nil {
			hms = append(hms, hm)
		}
	}
	return p, true, poolCascade{members: mems, monitors: hms}, nil
}

// l7PolicyRules lists the rules belonging to policyID. It takes no lock, as
// listers must not.
func (s *Service) l7PolicyRules(ctx context.Context, t Tenant, policyID string) ([]l7Rule, error) {
	return s.l7Rules(t).List(ctx, func(r l7Rule) bool { return r.PolicyID == policyID })
}

// listCreateLoadBalancer lists an existing EIP attached to, or a shared
// bandwidth joined by, a new load balancer.
func (s *Service) listCreateLoadBalancer(_ context.Context, w approval.Where, r approval.Request, t approval.Target) ([]approval.Target, error) {
	var req createLoadBalancerRequest
	if !reads(r.Body, &req) {
		return unread(t.URN, actionAttachEIP, actionInsertBandwidth), nil
	}
	if req.Loadbalancer == nil {
		return approval.Nothing(t), nil
	}
	bindEIPID, wholeBWID := createLBPublicIPRefs(req.Loadbalancer)
	return approval.Listed(t, createLBEntries(w, bindEIPID, wholeBWID, t.URN)), nil
}

// listDeleteLoadBalancer lists everything a forced load balancer delete
// removes, and nothing for an ordinary delete.
func (s *Service) listDeleteLoadBalancer(ctx context.Context, w approval.Where, r approval.Request, t approval.Target) ([]approval.Target, error) {
	u, _ := authz.ParseURN(t.URN)
	if !forcedPath(r.Path, u.Path) {
		return approval.Nothing(t), nil
	}
	set, err := s.loadBalancerCascade(ctx, tenantOf(w), u.Path)
	if err != nil {
		return nil, err
	}
	return approval.Listed(t, set.entries(w, t.URN)), nil
}

// listDeleteListener lists the L7 policies and rules a forced listener
// delete removes, and nothing for an ordinary delete.
func (s *Service) listDeleteListener(ctx context.Context, w approval.Where, r approval.Request, t approval.Target) ([]approval.Target, error) {
	u, _ := authz.ParseURN(t.URN)
	if !forcedPath(r.Path, u.Path) {
		return approval.Nothing(t), nil
	}
	set, err := s.listenerCascadeOf(ctx, tenantOf(w), u.Path)
	if err != nil {
		return nil, err
	}
	return approval.Listed(t, set.entries(w, t.URN)), nil
}

// listDeletePool lists the members and health monitors a cascade pool
// delete removes, and nothing for an ordinary delete.
func (s *Service) listDeletePool(ctx context.Context, w approval.Where, r approval.Request, t approval.Target) ([]approval.Target, error) {
	u, _ := authz.ParseURN(t.URN)
	if !forcedPath(r.Path, u.Path) {
		return approval.Nothing(t), nil
	}
	_, ok, set, err := s.poolCascadeOf(ctx, tenantOf(w), u.Path)
	if err != nil {
		return nil, err
	}
	if !ok {
		return approval.Nothing(t), nil
	}
	return approval.Listed(t, set.entries(w, t.URN)), nil
}

// listDeleteL7Policy lists the L7 rules deleted with the policy.
func (s *Service) listDeleteL7Policy(ctx context.Context, w approval.Where, _ approval.Request, t approval.Target) ([]approval.Target, error) {
	u, _ := authz.ParseURN(t.URN)
	rules, err := s.l7PolicyRules(ctx, tenantOf(w), u.Path)
	if err != nil {
		return nil, err
	}
	return approval.Listed(t, l7RuleEntries(w, rules, t.URN)), nil
}

// listUpdateL7Policy lists the L7 rules replaced when the update body
// carries rules. The parent listener target checked alongside the policy
// takes nothing along.
func (s *Service) listUpdateL7Policy(ctx context.Context, w approval.Where, r approval.Request, t approval.Target) ([]approval.Target, error) {
	u, _ := authz.ParseURN(t.URN)
	if u.Type != "l7policy" {
		return approval.Nothing(t), nil
	}
	var req l7UpdatePolicyRequest
	if !reads(r.Body, &req) {
		return unread(t.URN, actionDeleteL7Rule), nil
	}
	if req.L7Policy == nil || !req.L7Policy.Rules.Set || req.L7Policy.Rules.Value == nil {
		return approval.Nothing(t), nil
	}
	rules, err := s.l7PolicyRules(ctx, tenantOf(w), u.Path)
	if err != nil {
		return nil, err
	}
	return approval.Listed(t, l7RuleEntries(w, rules, t.URN)), nil
}
