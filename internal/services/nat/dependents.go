package nat

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"slices"
	"strings"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/services/eip"
)

// The actions that NAT's listers and Confirm calls know.
const (
	actionCreateSnatRule = "nat:snatRules:create"
	actionUpdateSnatRule = "nat:snatRules:update"
	actionCreateDnatRule = "nat:dnatRules:create"
	actionUpdateDnatRule = "nat:dnatRules:update"
	actionAttachEIP      = "eip:publicIps:associateInstance"
)

var natServiceOptions = authz.ServiceOptions{
	Name:  "nat",
	Style: apierr.StyleFlatRequestID,
	Deny:  denied,
}

// ApprovalListers implements approval.DependentLister.
func (s *Service) ApprovalListers() map[string]approval.Lister {
	return map[string]approval.Lister{
		actionCreateSnatRule: s.listCreateSnatRule,
		actionUpdateSnatRule: s.listUpdateSnatRule,
		actionCreateDnatRule: s.listCreateDnatRule,
		actionUpdateDnatRule: s.listUpdateDnatRule,
	}
}

func tenantOf(w approval.Where) Tenant { return Tenant{Region: w.Region, ProjectID: w.ProjectID} }

func snatRuleURN(region, account, id string) string {
	return authz.BuildURN(natServiceOptions, region, account, "snatRule", id)
}

func dnatRuleURN(region, account, id string) string {
	return authz.BuildURN(natServiceOptions, region, account, "dnatRule", id)
}

// reads decodes exactly one JSON value as decodePublic does.
func reads(body []byte, dst any) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(dst); err != nil {
		return false
	}
	_, err := dec.Token()
	return errors.Is(err, io.EOF)
}

// unread stands for a body or address that cannot be pinned: it makes the
// call one that cannot be approved.
func unread(of string, actions ...string) []approval.Target {
	out := make([]approval.Target, len(actions))
	for i, a := range actions {
		out[i] = approval.Target{Action: a, Of: of}
	}
	return out
}

// changeOf is an entry about the rule itself: whether an update takes
// another EIP, and which it lets go of. What the rule holds now and after the
// update is in the hash, so a change of either needs a new approval. An
// update that only takes EIPs has none.
func (s *Service) changeOf(ctx context.Context, w approval.Where, of, ruleID string, now, after []string, takes bool) []approval.Target {
	var gone []string
	for _, id := range now {
		if slices.Contains(after, id) {
			continue
		}
		// The address is only for display: without it the ID says enough.
		addr, _, err := s.eips.PublicIPAddress(ctx, tenantOf(w), id)
		if err != nil || addr == "" {
			addr = id
		}
		gone = append(gone, addr)
	}
	entry := approval.Target{URN: of, Of: of, ID: ruleID, Hash: approval.HashOf("now", strings.Join(now, ","), "after", strings.Join(after, ","))}
	switch {
	case takes && len(gone) == 0:
		return nil
	case takes:
		entry.Effect, entry.Name = approval.EffectReleased, strings.Join(gone, ", ")
	case len(gone) == 0:
		entry.Effect, entry.Name = approval.EffectUses, "takes no other EIP"
	default:
		entry.Effect, entry.Name = approval.EffectUses, "takes no other EIP, lets go of "+strings.Join(gone, ", ")
	}
	return []approval.Target{entry}
}

type eipAttachLister interface {
	AttachEntry(ctx context.Context, w approval.Where, idOrAddress, of string) (approval.Target, bool, error)
}

// Without this, a changed signature would only show as entries that no longer
// say when an EIP was created.
var _ eipAttachLister = (*eip.Service)(nil)

// attachEntryByID looks up an EIP strictly by its ID (never falling back to
// an address match, since HoldForNAT accepts IDs only). It takes no lock.
func (s *Service) attachEntryByID(ctx context.Context, w approval.Where, id, of string) (approval.Target, bool, error) {
	if id == "" {
		return approval.Target{}, false, nil
	}
	if l, ok := s.eips.(eipAttachLister); ok {
		entry, found, err := l.AttachEntry(ctx, w, id, of)
		if err != nil || !found || entry.ID != id {
			return approval.Target{}, false, err
		}
		return entry, true, nil
	}
	addr, found, err := s.eips.PublicIPAddress(ctx, tenantOf(w), id)
	if err != nil || !found {
		return approval.Target{}, false, err
	}
	return approval.Target{
		Action: actionAttachEIP,
		URN:    eip.PublicIPURN(w.Region, w.AccountID, id),
		Of:     of,
		Effect: approval.EffectAttached,
		ID:     id,
		Name:   addr,
	}, true, nil
}

// eipAttachEntriesByID builds the attached-EIP entries for a slice of EIP
// IDs. Store errors are returned; an ID not found in EIP yields its URN (so
// pinTargets reports missing), or an unpinned marker if it cannot form a URN.
func (s *Service) eipAttachEntriesByID(ctx context.Context, w approval.Where, eipIDs []string, of string) ([]approval.Target, error) {
	if len(eipIDs) == 0 {
		return nil, nil
	}
	out := make([]approval.Target, 0, len(eipIDs))
	for _, id := range eipIDs {
		if id == "" {
			continue
		}
		entry, ok, err := s.attachEntryByID(ctx, w, id, of)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, entry)
			continue
		}
		if strings.ContainsAny(id, ":*?") {
			return unread(of, actionAttachEIP), nil
		}
		out = append(out, approval.Target{
			Action: actionAttachEIP,
			URN:    eip.PublicIPURN(w.Region, w.AccountID, id),
			Of:     of,
			Effect: approval.EffectAttached,
		})
	}
	return out, nil
}

// snatUpdatePlan holds the resolved EIP IDs and approval entries for
// updateSnatRule, produced once for both the gate lister and Confirm.
type snatUpdatePlan struct {
	eipIDs  []string
	entries []approval.Target
	err     error
}

// planUpdateSnat resolves public_ip_address to EIP IDs and lists only the
// EIPs that cur does not already hold, and says what it lets go of. When the
// update brings no new EIP, one entry says so. An address that nobody has gives
// an unpinned refusal marker. It takes no lock.
func (s *Service) planUpdateSnat(ctx context.Context, w approval.Where, t Tenant, cur snatRule, opt updateSnatRuleOption, of string) (snatUpdatePlan, error) {
	if opt.PublicIPAddress == nil {
		return snatUpdatePlan{
			entries: s.changeOf(ctx, w, of, cur.ID, cur.FloatingIPIDs, cur.FloatingIPIDs, false),
		}, nil
	}
	if *opt.PublicIPAddress == "" {
		return snatUpdatePlan{
			entries: unread(of, actionAttachEIP),
			err:     errInvalidParams("public_ip_address must not be empty"),
		}, nil
	}
	rawAddrs := strings.Split(*opt.PublicIPAddress, ",")
	if len(rawAddrs) > maxSnatEIPs {
		return snatUpdatePlan{
			entries: unread(of, actionAttachEIP),
			err:     errSnatFloatingIPLimit(maxSnatEIPs),
		}, nil
	}
	seen := make(map[string]bool, len(rawAddrs))
	eipIDs := make([]string, 0, len(rawAddrs))
	var attached []approval.Target
	for _, addr := range rawAddrs {
		eipID, ok, err := s.eips.PublicIPByAddress(ctx, t, addr)
		if err != nil {
			return snatUpdatePlan{}, err
		}
		if !ok {
			return snatUpdatePlan{
				entries: unread(of, actionAttachEIP),
				err:     errFloatingIPNotFound(addr),
			}, nil
		}
		if seen[eipID] {
			return snatUpdatePlan{
				entries: unread(of, actionAttachEIP),
				err:     errDuplicateSnatFloatingIP(eipID),
			}, nil
		}
		seen[eipID] = true
		eipIDs = append(eipIDs, eipID)
		if slices.Contains(cur.FloatingIPIDs, eipID) {
			continue
		}
		entry, found, err := s.attachEntryByID(ctx, w, eipID, of)
		if err != nil {
			return snatUpdatePlan{}, err
		}
		if !found {
			return snatUpdatePlan{
				entries: unread(of, actionAttachEIP),
				err:     errFloatingIPNotFound(addr),
			}, nil
		}
		attached = append(attached, entry)
	}
	change := s.changeOf(ctx, w, of, cur.ID, cur.FloatingIPIDs, eipIDs, len(attached) > 0)
	return snatUpdatePlan{eipIDs: eipIDs, entries: append(attached, change...)}, nil
}

// planUpdateDnat lists the new EIP and the one let go when opt changes cur's
// floating_ip_id, or one entry saying "takes no other EIP" otherwise. It takes
// no lock.
func (s *Service) planUpdateDnat(ctx context.Context, w approval.Where, cur dnatRule, opt updateDnatRuleOption, of string) ([]approval.Target, error) {
	if opt.FloatingIPID == nil || *opt.FloatingIPID == "" || *opt.FloatingIPID == cur.FloatingIPID {
		held := []string{cur.FloatingIPID}
		return s.changeOf(ctx, w, of, cur.ID, held, held, false), nil
	}
	entries, err := s.eipAttachEntriesByID(ctx, w, []string{*opt.FloatingIPID}, of)
	if err != nil || len(entries) != 1 || entries[0].ID == "" {
		return entries, err // not found: no hash may vouch for the request
	}
	return append(entries, s.changeOf(ctx, w, of, cur.ID, []string{cur.FloatingIPID}, []string{*opt.FloatingIPID}, true)...), nil
}

func uniqueDnatOptionEIPIDs(opts []createDnatRuleOption) []string {
	seen := make(map[string]bool, len(opts))
	out := make([]string, 0, len(opts))
	for _, opt := range opts {
		if opt.FloatingIPID == "" || seen[opt.FloatingIPID] {
			continue
		}
		seen[opt.FloatingIPID] = true
		out = append(out, opt.FloatingIPID)
	}
	return out
}

func uniqueDnatRuleEIPIDs(rules []dnatRule) []string {
	seen := make(map[string]bool, len(rules))
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		if r.FloatingIPID == "" || seen[r.FloatingIPID] {
			continue
		}
		seen[r.FloatingIPID] = true
		out = append(out, r.FloatingIPID)
	}
	return out
}

func isBatchDnatPath(rawPath string) bool {
	path, err := url.PathUnescape(rawPath)
	return err == nil && strings.HasSuffix(strings.TrimRight(path, "/"), "/batch")
}

// listCreateSnatRule lists the EIPs attached by a new SNAT rule. The parent
// gateway target checked alongside it takes nothing along.
func (s *Service) listCreateSnatRule(ctx context.Context, w approval.Where, r approval.Request, t approval.Target) ([]approval.Target, error) {
	u, _ := authz.ParseURN(t.URN)
	if u.Type != "snatRule" {
		return approval.Nothing(t), nil
	}
	var req createSnatRuleRequest
	if !reads(r.Body, &req) {
		return unread(t.URN, actionAttachEIP), nil
	}
	if req.SnatRule == nil || (req.SnatRule.GlobalEIPID != nil && *req.SnatRule.GlobalEIPID != "") || req.SnatRule.FloatingIPID == "" {
		return approval.Nothing(t), nil
	}
	eipIDs, ok := validSnatFloatingIPIDs(req.SnatRule.FloatingIPID)
	if !ok {
		return approval.Nothing(t), nil
	}
	entries, err := s.eipAttachEntriesByID(ctx, w, eipIDs, t.URN)
	if err != nil {
		return nil, err
	}
	return approval.Listed(t, entries), nil
}

func validSnatFloatingIPIDs(raw string) ([]string, bool) {
	ids, err := parseSnatFloatingIPIDs(raw)
	return ids, err == nil
}

// listUpdateSnatRule lists the new EIPs resolved by address for an SNAT rule
// update. The parent gateway target takes nothing along.
func (s *Service) listUpdateSnatRule(ctx context.Context, w approval.Where, r approval.Request, t approval.Target) ([]approval.Target, error) {
	u, ok := authz.ParseURN(t.URN)
	if !ok || u.Type != "snatRule" {
		return approval.Nothing(t), nil
	}
	if u.Path == "" || u.Path == "*" {
		return unread(t.URN, actionAttachEIP), nil
	}
	tenant := tenantOf(w)
	cur, err := s.snatRules(tenant).Get(ctx, u.Path)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var req updateSnatRuleRequest
	if !reads(r.Body, &req) {
		return unread(t.URN, actionAttachEIP), nil
	}
	if req.SnatRule == nil || (req.SnatRule.GlobalEIPID != nil && *req.SnatRule.GlobalEIPID != "") {
		return approval.Nothing(t), nil
	}
	plan, err := s.planUpdateSnat(ctx, w, tenant, cur, *req.SnatRule, t.URN)
	if err != nil {
		return nil, err
	}
	return plan.entries, nil
}

// listCreateDnatRule lists the EIPs attached by a single or batch DNAT rule
// creation. The parent gateway targets checked alongside it take nothing along.
func (s *Service) listCreateDnatRule(ctx context.Context, w approval.Where, r approval.Request, t approval.Target) ([]approval.Target, error) {
	u, _ := authz.ParseURN(t.URN)
	if u.Type != "dnatRule" {
		return approval.Nothing(t), nil
	}
	var eipIDs []string
	if isBatchDnatPath(r.Path) {
		var req batchCreateDnatRulesRequest
		if !reads(r.Body, &req) {
			return unread(t.URN, actionAttachEIP), nil
		}
		for _, opt := range req.DnatRules {
			if opt.GlobalEIPID != nil && *opt.GlobalEIPID != "" {
				return approval.Nothing(t), nil
			}
		}
		eipIDs = uniqueDnatOptionEIPIDs(req.DnatRules)
	} else {
		var req createDnatRuleRequest
		if !reads(r.Body, &req) {
			return unread(t.URN, actionAttachEIP), nil
		}
		if req.DnatRule == nil || (req.DnatRule.GlobalEIPID != nil && *req.DnatRule.GlobalEIPID != "") || req.DnatRule.FloatingIPID == "" {
			return approval.Nothing(t), nil
		}
		eipIDs = []string{req.DnatRule.FloatingIPID}
	}
	entries, err := s.eipAttachEntriesByID(ctx, w, eipIDs, t.URN)
	if err != nil {
		return nil, err
	}
	return approval.Listed(t, entries), nil
}

// listUpdateDnatRule lists the new EIP when a DNAT rule update changes its
// floating_ip_id, or "takes no other EIP" otherwise. The parent gateway
// target takes nothing along.
func (s *Service) listUpdateDnatRule(ctx context.Context, w approval.Where, r approval.Request, t approval.Target) ([]approval.Target, error) {
	u, ok := authz.ParseURN(t.URN)
	if !ok || u.Type != "dnatRule" {
		return approval.Nothing(t), nil
	}
	if u.Path == "" || u.Path == "*" {
		return unread(t.URN, actionAttachEIP), nil
	}
	tenant := tenantOf(w)
	cur, err := s.dnatRules(tenant).Get(ctx, u.Path)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var req updateDnatRuleRequest
	if !reads(r.Body, &req) {
		return unread(t.URN, actionAttachEIP), nil
	}
	if req.DnatRule == nil || (req.DnatRule.GlobalEIPID != nil && *req.DnatRule.GlobalEIPID != "") {
		return approval.Nothing(t), nil
	}
	return s.planUpdateDnat(ctx, w, cur, *req.DnatRule, t.URN)
}
