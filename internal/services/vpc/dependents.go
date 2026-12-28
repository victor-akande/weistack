package vpc

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/store"
)

// The actions that VPC's listers and Confirm calls know.
const (
	actionDeleteSecGroup     = "vpc:securityGroups:delete"
	actionDeleteSecGroupRule = "vpc:securityGroupRules:delete"
)

// ApprovalListers implements approval.DependentLister.
func (s *Service) ApprovalListers() map[string]approval.Lister {
	return map[string]approval.Lister{
		actionDeleteSecGroup: s.listDeleteSecurityGroup,
	}
}

func tenantOf(w approval.Where) Tenant { return Tenant{Region: w.Region, ProjectID: w.ProjectID} }

func securityGroupURN(region, account, id string) string {
	return authz.BuildURN(serviceOptions, region, account, "securityGroup", id)
}

// unread stands for a target that cannot be pinned: it makes the call one
// that cannot be approved.
func unread(of string, actions ...string) []approval.Target {
	out := make([]approval.Target, len(actions))
	for i, a := range actions {
		out[i] = approval.Target{Action: a, Of: of}
	}
	return out
}

// secGroupCascade holds every security group rule that deleting a group
// removes, with a label for each group that those rules belong to or name.
type secGroupCascade struct {
	groupID string
	rules   []SecurityGroupRule
	labels  map[string]string
}

// secGroupCascadeOf lists a security group's own rules and the rules of
// other groups that name it as their remote group. Names are not unique, so
// only the group itself is labeled by its name alone. It takes no lock, as
// listers must not.
func (s *Service) secGroupCascadeOf(ctx context.Context, t Tenant, groupID string) (secGroupCascade, error) {
	rules, err := s.secGroupRules(t).List(ctx, func(r SecurityGroupRule) bool {
		return r.SecurityGroupID == groupID || (r.RemoteGroupID != nil && *r.RemoteGroupID == groupID)
	})
	if err != nil {
		return secGroupCascade{}, err
	}
	slices.SortFunc(rules, func(a, b SecurityGroupRule) int {
		return cmp.Compare(a.ID, b.ID)
	})
	labels := make(map[string]string)
	label := func(id string) {
		if _, ok := labels[id]; ok || id == "" {
			return
		}
		labels[id] = id
		// The name is only for display: without it the ID says enough, and
		// the group can still be deleted.
		switch g, err := s.secGroups(t).Get(ctx, id); {
		case err != nil || g.Name == "":
		case id == groupID:
			labels[id] = g.Name
		default:
			labels[id] = g.Name + " (" + id + ")"
		}
	}
	for _, r := range rules {
		label(r.SecurityGroupID)
		label(deref(r.RemoteGroupID))
	}
	return secGroupCascade{groupID: groupID, rules: rules, labels: labels}, nil
}

func (c secGroupCascade) entries(w approval.Where, of string) []approval.Target {
	out := make([]approval.Target, 0, len(c.rules))
	for _, r := range c.rules {
		out = append(out, approval.Target{
			Action:  actionDeleteSecGroupRule,
			URN:     SecurityGroupRuleURN(w.Region, w.AccountID, r.ID),
			Of:      of,
			Effect:  approval.EffectDeleted,
			ID:      r.ID,
			Name:    c.ruleName(r),
			Created: time.Time(r.CreatedAt),
		})
	}
	return out
}

// ruleName describes a rule for a person who approves the delete, as in "in
// tcp 22 from 0.0.0.0/0, of group web". It says so when the rule belongs to
// another group, and names what is not the default of a new rule.
func (c secGroupCascade) ruleName(r SecurityGroupRule) string {
	dir, prep := r.Direction, "from"
	switch r.Direction {
	case "ingress":
		dir = "in"
	case "egress":
		dir, prep = "out", "to"
	}
	parts := []string{dir}
	if r.Action != "" && r.Action != "allow" {
		parts = append(parts, r.Action)
	}
	ipv6 := strings.EqualFold(r.Ethertype, "IPv6")
	remote := "0.0.0.0/0"
	switch {
	case deref(r.RemoteIPPrefix) != "":
		remote, ipv6 = *r.RemoteIPPrefix, false // the prefix says it
	case deref(r.RemoteGroupID) != "":
		remote = "group " + c.labels[*r.RemoteGroupID]
	case deref(r.RemoteAddressGroupID) != "":
		remote = "address group " + *r.RemoteAddressGroupID
	case ipv6:
		remote, ipv6 = "::/0", false
	}
	if ipv6 {
		parts = append(parts, "ipv6")
	}
	parts = append(parts, cmp.Or(deref(r.Protocol), "any"))
	if ports := deref(r.Multiport); ports != "" {
		parts = append(parts, ports)
	}
	name := strings.Join(append(parts, prep, remote), " ")
	if r.Priority != userRulePriority {
		name += ", priority " + strconv.Itoa(r.Priority)
	}
	if !r.Enabled {
		name += ", disabled"
	}
	if r.SecurityGroupID != c.groupID {
		return name + ", of another group, " + c.labels[r.SecurityGroupID]
	}
	return name + ", of group " + c.labels[r.SecurityGroupID]
}

// listDeleteSecurityGroup lists every security group rule deleted with the
// group: its own rules and other groups' rules that reference it.
func (s *Service) listDeleteSecurityGroup(ctx context.Context, w approval.Where, _ approval.Request, t approval.Target) ([]approval.Target, error) {
	u, ok := authz.ParseURN(t.URN)
	if !ok || u.Path == "" || u.Path == "*" {
		return unread(t.URN, actionDeleteSecGroupRule), nil
	}
	tenant := tenantOf(w)
	if _, err := s.secGroups(tenant).Get(ctx, u.Path); errors.Is(err, store.ErrNotFound) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	set, err := s.secGroupCascadeOf(ctx, tenant, u.Path)
	if err != nil {
		return nil, err
	}
	return approval.Listed(t, set.entries(w, t.URN)), nil
}
