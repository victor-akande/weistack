package vpc

import (
	"cmp"
	"context"
	"errors"
	"slices"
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
// removes, together with the names of the groups those rules belong to or
// reference.
type secGroupCascade struct {
	rules      []SecurityGroupRule
	groupNames map[string]string
}

// secGroupCascadeOf lists a security group's own rules and the rules of
// other groups that name it as their remote group, and loads each group's
// name for display. It takes no lock, as listers must not.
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
	names := make(map[string]string)
	loadName := func(id string) error {
		if id == "" {
			return nil
		}
		if _, ok := names[id]; ok {
			return nil
		}
		g, err := s.secGroups(t).Get(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			names[id] = id
			return nil
		}
		if err != nil {
			return err
		}
		names[id] = cmp.Or(g.Name, id)
		return nil
	}
	for _, r := range rules {
		if err := loadName(r.SecurityGroupID); err != nil {
			return secGroupCascade{}, err
		}
		if r.RemoteGroupID != nil {
			if err := loadName(*r.RemoteGroupID); err != nil {
				return secGroupCascade{}, err
			}
		}
	}
	return secGroupCascade{rules: rules, groupNames: names}, nil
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
			Name:    secGroupRuleName(r, c.groupNames),
			Created: time.Time(r.CreatedAt),
		})
	}
	return out
}

func groupLabel(id string, names map[string]string) string {
	return cmp.Or(names[id], id)
}

// secGroupRuleName describes a security group rule for a person approving a
// delete, always naming the group the rule belongs to (for example,
// "in tcp 22 from 0.0.0.0/0, of group web").
func secGroupRuleName(r SecurityGroupRule, groups map[string]string) string {
	dir := r.Direction
	prep := "from"
	switch r.Direction {
	case "ingress":
		dir = "in"
	case "egress":
		dir = "out"
		prep = "to"
	}
	parts := []string{dir}
	if r.Action != "" && r.Action != "allow" {
		parts = append(parts, r.Action)
	}
	if r.Protocol != nil && *r.Protocol != "" {
		parts = append(parts, *r.Protocol)
	} else {
		parts = append(parts, "any")
	}
	if r.Multiport != nil && *r.Multiport != "" {
		parts = append(parts, *r.Multiport)
	}
	var remote string
	switch {
	case r.RemoteIPPrefix != nil && *r.RemoteIPPrefix != "":
		remote = *r.RemoteIPPrefix
	case r.RemoteGroupID != nil && *r.RemoteGroupID != "":
		remote = "group " + groupLabel(*r.RemoteGroupID, groups)
	case r.RemoteAddressGroupID != nil && *r.RemoteAddressGroupID != "":
		remote = "address group " + *r.RemoteAddressGroupID
	case strings.EqualFold(r.Ethertype, "IPv6"):
		remote = "::/0"
	default:
		remote = "0.0.0.0/0"
	}
	parts = append(parts, prep, remote)
	return strings.Join(parts, " ") + ", of group " + groupLabel(r.SecurityGroupID, groups)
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
