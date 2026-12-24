package app

import (
	"context"
	"regexp"
	"testing"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/server"
)

type everything struct{}

func (everything) Grants(context.Context, identity.Principal, authz.Scope) (authz.Grants, error) {
	return authz.Grants{All: true}, nil
}

// unnamed notes the checks that name no resource.
type unnamed struct{ actions []actions.Action }

func (u *unnamed) Allow(_ context.Context, checks ...approval.Check) (string, error) {
	for _, c := range checks {
		if len(c.URNs) == 0 {
			u.actions = append(u.actions, c.Action)
		}
		for _, urn := range c.URNs {
			if policy.NamesNone(urn) {
				u.actions = append(u.actions, c.Action)
			}
		}
	}
	return "", nil
}

var paramNameRE = regexp.MustCompile(`\{([^}:]+)`)

// resolvedFirst are actions whose route finds the resource before the
// check, by an ID in the path or the body, and names it. The test calls
// them with an ID of nothing, so that they name none. Approvals refuse
// that too.
var resolvedFirst = map[string]bool{
	"csms:secret:batchCreateOrDeleteTags": true, "csms:secret:createTag": true,
	"ecs:cloudServers:deleteServers":     true,
	"iam:credentials:deleteCredentialV5": true, "iam:credentials:updateCredentialV5": true,
	"iam:policies:deleteVersionV5": true, "iam:policies:setDefaultVersionV5": true,
	"elb:l7policies:update": true,
	"kps:SSHKeyPair:bind":   true, "kps:SSHKeyPair:unbind": true,
	"kps:SSHKeyPair:exportPrivateKey": true, "kps:SSHKeyPair:importPrivateKey": true,
	"nat:dnatRules:update": true, "nat:snatRules:update": true,
	"nat:privateNatDnatRules:delete": true, "nat:privateNatDnatRules:update": true,
	"nat:privateNatSnatRules:delete": true, "nat:privateNatSnatRules:update": true,
	"smn:topic:delete": true, "smn:topic:deleteAttribute": true, "smn:topic:deleteSubscription": true,
	"smn:topic:publish": true, "smn:topic:subscribe": true, "smn:topic:updateAttribute": true,
	"smn:topic:updateSubscription": true, "smn:topic:updateTopic": true,
}

// A call without a resource in its check, and without an ID in its route,
// is refused by approvals. This finds every such route, so that a new one
// is a decision, and a rule's author can be told.
func TestEveryRouteIsPinnedOrRefused(t *testing.T) {
	used, refused := map[string]bool{}, map[string]bool{}
	probeRoutesWith(t, "{}", everything{}, func() authz.Approver { return &unnamed{} }, func(p probe) {
		name := p.service + " " + p.method + " " + p.route
		var params []string
		for _, m := range paramNameRE.FindAllStringSubmatch(p.route, -1) {
			params = append(params, m[1])
		}
		for _, a := range p.approver.(*unnamed).actions {
			ok, why := server.ApprovableByRoute(a.Name, params)
			switch {
			case ok:
			case why != "":
				refused[a.Name] = true
			case resolvedFirst[a.Name]:
				used[a.Name] = true
			default:
				t.Errorf("%s: %s (%s) names no resource: pin it, or give the reason in notApprovable", name, a.Name, a.Level)
			}
		}
	})
	for name := range resolvedFirst {
		if !used[name] {
			t.Errorf("resolvedFirst: %s is not needed", name)
		}
	}
	for _, a := range actions.All() {
		if ok, why := server.ApprovableByRoute(a.Name, nil); !ok && why != "" && a.Level != actions.Read && a.Level != actions.List && !refused[a.Name] {
			t.Errorf("notApprovable: %s is not needed: rules test would call it refused", a.Name)
		}
	}
}
