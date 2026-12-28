package app

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"strings"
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
// that too. A tracker or a notification that is made has no ID: its lister
// finds what the body names, and pins that.
var resolvedFirst = map[string]bool{
	"csms:secret:batchCreateOrDeleteTags": true, "csms:secret:createTag": true,
	"cts:notification:create": true, "cts:notification:delete": true, "cts:notification:update": true,
	"cts:tracker:create": true, "cts:tracker:delete": true, "cts:tracker:update": true,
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
	probeRoutesWith(t, probeOptions{body: "{}", grants: everything{}, approver: func() authz.Approver { return &unnamed{} }}, func(p probe) {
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

// urns notes the resources that checks name.
type urns struct{ all []string }

func (u *urns) Allow(_ context.Context, checks ...approval.Check) (string, error) {
	for _, c := range checks {
		u.all = append(u.all, c.URNs...)
	}
	return "", nil
}

// nested are the kinds of URN that name what holds the resource too, and
// how approvals find such a resource.
var nested = map[string]string{
	"elb:member": "its own ID, in its pool (targetKinds)",
	"elb:l7rule": "a random ID, not in the inventory (noTargetKinds)",
	"obs:object": "a lister's hash (pinTarget)",
}

// A URN with a path of two parts is not the ID of anything. So each such
// kind that the real routes make is a decision.
func TestURNsThatNameTheirHolder(t *testing.T) {
	used := map[string]bool{}
	probeRoutesWith(t, probeOptions{body: "{}", grants: everything{}, approver: func() authz.Approver { return &urns{} }}, func(p probe) {
		for _, raw := range p.approver.(*urns).all {
			u, ok := authz.ParseURN(raw)
			if !ok || !strings.Contains(u.Path, "/") {
				continue
			}
			kind := u.Service + ":" + u.Type
			if used[kind] = true; nested[kind] == "" {
				t.Errorf("%s %s %s names %s: approvals would look for that whole path", p.service, p.method, p.route, raw)
			}
		}
	})
	for kind := range nested {
		if !used[kind] {
			t.Errorf("nested: no route names a %s", kind)
		}
	}
}

// A rule on a pool's members holds back the calls on them, and lets the
// approved one through.
func TestPoolMemberCanBeApproved(t *testing.T) {
	t.Parallel()
	const base = "/elb/v3/" + approvalProject + "/elb/pools"
	e := newApprovalEnv(t, `{"id":"r","actions":["elb:members:update","elb:members:delete"]}`)
	vpc, _ := e.network(t)
	pool := func(name string) string {
		return jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, base,
			`{"pool":{"name":"`+name+`","protocol":"TCP","lb_algorithm":"ROUND_ROBIN","type":"instance","vpc_id":"`+vpc+`"}}`), "pool", "id")
	}
	one, two := pool("one"), pool("two")
	member := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, base+"/"+one+"/members",
		`{"member":{"address":"10.0.0.9","protocol_port":80}}`), "member", "id")
	for _, c := range [][2]string{{http.MethodPut, `{"member":{"weight":5}}`}, {http.MethodDelete, ""}} {
		e.refused(t, approval.CodeUnavailable, c[0], base+"/"+two+"/members/"+member, c[1]) // not in that pool
		path := base + "/" + one + "/members/" + member
		e.approve(t, e.refused(t, approval.CodeNeeded, c[0], path, c[1]))
		if code, out := e.do(e.user, c[0], path, c[1]); code/100 != 2 {
			t.Errorf("%s, approved: %d %s", c[0], code, out)
		}
	}
}

// resolvedReads are reads that find their resource before the check, by an
// ID in the path, as those of resolvedFirst do.
var resolvedReads = map[string]bool{
	"csms:secret:listTags": true, "iam:credentials:showAccessKeyLastUsedV5": true, "iam:policies:getVersionV5": true,
	"nat:dnatRules:get": true, "nat:privateNatDnatRules:get": true, "nat:privateNatSnatRules:get": true, "nat:snatRules:get": true,
	"smn:tag:list": true, "smn:topic:get": true, "smn:topic:listAttributes": true, "smn:topic:listSubscriptionsByTopic": true,
}

// A rule's author is told that a read which names no resource, on any of
// its routes, can never be approved. This finds those reads.
func TestReadsThatNameNothingAreKnown(t *testing.T) {
	unpinned, pinned := map[string]bool{}, map[string]bool{}
	probeRoutesWith(t, probeOptions{body: "{}", grants: everything{}, approver: func() authz.Approver { return &allChecks{} }}, func(p probe) {
		var params []string
		for _, m := range paramNameRE.FindAllStringSubmatch(p.route, -1) {
			params = append(params, m[1])
		}
		for _, c := range p.approver.(*allChecks).checks {
			if c.Action.Level != actions.List && c.Action.Level != actions.Read {
				continue
			}
			none := slices.ContainsFunc(c.URNs, policy.NamesNone) || len(c.URNs) == 0
			if ok, _ := server.ApprovableByRoute(c.Action.Name, params); none && !ok {
				unpinned[c.Action.Name] = true
			} else {
				pinned[c.Action.Name] = true
			}
		}
	})
	for name := range resolvedReads {
		if !unpinned[name] {
			t.Errorf("resolvedReads: %s is not needed", name)
		}
	}
	const why = "it reads whatever there is"
	for _, a := range actions.All() {
		want := unpinned[a.Name] && !pinned[a.Name] && !resolvedReads[a.Name]
		if got := server.WhyNotApprovable(a.Name) == why; got != want {
			t.Errorf("%s: readsWhatever has it: %t, want %t", a.Name, got, want)
		}
	}
}

// allChecks notes every check.
type allChecks struct{ checks []approval.Check }

func (a *allChecks) Allow(_ context.Context, checks ...approval.Check) (string, error) {
	a.checks = append(a.checks, checks...)
	return "", nil
}
