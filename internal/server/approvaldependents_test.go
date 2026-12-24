package server

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/inventory"
)

// A rule on what a call takes along refuses the call, also when the rule
// is limited to another resource, as WeiStack cannot say which
// resources go. So does a rule on the call itself.
func TestCallsThatTakeOthersAlongAreRefused(t *testing.T) {
	t.Parallel()
	type call struct{ urn, path, body string }
	untested := maps.Clone(takesAlong)
	const lb, lsn, pool = "elb:r:a:loadbalancer:x", "elb:r:a:listener:x", "elb:r:a:pool:x"
	for action, c := range map[string]struct {
		takes call
		not   []call // calls that take nothing along
		also  []call // the other names of the condition, one each
	}{
		"ecs:cloudServers:createServers": {
			takes: call{"", "/v1/p/cloudservers", `{"server":{"publicip":{"id":"e"}}}`},
			not:   []call{{"", "/v1/p/cloudservers", `{"server":{"name":"n"}}`}},
		},
		"ecs:cloudServers:deleteServers": {takes: call{"ecs:r:a:instance:x", "/v1/p/cloudservers/delete", `{"servers":[{"id":"x"}]}`}},
		"evs:volumes:create": {
			takes: call{"", "/v2.1/p/cloudvolumes", `{"volume":{"size":1},"SERVER\u005fid":"s"}`},
			not:   []call{{"", "/v2.1/p/cloudvolumes", `{"volume":{"size":1}}`}},
		},
		"evs:volumes:delete":             {takes: call{"evs:r:a:volume:x", "/v2/p/cloudvolumes/x", ""}},
		"eip:bandwidths:insertPublicIps": {takes: call{"vpc:r:a:bandwidth:x", "/v2.0/p/bandwidths/x/insert", `{}`}},
		"eip:publicIps:create": {
			takes: call{"", "/v1/p/publicips", `{"publicip":{"port_id":"p"}}`},
			not:   []call{{"", "/v1/p/publicips", `{"publicip":{"type":"5_bgp"}}`}},
		},
		"eip:publicIps:delete": {takes: call{"vpc:r:a:publicip:x", "/v1/p/publicips/x", ""}},
		"eip:publicIps:update": {
			takes: call{"vpc:r:a:publicip:x", "/v1/p/publicips/x", `{"publicip":{"port_id":"p"}}`},
			not:   []call{{"vpc:r:a:publicip:x", "/v1/p/publicips/x", `{"publicip":{"alias":"a"}}`}},
			also: []call{
				{"vpc:r:a:publicip:x", "/v3/p/eip/publicips/x", `{"publicip":{"associate_instance_type":"PORT"}}`},
				{"vpc:r:a:publicip:x", "/v3/p/eip/publicips/x", `{"publicip":{"associate_instance_id":"p"}}`},
			},
		},
		"elb:l7policies:delete": {takes: call{"elb:r:a:l7policy:x", "/v3/p/elb/l7policies/x", ""}},
		"elb:l7policies:update": {
			takes: call{"elb:r:a:l7policy:x", "/v3/p/elb/l7policies/x", `{"l7policy":{"rules":[]}}`},
			not:   []call{{"elb:r:a:l7policy:x", "/v3/p/elb/l7policies/x", `{"l7policy":{"name":"n"}}`}},
		},
		"elb:listeners:delete": {
			takes: call{lsn, "/v3/p/elb/listeners/x/force", ""},
			not:   []call{{lsn, "/v3/p/elb/listeners/x", ""}, {lsn, "/v3/p/elb/listeners/%78", ""}},
		},
		"elb:loadbalancers:create": {
			takes: call{"", "/v3/p/elb/loadbalancers", `{"loadbalancer":{"publicip_ids":["e"]}}`},
			not:   []call{{"", "/v3/p/elb/loadbalancers", `{"loadbalancer":{"name":"n"}}`}},
		},
		"elb:loadbalancers:delete": {
			takes: call{lb, "/v3/p/elb/loadbalancers/x/force%2Delb", ""},
			not:   []call{{lb, "/v3/p/elb/loadbalancers/x", ""}},
		},
		"elb:pools:delete": {
			takes: call{pool, "/v3/p/elb/pools/x/delete-cascade", ""},
			not:   []call{{pool, "/v3/p/elb/pools/x", ""}},
		},
		"iam:users:delete":       {takes: call{"", "/v3/users/x", ""}},
		"iam:users:deleteUserV5": {takes: call{"iam::a:user:x", "/v5/users/x", ""}},
		"nat:dnatRules:create":   {takes: call{"", "/v2/p/dnat_rules", `{}`}},
		"nat:dnatRules:update": {
			takes: call{"nat:r:a:dnatRule:x", "/v2/p/dnat_rules/x", `{"dnat_rule":{"floating_ip_id":"e"}}`},
			not:   []call{{"nat:r:a:dnatRule:x", "/v2/p/dnat_rules/x", `{"dnat_rule":{"description":"d"}}`}},
			also:  []call{{"nat:r:a:dnatRule:x", "/v2/p/dnat_rules/x", `{"dnat_rule":{"global_eip_id":"e"}}`}},
		},
		"nat:snatRules:create": {takes: call{"", "/v2/p/snat_rules", `{}`}},
		"nat:snatRules:update": {
			takes: call{"nat:r:a:snatRule:x", "/v2/p/snat_rules/x", `{"snat_rule":{"public_ip_address":"1.2.3.4"}}`},
			not:   []call{{"nat:r:a:snatRule:x", "/v2/p/snat_rules/x", `{"snat_rule":{"description":"d"}}`}},
			also:  []call{{"nat:r:a:snatRule:x", "/v2/p/snat_rules/x", `{"snat_rule":{"global_eip_id":"e"}}`}},
		},
		"smn:topic:delete":          {takes: call{"smn:r:a:topic:x", "/v2/p/notifications/topics/x", ""}},
		"vpc:securityGroups:delete": {takes: call{"vpc:r:a:securityGroup:x", "/v1/p/security-groups/x", ""}},
	} {
		if _, ok := takesAlong[action]; !ok {
			t.Errorf("%s: not in takesAlong", action)
			continue
		}
		do := func(on string, whole bool, c call) error {
			rules, err := approval.ParseRules([]byte(`{"version":1,"rules":[{"id":"r","actions":["` + on + `"],"resources":["evs:*:*:volume:other"]}]}`))
			if err != nil {
				t.Fatal(err)
			}
			_, err = approval.NewCall(approval.CallOptions{
				Store: approval.NewStore(time.Now, approval.DefaultLimits, nil), Rules: rules,
				Request: approval.Request{Path: c.path, Body: []byte(c.body)}, Dependents: dependentsOf(whole),
				Describe: func(ctx context.Context, ts []approval.Target) ([]approval.Target, error) {
					along := slices.DeleteFunc(slices.Clone(ts), func(x approval.Target) bool { return x.For == "" })
					out, err := pinTargets(ctx, inventory.Snapshot{}, "a", along)
					if !errors.Is(err, approval.ErrUnclear) {
						t.Errorf("%s: a rule on %s: %+v can be approved: %v", action, on, along, err)
					}
					return out, err
				},
			}).Allow(t.Context(), approval.Check{Action: actions.MustLookup(action), URNs: []string{c.urn}})
			return err
		}
		for _, on := range takesAlong[action].actions {
			for _, y := range append(c.also, c.takes) {
				if err := do(on, true, y); err == nil {
					t.Errorf("%s: a rule on %s lets %s %s through", action, on, y.path, y.body)
				}
			}
			for _, n := range c.not {
				if err := do(on, true, n); err != nil {
					t.Errorf("%s: a rule on %s stops %s %s, which takes nothing: %v", action, on, n.path, n.body, err)
				}
				if do(on, false, n) == nil {
					t.Errorf("%s: a body that was not read lets it through", action)
				}
			}
		}
		row := takesAlong[action]
		for _, name := range row.inBody {
			if !slices.ContainsFunc(append(c.also, c.takes), func(y call) bool {
				others := slices.DeleteFunc(slices.Clone(row.inBody), func(n string) bool { return n == name })
				return bodyNames([]byte(y.body), []string{name}) && !bodyNames([]byte(y.body), others)
			}) {
				t.Errorf("%s: no call that has only %s", action, name)
			}
		}
		if (row.when == nil && row.inBody == nil) != (len(c.not) == 0) {
			t.Errorf("%s: a condition needs a call that does not meet it", action)
		}
		delete(untested, action)
	}
	for a := range untested {
		t.Errorf("%s: no case", a)
	}
}

// Whoever signs a request can add another user's token to it. The token
// is then part of the request, and only a request that signs in with a
// token leaves it out.
func TestTokenIsLeftOutOnlyWhenItSignsIn(t *testing.T) {
	t.Parallel()
	rules, err := approval.ParseRules([]byte(`{"version":1,"rules":[{"id":"databases","actions":["rds:instance:deleteInstance"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	stub := &rdsStub{}
	e := newEnforceEnv(t, "enforce", func(o *Options) {
		o.Services, o.Approvals = append(o.Services, stub), &fakeAuthority{rules: rules, epoch: "1"}
		o.Permissions, o.Audit = allowAll{}, audit.Discard
	})
	del := func(c identity.Credentials, token string) (int, string) {
		r := httptest.NewRequest(http.MethodDelete, "/rds/v3/"+testProject+"/instances/db1", nil)
		r.Host = "localhost"
		if token != "" {
			r.Header.Set("X-Auth-Token", token)
		}
		if c.AccessKey != "" {
			signAs(r, c.AccessKey, c.SecretKey, "")
		}
		w := httptest.NewRecorder()
		e.srv.Handler().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	approve := func() approval.Approval {
		t.Helper()
		for _, a := range e.srv.approvals.List() {
			if a.State == approval.Pending {
				if _, err := e.srv.approvals.Decide(t.Context(), a.ID, approval.SetHash(a.Targets), true, "administrator", approval.Asker{}); err != nil {
					t.Fatal(err)
				}
				return a
			}
		}
		t.Fatal("nothing waits")
		return approval.Approval{}
	}
	alice := identity.Credentials{AccessKey: userKey, SecretKey: userSecret}
	if code, body := del(alice, ""); code != http.StatusForbidden || !strings.Contains(body, approval.CodeNeeded) {
		t.Fatalf("signed: %d %s", code, body)
	}
	approve()
	if code, body := del(alice, goodToken); code != http.StatusForbidden || !strings.Contains(body, approval.CodeNeeded) || stub.runs != 0 {
		t.Fatalf("the same, with a token added: %d %s, %d runs: want a new approval", code, body, stub.runs)
	}
	if a := approve(); len(a.Headers) != 1 {
		t.Errorf("the added token is not shown: %+v", a.Headers)
	}
	if code, body := del(identity.Credentials{}, goodToken); code != http.StatusForbidden || !strings.Contains(body, approval.CodeNeeded) {
		t.Fatalf("signed in with a token: %d %s", code, body)
	}
	if a := approve(); len(a.Headers) != 0 {
		t.Errorf("the token that signs in is bound: %+v", a.Headers)
	}
	if code, body := del(identity.Credentials{}, goodToken); code != http.StatusAccepted || stub.runs != 1 {
		t.Fatalf("approved: %d %s", code, body)
	}
}
