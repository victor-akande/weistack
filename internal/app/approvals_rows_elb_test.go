package app

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/inventory"
)

const elbPath = "/elb/v3/" + approvalProject + "/elb"

// elbCases are those of load balancers. The inventory has no L7 rules.
var elbCases = map[string]alongCase{
	"make a load balancer on an EIP": {
		checked: "elb:loadbalancers:create", on: []string{"eip:publicIps:associateInstance"},
		takes: []string{"attached vpc.publicips", "made elb.loadbalancers"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			_, subnet := e.network(t)
			eip, _ := e.eip(t)
			return http.MethodPost, elbPath + "/loadbalancers", e.balancerBody(t, subnet, `,"publicip_ids":["`+eip+`"]`), nil
		},
	},
	"make a load balancer with an EIP in a shared bandwidth": {
		checked: "elb:loadbalancers:create", on: []string{"eip:bandwidths:insertPublicIps"},
		takes: []string{"made elb.loadbalancers", "made vpc.publicips"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			_, subnet := e.network(t)
			return http.MethodPost, elbPath + "/loadbalancers",
				e.balancerBody(t, subnet, `,"publicip":{"network_type":"5_bgp","bandwidth":{"id":"`+e.sharedBandwidth(t)+`","share_type":"WHOLE"}}`), nil
		},
	},
	"delete a load balancer by force": {
		checked: "elb:loadbalancers:delete",
		on: []string{
			"elb:listeners:delete", "elb:l7policies:delete", "elb:l7rules:delete", "elb:pools:delete", "elb:members:delete", "elb:healthmonitors:delete",
		},
		unseen: "elb:l7rules:delete",
		takes: []string{
			"gone elb.loadbalancers", "gone elb.listeners", "gone elb.l7policies", "gone elb.pools", "gone elb.members", "gone elb.healthmonitors",
		},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			b := e.balancer(t)
			return http.MethodDelete, elbPath + "/loadbalancers/" + b.id + "/force-elb", "", b.rule
		},
	},
	"delete a listener by force": {
		checked: "elb:listeners:delete", on: []string{"elb:l7policies:delete", "elb:l7rules:delete"},
		unseen: "elb:l7rules:delete", takes: []string{"gone elb.listeners", "gone elb.l7policies"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			b := e.balancer(t)
			return http.MethodDelete, elbPath + "/listeners/" + b.listener + "/force", "", b.rule
		},
	},
	"delete a pool by cascade": {
		checked: "elb:pools:delete", on: []string{"elb:members:delete", "elb:healthmonitors:delete"},
		takes: []string{"gone elb.pools", "gone elb.members", "gone elb.healthmonitors"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			return http.MethodDelete, elbPath + "/pools/" + e.balancer(t).pool + "/delete-cascade", "", nil
		},
	},
	"delete an L7 policy": {
		checked: "elb:l7policies:delete", on: []string{"elb:l7rules:delete"}, unseen: "elb:l7rules:delete", takes: []string{"gone elb.l7policies"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			b := e.balancer(t)
			return http.MethodDelete, elbPath + "/l7policies/" + b.policy, "", b.rule
		},
	},
	"replace an L7 policy's rules": {
		checked: "elb:l7policies:update", on: []string{"elb:l7rules:delete"}, unseen: "elb:l7rules:delete",
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			b := e.balancer(t)
			return http.MethodPut, elbPath + "/l7policies/" + b.policy,
				`{"l7policy":{"rules":[{"type":"PATH","compare_type":"STARTS_WITH","value":"/new"}]}}`, b.rule
		},
	},
}

func (e approvalEnv) balancerBody(t *testing.T, subnet, more string) string {
	t.Helper()
	out := e.must(t, http.StatusOK, http.MethodGet, "/vpc/v1/"+approvalProject+"/subnets/"+subnet, "")
	flavors := e.must(t, http.StatusOK, http.MethodGet, elbPath+"/flavors?type=L7", "")
	return `{"loadbalancer":{"name":"front","vip_subnet_cidr_id":"` + jsonField(t, out, "subnet", "neutron_subnet_id") +
		`","l7_flavor_id":"` + between(t, flavors, `"id":"`, `"`) + `","availability_zone_list":["ap-southeast-1a"],"ip_target_enable":true` + more + `}}`
}

// testBalancer is a load balancer with one of each on it.
type testBalancer struct {
	vpc, subnet, id, listener, pool, policy, ruleID string
	rule                                            func() bool // whether its L7 rule is still there
}

func (e approvalEnv) balancer(t *testing.T) testBalancer {
	t.Helper()
	vpc, subnet := e.network(t)
	add := func(path, body, kind string) string {
		t.Helper()
		return jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, elbPath+path, body), kind, "id")
	}
	b := testBalancer{vpc: vpc, subnet: subnet}
	b.id = add("/loadbalancers", e.balancerBody(t, subnet, ""), "loadbalancer")
	b.pool = add("/pools", `{"pool":{"name":"p","protocol":"HTTP","lb_algorithm":"ROUND_ROBIN","loadbalancer_id":"`+b.id+`"}}`, "pool")
	b.listener = add("/listeners", `{"listener":{"name":"l","protocol":"HTTP","protocol_port":80,"loadbalancer_id":"`+b.id+`"}}`, "listener")
	add("/pools/"+b.pool+"/members", `{"member":{"address":"10.0.0.9","protocol_port":80}}`, "member")
	add("/healthmonitors", `{"healthmonitor":{"pool_id":"`+b.pool+`","type":"HTTP","delay":5,"timeout":3,"max_retries":3}}`, "healthmonitor")
	b.policy = add("/l7policies", `{"l7policy":{"name":"api","listener_id":"`+b.listener+`","action":"REDIRECT_TO_POOL","redirect_pool_id":"`+b.pool+`"}}`, "l7policy")
	b.ruleID = add("/l7policies/"+b.policy+"/rules", `{"rule":{"type":"PATH","compare_type":"STARTS_WITH","value":"/api"}}`, "rule")
	b.rule = func() bool {
		_, out := e.do(e.admin, http.MethodGet, elbPath+"/l7policies/"+b.policy+"/rules", "")
		return strings.Contains(out, b.ruleID)
	}
	if got := e.only(t, inventory.ELBL7Policies); got != b.policy {
		t.Fatalf("the inventory has the policy %s", got)
	}
	return b
}

// Forced deletes and L7 policy rule deletes list every dependent they remove,
// honor rules limited to one pool's members, include policies redirecting to
// the deleted listener, and re-ask when a dependent is added after approval.
func TestForcedDeletesListEverything(t *testing.T) {
	t.Parallel()

	t.Run("delete load balancer force on each child action and one pool", func(t *testing.T) {
		t.Parallel()
		for _, on := range []string{
			"elb:listeners:delete", "elb:l7policies:delete", "elb:l7rules:delete",
			"elb:pools:delete", "elb:members:delete", "elb:healthmonitors:delete",
		} {
			t.Run(on, func(t *testing.T) {
				t.Parallel()
				e := newApprovalEnv(t, "")
				b := e.balancer(t)
				member := e.only(t, inventory.ELBMembers)
				monitor := e.only(t, inventory.ELBHealthMonitors)
				e.rules.use(t, `{"id":"r","actions":["`+on+`"]}`)
				path := elbPath + "/loadbalancers/" + b.id + "/force-elb"
				asked := e.refused(t, approval.CodeNeeded, http.MethodDelete, path, "")
				got := e.waiting(t)
				wantIDs := []string{b.id, b.listener, b.policy, b.ruleID, b.pool, member, monitor}
				var gotIDs []string
				sawRuleName := false
				for _, x := range got {
					gotIDs = append(gotIDs, x.ID)
					if x.ID == b.ruleID && x.Name == "PATH STARTS_WITH /api" {
						sawRuleName = true
					}
					if (x.Action == on) != slices.Equal(x.Rules, []string{"r"}) {
						t.Errorf("%s (%s): rules = %v", x.Action, x.ID, x.Rules)
					}
				}
				slices.Sort(gotIDs)
				slices.Sort(wantIDs)
				if !slices.Equal(gotIDs, wantIDs) {
					t.Errorf("waiting IDs = %v, want %v", gotIDs, wantIDs)
				}
				if !sawRuleName {
					t.Errorf("L7 rule Name PATH STARTS_WITH /api not found in %+v", got)
				}
				e.approve(t, asked)
				if code, out := e.call(http.MethodDelete, path, ""); code != http.StatusNoContent {
					t.Fatalf("approved: %d %s", code, out)
				}
				if b.rule() {
					t.Error("L7 rule still exists after approved force delete")
				}
			})
		}

		// A rule limited to one pool's members holds back deleting that LB and
		// lets another LB's force delete through.
		t.Run("one pool member resource rule", func(t *testing.T) {
			t.Parallel()
			e := newApprovalEnv(t, "")
			b1 := e.balancer(t)
			lb2 := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, elbPath+"/loadbalancers", e.balancerBody(t, b1.subnet, "")), "loadbalancer", "id")
			pool2 := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, elbPath+"/pools",
				`{"pool":{"name":"p2","protocol":"HTTP","lb_algorithm":"ROUND_ROBIN","loadbalancer_id":"`+lb2+`"}}`), "pool", "id")
			e.must(t, http.StatusCreated, http.MethodPost, elbPath+"/pools/"+pool2+"/members", `{"member":{"address":"192.0.2.10","protocol_port":80}}`)

			e.rules.use(t, `{"id":"one-pool","actions":["elb:members:delete"],"resources":["elb:*:*:member:`+b1.pool+`/*"]}`)
			e.refused(t, approval.CodeNeeded, http.MethodDelete, elbPath+"/loadbalancers/"+b1.id+"/force-elb", "")
			if code, out := e.call(http.MethodDelete, elbPath+"/loadbalancers/"+lb2+"/force-elb", ""); code != http.StatusNoContent {
				t.Fatalf("force delete of other LB: %d %s", code, out)
			}
		})
	})

	t.Run("delete listener force includes redirecting policy on another listener", func(t *testing.T) {
		t.Parallel()
		e := newApprovalEnv(t, "")
		b := e.balancer(t)
		certPEM, keyPEM := elbSelfSignedPEM(t)
		certID := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, elbPath+"/certificates",
			`{"certificate":{"certificate":`+strconv.Quote(certPEM)+`,"private_key":`+strconv.Quote(keyPEM)+`}}`), "certificate", "id")
		httpsLsn := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, elbPath+"/listeners",
			`{"listener":{"name":"tls","protocol":"HTTPS","protocol_port":443,"loadbalancer_id":"`+b.id+`","default_tls_container_ref":"`+certID+`"}}`), "listener", "id")
		directPol := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, elbPath+"/l7policies",
			`{"l7policy":{"name":"direct","listener_id":"`+httpsLsn+`","action":"REDIRECT_TO_POOL","redirect_pool_id":"`+b.pool+`"}}`), "l7policy", "id")
		directRule := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, elbPath+"/l7policies/"+directPol+"/rules",
			`{"rule":{"type":"PATH","compare_type":"STARTS_WITH","value":"/tls"}}`), "rule", "id")
		redirPol := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, elbPath+"/l7policies",
			`{"l7policy":{"name":"redir","listener_id":"`+b.listener+`","action":"REDIRECT_TO_LISTENER","redirect_listener_id":"`+httpsLsn+`"}}`), "l7policy", "id")

		for _, on := range []string{"elb:l7policies:delete", "elb:l7rules:delete"} {
			e.rules.use(t, `{"id":"r","actions":["`+on+`"]}`)
			path := elbPath + "/listeners/" + httpsLsn + "/force"
			asked := e.refused(t, approval.CodeNeeded, http.MethodDelete, path, "")
			wantIDs := []string{httpsLsn, directPol, directRule, redirPol}
			var gotIDs []string
			for _, x := range e.waiting(t) {
				gotIDs = append(gotIDs, x.ID)
			}
			slices.Sort(gotIDs)
			slices.Sort(wantIDs)
			if !slices.Equal(gotIDs, wantIDs) {
				t.Fatalf("rule %s: waiting IDs = %v, want %v", on, gotIDs, wantIDs)
			}
			if on == "elb:l7rules:delete" {
				e.approve(t, asked)
				if code, out := e.call(http.MethodDelete, path, ""); code != http.StatusNoContent {
					t.Fatalf("approved: %d %s", code, out)
				}
			}
		}
		if code, _ := e.do(e.admin, http.MethodGet, elbPath+"/l7policies/"+redirPol, ""); code != http.StatusNotFound {
			t.Errorf("redirecting policy still present: %d", code)
		}
	})

	t.Run("delete pool cascade on one pool and member added after approval", func(t *testing.T) {
		t.Parallel()
		e := newApprovalEnv(t, "")
		b := e.balancer(t)
		pool2 := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, elbPath+"/pools",
			`{"pool":{"name":"other","protocol":"HTTP","lb_algorithm":"ROUND_ROBIN","loadbalancer_id":"`+b.id+`"}}`), "pool", "id")
		e.must(t, http.StatusCreated, http.MethodPost, elbPath+"/pools/"+pool2+"/members", `{"member":{"address":"192.0.2.11","protocol_port":80}}`)

		e.rules.use(t, `{"id":"one-pool","actions":["elb:members:delete"],"resources":["elb:*:*:member:`+b.pool+`/*"]}`)
		if code, out := e.call(http.MethodDelete, elbPath+"/pools/"+pool2+"/delete-cascade", ""); code != http.StatusNoContent {
			t.Fatalf("other pool cascade: %d %s", code, out)
		}

		path := elbPath + "/pools/" + b.pool + "/delete-cascade"
		asked := e.refused(t, approval.CodeNeeded, http.MethodDelete, path, "")
		e.approve(t, asked)

		// Add a member after approval: must re-ask and list the new member too.
		late := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, elbPath+"/pools/"+b.pool+"/members",
			`{"member":{"address":"192.0.2.12","protocol_port":80}}`), "member", "id")
		asked2 := e.refused(t, approval.CodeNeeded, http.MethodDelete, path, "")
		if !slices.ContainsFunc(e.waiting(t), func(x approval.Target) bool { return x.ID == late }) {
			t.Fatalf("new member %s not shown in second approval: %+v", late, e.waiting(t))
		}
		e.approve(t, asked2)
		if code, out := e.call(http.MethodDelete, path, ""); code != http.StatusNoContent {
			t.Fatalf("approved with new member: %d %s", code, out)
		}
	})

	t.Run("delete l7policy re-asks when rule added after approval", func(t *testing.T) {
		t.Parallel()
		e := newApprovalEnv(t, "")
		b := e.balancer(t)
		e.rules.use(t, `{"id":"r","actions":["elb:l7rules:delete"]}`)
		path := elbPath + "/l7policies/" + b.policy
		asked := e.refused(t, approval.CodeNeeded, http.MethodDelete, path, "")
		e.approve(t, asked)

		late := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, path+"/rules",
			`{"rule":{"type":"HOST_NAME","compare_type":"EQUAL_TO","value":"example.com"}}`), "rule", "id")
		asked2 := e.refused(t, approval.CodeNeeded, http.MethodDelete, path, "")
		if !slices.ContainsFunc(e.waiting(t), func(x approval.Target) bool { return x.ID == late && x.Name == "HOST_NAME EQUAL_TO example.com" }) {
			t.Fatalf("new rule %s not shown in %+v", late, e.waiting(t))
		}
		e.approve(t, asked2)
		if code, out := e.call(http.MethodDelete, path, ""); code != http.StatusNoContent {
			t.Fatalf("approved: %d %s", code, out)
		}
	})

	t.Run("update l7policy rules re-asks when rule added after approval", func(t *testing.T) {
		t.Parallel()
		e := newApprovalEnv(t, "")
		b := e.balancer(t)
		e.rules.use(t, `{"id":"r","actions":["elb:l7rules:delete"]}`)
		path := elbPath + "/l7policies/" + b.policy
		body := `{"l7policy":{"name":"updated","rules":[{"type":"PATH","compare_type":"STARTS_WITH","value":"/v2"}]}}`
		asked := e.refused(t, approval.CodeNeeded, http.MethodPut, path, body)
		e.approve(t, asked)

		late := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, path+"/rules",
			`{"rule":{"type":"HOST_NAME","compare_type":"EQUAL_TO","value":"example.com"}}`), "rule", "id")
		asked2 := e.refused(t, approval.CodeNeeded, http.MethodPut, path, body)
		if !slices.ContainsFunc(e.waiting(t), func(x approval.Target) bool { return x.ID == late }) {
			t.Fatalf("new rule %s not shown in %+v", late, e.waiting(t))
		}
		e.approve(t, asked2)
		if code, out := e.call(http.MethodPut, path, body); code != http.StatusOK {
			t.Fatalf("approved: %d %s", code, out)
		}
	})
}

// Ordinary deletes refuse while children exist and list no dependents when
// approved.
func TestOrdinaryDeletesListNothing(t *testing.T) {
	t.Parallel()
	e := newApprovalEnv(t, "")
	_, subnet := e.network(t)
	lb := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, elbPath+"/loadbalancers", e.balancerBody(t, subnet, "")), "loadbalancer", "id")
	pool := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, elbPath+"/pools",
		`{"pool":{"name":"p","protocol":"HTTP","lb_algorithm":"ROUND_ROBIN","loadbalancer_id":"`+lb+`"}}`), "pool", "id")
	lsn := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, elbPath+"/listeners",
		`{"listener":{"name":"l","protocol":"HTTP","protocol_port":80,"loadbalancer_id":"`+lb+`"}}`), "listener", "id")

	// Rules on child actions alone never hold back ordinary deletes.
	e.rules.use(t, `{"id":"children","actions":["elb:listeners:delete","elb:pools:delete","elb:members:delete","elb:healthmonitors:delete","elb:l7policies:delete","elb:l7rules:delete"]}`)
	if code, out := e.call(http.MethodDelete, elbPath+"/loadbalancers/"+lb, ""); code != http.StatusConflict {
		t.Fatalf("ordinary LB delete with children: %d %s, want 409", code, out)
	}

	// Rule on the ordinary delete itself lists only the target, with zero dependents.
	e.rules.use(t, `{"id":"self","actions":["elb:listeners:delete","elb:pools:delete","elb:loadbalancers:delete"]}`)
	for _, path := range []string{
		elbPath + "/listeners/" + lsn,
		elbPath + "/pools/" + pool,
		elbPath + "/loadbalancers/" + lb,
	} {
		asked := e.refused(t, approval.CodeNeeded, http.MethodDelete, path, "")
		if got := e.waiting(t); len(got) != 1 {
			t.Errorf("%s: waiting targets = %+v, want only the target itself", path, got)
		}
		e.approve(t, asked)
		if code, out := e.call(http.MethodDelete, path, ""); code != http.StatusNoContent {
			t.Fatalf("%s approved: %d %s", path, code, out)
		}
	}
}

// Updating an L7 policy with rules is all or nothing: when refused, neither
// the policy's fields nor its rules change; a name-only update is not held
// back by a rule on L7 rules.
func TestPolicyUpdateIsAllOrNothing(t *testing.T) {
	t.Parallel()
	e := newApprovalEnv(t, "")
	b := e.balancer(t)
	e.rules.use(t, `{"id":"r","actions":["elb:l7rules:delete"]}`)
	path := elbPath + "/l7policies/" + b.policy

	// Refused at the gate: name and rules stay unchanged.
	e.refused(t, approval.CodeNeeded, http.MethodPut, path,
		`{"l7policy":{"name":"changed","rules":[{"type":"PATH","compare_type":"STARTS_WITH","value":"/new"}]}}`)
	pol := e.must(t, http.StatusOK, http.MethodGet, path, "")
	if got := jsonField(t, pol, "l7policy", "name"); got != "api" {
		t.Fatalf("policy name changed on refusal: %q", got)
	}
	if !b.rule() {
		t.Fatal("existing L7 rule disappeared on refusal")
	}

	// Name-only update does not delete rules and is not held back.
	if code, out := e.call(http.MethodPut, path, `{"l7policy":{"name":"renamed"}}`); code != http.StatusOK {
		t.Fatalf("name-only update: %d %s", code, out)
	}
	if !b.rule() {
		t.Fatal("existing L7 rule disappeared on name-only update")
	}
}

// Creating a load balancer on an existing EIP leaves no VIP and holds no EIP
// when refused.
func TestCreateLoadBalancerOnExistingEIPRefusedLeavesNothing(t *testing.T) {
	t.Parallel()
	e := newApprovalEnv(t, "")
	const vpcBase = "/vpc/v1/" + approvalProject
	vpcID := jsonField(t, e.must(t, http.StatusOK, http.MethodPost, vpcBase+"/vpcs", `{"vpc":{"name":"elb-n","cidr":"192.168.0.0/16"}}`), "vpc", "id")
	e.await(t, vpcBase+"/vpcs/"+vpcID, `"status":"OK"`)
	subnet := jsonField(t, e.must(t, http.StatusOK, http.MethodPost, vpcBase+"/subnets",
		`{"subnet":{"name":"elb-s","cidr":"192.168.10.0/24","gateway_ip":"192.168.10.1","vpc_id":"`+vpcID+`"}}`), "subnet", "id")
	e.await(t, vpcBase+"/subnets/"+subnet, `"status":"ACTIVE"`)
	eipID, _ := e.eip(t)
	e.rules.use(t, `{"id":"r","actions":["eip:publicIps:associateInstance"]}`)
	body := e.balancerBody(t, subnet, `,"vip_address":"192.168.10.50","publicip_ids":["`+eipID+`"]`)

	asked := e.refused(t, approval.CodeNeeded, http.MethodPost, elbPath+"/loadbalancers", body)
	if len(e.all(t, inventory.ELBLoadBalancers)) != 0 {
		t.Fatal("load balancer created despite refusal")
	}
	if got := attached(e.resources(t)[inventory.EIPPublicIPs.String()+" "+eipID]); got != "" {
		t.Fatalf("EIP attached despite refusal: %q", got)
	}
	// If the refused call had allocated 192.168.10.50, the approved retry with
	// the same static vip_address would fail with an IP-in-use conflict.
	e.approve(t, asked)
	code, out := e.call(http.MethodPost, elbPath+"/loadbalancers", body)
	if code != http.StatusCreated {
		t.Fatalf("approved create: %d %s", code, out)
	}
	if got := jsonField(t, out, "loadbalancer", "vip_address"); got != "192.168.10.50" {
		t.Fatalf("approved vip_address = %q, want 192.168.10.50", got)
	}
	if got := attached(e.resources(t)[inventory.EIPPublicIPs.String()+" "+eipID]); got == "" {
		t.Fatal("EIP not attached after approved create")
	}
}

// rules test reports AlsoHolds lines for ELB cascades and EIP/bandwidth
// attachments, and no longer marks ELB operations as unapprovable.
func TestELBRulesTest(t *testing.T) {
	t.Parallel()
	rs, err := approval.ParseRules([]byte(`{"version":1,"rules":[
		{"id":"elb-parts","actions":[
			"elb:listeners:delete","elb:pools:delete","elb:members:delete",
			"elb:healthmonitors:delete","elb:l7policies:delete","elb:l7rules:delete",
			"eip:publicIps:associateInstance","eip:bandwidths:insertPublicIps"
		]},
		{"id":"elb-calls","actions":[
			"elb:loadbalancers:create","elb:loadbalancers:delete",
			"elb:listeners:delete","elb:pools:delete",
			"elb:l7policies:delete","elb:l7policies:update"
		]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	got := formatRulesAnalysis(approval.Analyze(rs, rulesOptions(approval.Starter(), "the starter")), false)
	for _, want := range []string{
		"  also holds back: elb:loadbalancers:delete, when it takes listeners along (elb:listeners:delete)\n",
		"  also holds back: elb:loadbalancers:delete, when it takes pools along (elb:pools:delete)\n",
		"  also holds back: elb:loadbalancers:delete, when it takes members along (elb:members:delete)\n",
		"  also holds back: elb:pools:delete, when it takes members along (elb:members:delete)\n",
		"  also holds back: elb:loadbalancers:delete, when it takes health monitors along (elb:healthmonitors:delete)\n",
		"  also holds back: elb:pools:delete, when it takes health monitors along (elb:healthmonitors:delete)\n",
		"  also holds back: elb:listeners:delete, when it takes L7 policies along (elb:l7policies:delete)\n",
		"  also holds back: elb:loadbalancers:delete, when it takes L7 policies along (elb:l7policies:delete)\n",
		"  also holds back: elb:l7policies:delete, when it takes L7 rules along (elb:l7rules:delete)\n",
		"  also holds back: elb:l7policies:update, when it takes L7 rules along (elb:l7rules:delete)\n",
		"  also holds back: elb:listeners:delete, when it takes L7 rules along (elb:l7rules:delete)\n",
		"  also holds back: elb:loadbalancers:delete, when it takes L7 rules along (elb:l7rules:delete)\n",
		"  also holds back: elb:loadbalancers:create, when it attaches an EIP (eip:publicIps:associateInstance)\n",
		"  also holds back: elb:loadbalancers:create, when it takes other resources along (eip:bandwidths:insertPublicIps)\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("rules test output missing %q:\n%s", want, got)
		}
	}
	for _, action := range []string{
		"elb:loadbalancers:create", "elb:loadbalancers:delete",
		"elb:listeners:delete", "elb:pools:delete",
		"elb:l7policies:delete", "elb:l7policies:update",
	} {
		if strings.Contains(got, "cannot be approved: "+action) {
			t.Errorf("%s still marked cannot be approved:\n%s", action, got)
		}
	}
}

// TestL7RuleChangedAfterApproval: every part of a rule is shown, and a change
// of any of them after the approval needs a new one.
func TestL7RuleChangedAfterApproval(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ rule, shown, change string }{
		"second condition": {
			`{"type":"HOST_NAME","compare_type":"EQUAL_TO","conditions":[{"value":"dev.example.com"},{"value":"test.example.com"}]}`,
			"HOST_NAME EQUAL_TO dev.example.com, test.example.com",
			`{"conditions":[{"value":"dev.example.com"},{"value":"www.example.com"}]}`,
		},
		"key": {
			`{"type":"HEADER","compare_type":"EQUAL_TO","key":"X-Env","value":"dev"}`,
			"HEADER EQUAL_TO X-Env=dev",
			`{"key":"X-Production","value":"dev"}`,
		},
		"value": {
			`{"type":"SOURCE_IP","compare_type":"EQUAL_TO","value":"192.0.2.0/24"}`,
			"SOURCE_IP EQUAL_TO 192.0.2.0/24",
			`{"value":"198.51.100.0/24"}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newApprovalEnv(t, "")
			b := e.balancer(t)
			rules := elbPath + "/l7policies/" + b.policy + "/rules"
			id := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, rules, `{"rule":`+c.rule+`}`), "rule", "id")
			e.rules.use(t, `{"id":"r","actions":["elb:l7rules:delete"]}`)
			path := elbPath + "/l7policies/" + b.policy
			asked := e.refused(t, approval.CodeNeeded, http.MethodDelete, path, "")
			if !slices.ContainsFunc(e.waiting(t), func(x approval.Target) bool { return x.ID == id && x.Name == c.shown }) {
				t.Fatalf("%q is not shown in %+v", c.shown, e.waiting(t))
			}
			e.approve(t, asked)
			e.must(t, http.StatusOK, http.MethodPut, rules+"/"+id, `{"rule":`+c.change+`}`)
			e.refused(t, approval.CodeNeeded, http.MethodDelete, path, "")
		})
	}
}
