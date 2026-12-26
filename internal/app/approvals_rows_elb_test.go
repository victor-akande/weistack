package app

import (
	"net/http"
	"strings"
	"testing"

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
