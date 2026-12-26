package app

import (
	"net/http"
	"slices"
	"testing"
)

const natPath = "/nat/v2/" + approvalProject

// netCases are those of security groups and NAT rules.
var netCases = map[string]alongCase{
	"delete a security group, v1": deleteGroup("/vpc/v1/" + approvalProject + "/security-groups/"),
	"delete a security group, v3": deleteGroup("/vpc/v3/" + approvalProject + "/vpc/security-groups/"),
	"make an SNAT rule": natCase("nat:snatRules:create", "made nat.snatRules", func(n testNAT) (string, string, string) {
		return http.MethodPost, "/snat_rules", `{"snat_rule":{"nat_gateway_id":"` + n.gateway + `","network_id":"` + n.subnet + `","floating_ip_id":"` + n.spare + `"}}`
	}),
	"make a DNAT rule": natCase("nat:dnatRules:create", "made nat.dnatRules", func(n testNAT) (string, string, string) {
		return http.MethodPost, "/dnat_rules", `{"dnat_rule":` + n.dnat(n.spare) + `}`
	}),
	"make DNAT rules in a batch": natCase("nat:dnatRules:create", "made nat.dnatRules", func(n testNAT) (string, string, string) {
		return http.MethodPost, "/dnat_rules/batch", `{"dnat_rules":[` + n.dnat(n.spare) + `]}`
	}),
	"change an SNAT rule's address": {
		checked: "nat:snatRules:update", on: []string{"eip:publicIps:associateInstance"}, takes: []string{"attached vpc.publicips"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			vpc, subnet := e.network(t)
			rule, gateway := e.snatRule(t, vpc, subnet)
			old := e.must(t, http.StatusOK, http.MethodGet, natPath+"/snat_rules/"+rule, "")
			_, address := e.eip(t)
			return http.MethodPut, natPath + "/snat_rules/" + rule, `{"snat_rule":{"nat_gateway_id":"` + gateway + `","public_ip_address":"` +
				jsonField(t, old, "snat_rule", "floating_ip_address") + `,` + address + `"}}`, nil
		},
	},
	"change a DNAT rule's EIP": {
		checked: "nat:dnatRules:update", on: []string{"eip:publicIps:associateInstance"},
		takes: []string{"attached vpc.publicips", "released vpc.publicips"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			n := e.nat(t)
			first, _ := e.eip(t)
			rule := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, natPath+"/dnat_rules", `{"dnat_rule":`+n.dnat(first)+`}`), "dnat_rule", "id")
			return http.MethodPut, natPath + "/dnat_rules/" + rule, `{"dnat_rule":` + n.dnat(n.spare) + `}`, nil
		},
	},
}

func deleteGroup(base string) alongCase {
	return alongCase{
		checked: "vpc:securityGroups:delete", on: []string{"vpc:securityGroupRules:delete"},
		// Four rules that it was made with, and one of the other group.
		takes: append(slices.Repeat([]string{"gone vpc.securityGroupRules"}, 5), "gone vpc.securityGroups"),
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			const v3 = "/vpc/v3/" + approvalProject + "/vpc"
			group := func(name string) string {
				return jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, v3+"/security-groups", `{"security_group":{"name":"`+name+`"}}`), "security_group", "id")
			}
			web, database := group("web"), group("database")
			// A rule of another group that names this one goes too.
			e.must(t, http.StatusCreated, http.MethodPost, v3+"/security-group-rules", `{"security_group_rule":{"security_group_id":"`+database+
				`","direction":"ingress","protocol":"tcp","multiport":"5432","remote_group_id":"`+web+`"}}`)
			return http.MethodDelete, base + web, "", nil
		},
	}
}

// testNAT is a gateway, and an EIP that nothing has.
type testNAT struct{ gateway, subnet, spare string }

func (e approvalEnv) nat(t *testing.T) testNAT {
	t.Helper()
	vpc, subnet := e.network(t)
	id := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, natPath+"/nat_gateways",
		`{"nat_gateway":{"name":"n","router_id":"`+vpc+`","internal_network_id":"`+subnet+`","spec":"1"}}`), "nat_gateway", "id")
	e.finish(t)
	eip, _ := e.eip(t)
	return testNAT{id, subnet, eip}
}

func (n testNAT) dnat(eip string) string {
	return `{"nat_gateway_id":"` + n.gateway + `","private_ip":"10.0.0.50","protocol":"tcp","internal_service_port":80,"external_service_port":8080,"floating_ip_id":"` + eip + `"}`
}

// natCase makes a rule that takes the spare EIP.
func natCase(checked, made string, request func(testNAT) (method, path, body string)) alongCase {
	return alongCase{
		checked: checked, on: []string{"eip:publicIps:associateInstance"}, takes: []string{"attached vpc.publicips", made},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			method, path, body := request(e.nat(t))
			return method, natPath + path, body, nil
		},
	}
}
