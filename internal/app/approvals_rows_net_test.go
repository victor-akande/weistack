package app

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/services/eip"
	"github.com/victor-akande/weistack/internal/services/vpc"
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

func (e approvalEnv) eipAt(t *testing.T, addr string) (id, gotAddr string) {
	t.Helper()
	const base = "/vpc/v1/" + approvalProject + "/publicips"
	out := e.must(t, http.StatusOK, http.MethodPost, base,
		`{"publicip":{"type":"5_bgp","ip_address":"`+addr+`"},"bandwidth":{"name":"b","size":1,"share_type":"PER"}}`)
	id = jsonField(t, out, "publicip", "id")
	e.await(t, base+"/"+id, `"status":"DOWN"`)
	return id, jsonField(t, out, "publicip", "public_ip_address")
}

// Deleting a security group deletes its own rules and other groups' rules
// that reference it. Adding a referencing rule after approval requires a
// new approval, and a rule limited to one security group rule holds back
// only the group that removes it.
func TestDeletingAGroupNeedsTheRuleRule(t *testing.T) {
	t.Parallel()
	const (
		v1 = "/vpc/v1/" + approvalProject
		v3 = "/vpc/v3/" + approvalProject + "/vpc"
	)

	for _, ver := range []struct {
		name string
		base string
	}{
		{"v1", v1 + "/security-groups/"},
		{"v3", v3 + "/security-groups/"},
	} {
		t.Run(ver.name, func(t *testing.T) {
			t.Parallel()
			e := newApprovalEnv(t, `{"id":"sg-rules","actions":["vpc:securityGroupRules:delete"]}`)
			makeGroup := func(name string) string {
				return jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, v3+"/security-groups",
					`{"security_group":{"name":"`+name+`"}}`), "security_group", "id")
			}
			web := makeGroup("web")
			db := makeGroup("database")
			sshRule := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, v3+"/security-group-rules",
				`{"security_group_rule":{"security_group_id":"`+web+`","direction":"ingress","protocol":"tcp","multiport":"22","remote_ip_prefix":"0.0.0.0/0"}}`),
				"security_group_rule", "id")

			path := ver.base + web
			asked := e.refused(t, approval.CodeNeeded, http.MethodDelete, path, "")
			firstID := waitsAs(asked)
			got := e.waiting(t)
			if !slices.ContainsFunc(got, func(x approval.Target) bool {
				return x.ID == sshRule && x.Name == "in tcp 22 from 0.0.0.0/0, of group web" && slices.Equal(x.Rules, []string{"sg-rules"})
			}) {
				t.Fatalf("first waiting targets missing ssh rule name: %+v", got)
			}

			// Approve, then add a rule in database referencing web: must re-ask and show the new rule.
			e.approve(t, asked)
			lateRule := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, v3+"/security-group-rules",
				`{"security_group_rule":{"security_group_id":"`+db+`","direction":"ingress","protocol":"tcp","multiport":"5432","remote_group_id":"`+web+`"}}`),
				"security_group_rule", "id")

			again := e.refused(t, approval.CodeNeeded, http.MethodDelete, path, "")
			if waitsAs(again) == firstID {
				t.Fatalf("adding a referencing rule reused approval %s", firstID)
			}
			got2 := e.waiting(t)
			if !slices.ContainsFunc(got2, func(x approval.Target) bool {
				return x.ID == lateRule && x.Name == "in tcp 5432 from group web, of another group, database ("+db+")"
			}) {
				t.Fatalf("second waiting targets missing late rule: %+v", got2)
			}
			// Nothing deleted while held back.
			if _, ok := e.resources(t)[inventory.VPCSecurityGroups.String()+" "+web]; !ok {
				t.Fatal("web group deleted while held back")
			}

			// Approve the updated set: group and all rules (including lateRule) are removed.
			e.approve(t, again)
			if code, out := e.call(http.MethodDelete, path, ""); code != http.StatusNoContent {
				t.Fatalf("approved delete: %d %s", code, out)
			}
			res := e.resources(t)
			if _, ok := res[inventory.VPCSecurityGroups.String()+" "+web]; ok {
				t.Error("web group still exists after approved delete")
			}
			if _, ok := res[inventory.VPCSecurityGroupRules.String()+" "+lateRule]; ok {
				t.Error("late referencing rule still exists after approved delete")
			}
		})
	}

	t.Run("rule limited to one security group rule", func(t *testing.T) {
		t.Parallel()
		e := newApprovalEnv(t, "")
		makeGroup := func(name string) string {
			return jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, v3+"/security-groups",
				`{"security_group":{"name":"`+name+`"}}`), "security_group", "id")
		}
		g1, g2 := makeGroup("app"), makeGroup("other")
		protected := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, v3+"/security-group-rules",
			`{"security_group_rule":{"security_group_id":"`+g1+`","direction":"ingress","protocol":"tcp","multiport":"443","remote_ip_prefix":"0.0.0.0/0"}}`),
			"security_group_rule", "id")

		urn := vpc.SecurityGroupRuleURN("ap-southeast-1", e.account.ID, protected)
		e.rules.use(t, `{"id":"one-rule","actions":["vpc:securityGroupRules:delete"],"resources":["`+urn+`"]}`)
		e.refused(t, approval.CodeNeeded, http.MethodDelete, v3+"/security-groups/"+g1, "")
		if code, out := e.call(http.MethodDelete, v3+"/security-groups/"+g2, ""); code != http.StatusNoContent {
			t.Fatalf("unmatched group delete: %d %s", code, out)
		}
	})
}

// All five NAT paths that hold an EIP obey a rule on
// eip:publicIps:associateInstance (including a rule limited to one EIP),
// leave no EIP held on refusal, and show "takes no other EIP" on updates
// that attach no new EIP.
func TestNatRuleNeedsTheAttachRule(t *testing.T) {
	t.Parallel()

	t.Run("all five paths and resource-limited rule", func(t *testing.T) {
		t.Parallel()
		e := newApprovalEnv(t, "")
		const vpcBase = "/vpc/v1/" + approvalProject
		vpcID := jsonField(t, e.must(t, http.StatusOK, http.MethodPost, vpcBase+"/vpcs",
			`{"vpc":{"name":"nat-n","cidr":"192.168.0.0/16"}}`), "vpc", "id")
		e.await(t, vpcBase+"/vpcs/"+vpcID, `"status":"OK"`)
		subnet1 := jsonField(t, e.must(t, http.StatusOK, http.MethodPost, vpcBase+"/subnets",
			`{"subnet":{"name":"s1","cidr":"192.168.1.0/24","gateway_ip":"192.168.1.1","vpc_id":"`+vpcID+`"}}`), "subnet", "id")
		e.await(t, vpcBase+"/subnets/"+subnet1, `"status":"ACTIVE"`)
		subnet2 := jsonField(t, e.must(t, http.StatusOK, http.MethodPost, vpcBase+"/subnets",
			`{"subnet":{"name":"s2","cidr":"192.168.2.0/24","gateway_ip":"192.168.2.1","vpc_id":"`+vpcID+`"}}`), "subnet", "id")
		e.await(t, vpcBase+"/subnets/"+subnet2, `"status":"ACTIVE"`)

		gw1 := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, natPath+"/nat_gateways",
			`{"nat_gateway":{"name":"gw1","router_id":"`+vpcID+`","internal_network_id":"`+subnet1+`","spec":"1"}}`), "nat_gateway", "id")
		gw2 := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, natPath+"/nat_gateways",
			`{"nat_gateway":{"name":"gw2","router_id":"`+vpcID+`","internal_network_id":"`+subnet2+`","spec":"1"}}`), "nat_gateway", "id")
		e.finish(t)

		eip1, addr1 := e.eipAt(t, "192.0.2.40")
		eip2, addr2 := e.eipAt(t, "192.0.2.41")
		eip3, _ := e.eipAt(t, "192.0.2.42")
		eip4, _ := e.eipAt(t, "192.0.2.43")
		eip5, _ := e.eipAt(t, "192.0.2.44")
		eip6, _ := e.eipAt(t, "192.0.2.45")

		e.rules.use(t, `{"id":"eips","actions":["eip:publicIps:associateInstance"]}`)

		// 1. Create SNAT rule.
		snatCreateBody := `{"snat_rule":{"nat_gateway_id":"` + gw1 + `","network_id":"` + subnet1 + `","floating_ip_id":"` + eip1 + `"}}`
		asked := e.refused(t, approval.CodeNeeded, http.MethodPost, natPath+"/snat_rules", snatCreateBody)
		if got := attached(e.resources(t)[inventory.EIPPublicIPs.String()+" "+eip1]); got != "" {
			t.Fatalf("eip1 attached on refused SNAT create: %q", got)
		}
		e.approve(t, asked)
		snatID := jsonField(t, func() string {
			code, out := e.call(http.MethodPost, natPath+"/snat_rules", snatCreateBody)
			if code != http.StatusCreated {
				t.Fatalf("approved SNAT create: %d %s", code, out)
			}
			return out
		}(), "snat_rule", "id")
		e.finish(t)

		// 2. Update SNAT rule by address: keeping addr1 and adding addr2 shows ONLY eip2.
		snatUpdateBody := `{"snat_rule":{"nat_gateway_id":"` + gw1 + `","public_ip_address":"` + addr1 + `,` + addr2 + `"}}`
		asked = e.refused(t, approval.CodeNeeded, http.MethodPut, natPath+"/snat_rules/"+snatID, snatUpdateBody)
		got := e.waiting(t)
		if slices.ContainsFunc(got, func(x approval.Target) bool { return x.ID == eip1 }) {
			t.Errorf("already-held eip1 was shown as newly attached: %+v", got)
		}
		if !slices.ContainsFunc(got, func(x approval.Target) bool {
			return x.ID == eip2 && x.Name == addr2 && x.Effect == approval.EffectAttached
		}) {
			t.Errorf("new eip2 missing from waiting targets: %+v", got)
		}
		if a := attached(e.resources(t)[inventory.EIPPublicIPs.String()+" "+eip2]); a != "" {
			t.Fatalf("eip2 attached on refused SNAT update: %q", a)
		}
		e.approve(t, asked)
		if code, out := e.call(http.MethodPut, natPath+"/snat_rules/"+snatID, snatUpdateBody); code != http.StatusOK {
			t.Fatalf("approved SNAT update: %d %s", code, out)
		}

		// Description-only SNAT update is not held back by eip:publicIps:associateInstance.
		if code, out := e.call(http.MethodPut, natPath+"/snat_rules/"+snatID,
			`{"snat_rule":{"nat_gateway_id":"`+gw1+`","description":"ok"}}`); code != http.StatusOK {
			t.Fatalf("SNAT description update under attach rule: %d %s", code, out)
		}

		// 3. Create single DNAT rule.
		dnatBody := `{"dnat_rule":{"nat_gateway_id":"` + gw1 + `","private_ip":"192.168.1.50","protocol":"tcp","internal_service_port":80,"external_service_port":8080,"floating_ip_id":"` + eip3 + `"}}`
		asked = e.refused(t, approval.CodeNeeded, http.MethodPost, natPath+"/dnat_rules", dnatBody)
		if a := attached(e.resources(t)[inventory.EIPPublicIPs.String()+" "+eip3]); a != "" {
			t.Fatalf("eip3 attached on refused DNAT create: %q", a)
		}
		e.approve(t, asked)
		dnatID := jsonField(t, func() string {
			code, out := e.call(http.MethodPost, natPath+"/dnat_rules", dnatBody)
			if code != http.StatusCreated {
				t.Fatalf("approved DNAT create: %d %s", code, out)
			}
			return out
		}(), "dnat_rule", "id")
		e.finish(t)

		// 4. Update DNAT rule to eip4.
		dnatUpdBody := `{"dnat_rule":{"nat_gateway_id":"` + gw1 + `","floating_ip_id":"` + eip4 + `"}}`
		asked = e.refused(t, approval.CodeNeeded, http.MethodPut, natPath+"/dnat_rules/"+dnatID, dnatUpdBody)
		if a := attached(e.resources(t)[inventory.EIPPublicIPs.String()+" "+eip4]); a != "" {
			t.Fatalf("eip4 attached on refused DNAT update: %q", a)
		}
		e.approve(t, asked)
		if code, out := e.call(http.MethodPut, natPath+"/dnat_rules/"+dnatID, dnatUpdBody); code != http.StatusOK {
			t.Fatalf("approved DNAT update: %d %s", code, out)
		}

		// Description-only DNAT update is not held back by eip:publicIps:associateInstance.
		if code, out := e.call(http.MethodPut, natPath+"/dnat_rules/"+dnatID,
			`{"dnat_rule":{"nat_gateway_id":"`+gw1+`","description":"ok"}}`); code != http.StatusOK {
			t.Fatalf("DNAT description update under attach rule: %d %s", code, out)
		}

		// 5. Batch create 3 DNAT rules across 2 gateways: refused holds NO EIP.
		batchBody := `{"dnat_rules":[` +
			`{"nat_gateway_id":"` + gw1 + `","private_ip":"192.168.1.60","protocol":"tcp","internal_service_port":81,"external_service_port":8081,"floating_ip_id":"` + eip3 + `"},` +
			`{"nat_gateway_id":"` + gw1 + `","private_ip":"192.168.1.61","protocol":"tcp","internal_service_port":82,"external_service_port":8082,"floating_ip_id":"` + eip5 + `"},` +
			`{"nat_gateway_id":"` + gw2 + `","private_ip":"192.168.2.62","protocol":"tcp","internal_service_port":83,"external_service_port":8083,"floating_ip_id":"` + eip6 + `"}` +
			`]}`
		asked = e.refused(t, approval.CodeNeeded, http.MethodPost, natPath+"/dnat_rules/batch", batchBody)
		for _, id := range []string{eip3, eip5, eip6} {
			if a := attached(e.resources(t)[inventory.EIPPublicIPs.String()+" "+id]); a != "" {
				t.Errorf("EIP %s attached on refused batch DNAT create: %q", id, a)
			}
		}
		e.approve(t, asked)
		if code, out := e.call(http.MethodPost, natPath+"/dnat_rules/batch", batchBody); code != http.StatusCreated {
			t.Fatalf("approved batch DNAT create: %d %s", code, out)
		}

		// global_eip_id answers 501 before any approval hold.
		if code, out := e.call(http.MethodPost, natPath+"/snat_rules",
			`{"snat_rule":{"nat_gateway_id":"`+gw1+`","network_id":"`+subnet1+`","global_eip_id":"geip-1"}}`); code != http.StatusNotImplemented {
			t.Fatalf("global_eip_id SNAT create = %d %s, want 501", code, out)
		}

		// A rule limited to one EIP URN holds back only calls attaching that EIP.
		eipProtected, _ := e.eipAt(t, "192.0.2.46")
		eipFree, _ := e.eipAt(t, "192.0.2.47")
		urn := eip.PublicIPURN("ap-southeast-1", e.account.ID, eipProtected)
		e.rules.use(t, `{"id":"one-eip","actions":["eip:publicIps:associateInstance"],"resources":["`+urn+`"]}`)
		e.refused(t, approval.CodeNeeded, http.MethodPost, natPath+"/dnat_rules",
			`{"dnat_rule":{"nat_gateway_id":"`+gw2+`","private_ip":"192.168.2.70","protocol":"tcp","internal_service_port":84,"external_service_port":8084,"floating_ip_id":"`+eipProtected+`"}}`)
		if code, out := e.call(http.MethodPost, natPath+"/dnat_rules",
			`{"dnat_rule":{"nat_gateway_id":"`+gw2+`","private_ip":"192.168.2.71","protocol":"tcp","internal_service_port":85,"external_service_port":8085,"floating_ip_id":"`+eipFree+`"}}`); code != http.StatusCreated {
			t.Fatalf("unmatched EIP DNAT create: %d %s", code, out)
		}
	})

	t.Run("updates with no new EIP show takes no other EIP", func(t *testing.T) {
		t.Parallel()
		e := newApprovalEnv(t, `{"id":"nat-upd","actions":["nat:snatRules:update","nat:dnatRules:update"]}`)
		n := e.nat(t)
		snatID := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, natPath+"/snat_rules",
			`{"snat_rule":{"nat_gateway_id":"`+n.gateway+`","network_id":"`+n.subnet+`","floating_ip_id":"`+n.spare+`"}}`), "snat_rule", "id")
		eip2, _ := e.eipAt(t, "198.51.100.40")
		dnatID := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, natPath+"/dnat_rules",
			`{"dnat_rule":{"nat_gateway_id":"`+n.gateway+`","private_ip":"10.0.0.60","protocol":"tcp","internal_service_port":80,"external_service_port":8080,"floating_ip_id":"`+eip2+`"}}`), "dnat_rule", "id")
		e.finish(t)

		for _, tc := range []struct {
			name, path, body string
		}{
			{"snat description", natPath + "/snat_rules/" + snatID, `{"snat_rule":{"nat_gateway_id":"` + n.gateway + `","description":"d"}}`},
			{"dnat description", natPath + "/dnat_rules/" + dnatID, `{"dnat_rule":{"nat_gateway_id":"` + n.gateway + `","description":"d"}}`},
		} {
			asked := e.refused(t, approval.CodeNeeded, http.MethodPut, tc.path, tc.body)
			id := waitsAs(asked)
			var details approvalDetailResp
			if err := json.Unmarshal([]byte(e.must(t, http.StatusOK, http.MethodGet, "/_weistack/approvals/"+id+"/details", "")), &details); err != nil {
				t.Fatal(err)
			}
			prompt := approvalPrompt(details)
			if !strings.Contains(prompt, "takes no other EIP") {
				t.Errorf("%s: approve prompt missing %q:\n%s", tc.name, "takes no other EIP", prompt)
			}
			e.approve(t, asked)
			if code, out := e.call(http.MethodPut, tc.path, tc.body); code != http.StatusOK {
				t.Fatalf("%s approved: %d %s", tc.name, code, out)
			}
		}
	})
}

// If an EIP is deleted and its address is given to a new EIP between
// approval and use, updating an SNAT rule by that address requires a new
// approval and holds nothing in the meantime.
func TestAddressGivenToAnotherEIP(t *testing.T) {
	t.Parallel()
	const eipBase = "/vpc/v1/" + approvalProject + "/publicips"
	e := newApprovalEnv(t, `{"id":"nat","actions":["nat:snatRules:update"]}`)
	vpcID, subnet := e.network(t)
	rule, gateway := e.snatRule(t, vpcID, subnet)

	const reusedAddr = "203.0.113.50"
	firstEIP, _ := e.eipAt(t, reusedAddr)
	path := natPath + "/snat_rules/" + rule
	body := `{"snat_rule":{"nat_gateway_id":"` + gateway + `","public_ip_address":"` + reusedAddr + `"}}`

	asked := e.refused(t, approval.CodeNeeded, http.MethodPut, path, body)
	firstID := waitsAs(asked)
	if !slices.ContainsFunc(e.waiting(t), func(x approval.Target) bool { return x.ID == firstEIP && x.Name == reusedAddr }) {
		t.Fatalf("first approval did not list %s: %+v", firstEIP, e.waiting(t))
	}
	e.approve(t, asked)

	// Delete firstEIP and allocate a brand-new EIP with the exact same address.
	e.must(t, http.StatusNoContent, http.MethodDelete, eipBase+"/"+firstEIP, "")
	secondEIP, gotAddr := e.eipAt(t, reusedAddr)
	if secondEIP == firstEIP || gotAddr != reusedAddr {
		t.Fatalf("recreated EIP = (%s, %s), want new ID at %s", secondEIP, gotAddr, reusedAddr)
	}

	// Retry must fail with a new 0901 naming secondEIP, and secondEIP must not be held.
	again := e.refused(t, approval.CodeNeeded, http.MethodPut, path, body)
	if waitsAs(again) == firstID {
		t.Fatalf("reused approval %s after EIP address was reassigned", firstID)
	}
	if !slices.ContainsFunc(e.waiting(t), func(x approval.Target) bool { return x.ID == secondEIP && x.Name == reusedAddr }) {
		t.Fatalf("second approval did not list %s: %+v", secondEIP, e.waiting(t))
	}
	if a := attached(e.resources(t)[inventory.EIPPublicIPs.String()+" "+secondEIP]); a != "" {
		t.Fatalf("secondEIP attached despite refusal: %q", a)
	}

	// Approving the new set succeeds and attaches secondEIP.
	e.approve(t, again)
	if code, out := e.call(http.MethodPut, path, body); code != http.StatusOK {
		t.Fatalf("approved retry with secondEIP: %d %s", code, out)
	}
	if a := attached(e.resources(t)[inventory.EIPPublicIPs.String()+" "+secondEIP]); a == "" {
		t.Fatal("secondEIP not attached after approved update")
	}
}

// rules test reports AlsoHolds lines for security group deletes and NAT
// rule EIP attachments, and no longer marks any of them as unapprovable.
func TestNetRulesTest(t *testing.T) {
	t.Parallel()
	rs, err := approval.ParseRules([]byte(`{"version":1,"rules":[
		{"id":"parts","actions":["vpc:securityGroupRules:delete","eip:publicIps:associateInstance"]},
		{"id":"calls","actions":["vpc:securityGroups:delete","nat:snatRules:create","nat:snatRules:update","nat:dnatRules:create","nat:dnatRules:update"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	got := formatRulesAnalysis(approval.Analyze(rs, rulesOptions(approval.Starter(), "the starter")), false)
	for _, want := range []string{
		"  also holds back: vpc:securityGroups:delete, when it takes rules along (vpc:securityGroupRules:delete)\n",
		"  also holds back: nat:dnatRules:create, when it attaches an EIP (eip:publicIps:associateInstance)\n",
		"  also holds back: nat:dnatRules:update, when it attaches an EIP (eip:publicIps:associateInstance)\n",
		"  also holds back: nat:snatRules:create, when it attaches an EIP (eip:publicIps:associateInstance)\n",
		"  also holds back: nat:snatRules:update, when it attaches an EIP (eip:publicIps:associateInstance)\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("rules test output missing %q:\n%s", want, got)
		}
	}
	for _, action := range []string{
		"vpc:securityGroups:delete",
		"nat:snatRules:create", "nat:snatRules:update",
		"nat:dnatRules:create", "nat:dnatRules:update",
	} {
		if strings.Contains(got, "cannot be approved: "+action) {
			t.Errorf("%s still marked cannot be approved:\n%s", action, got)
		}
	}
}

// TestNatUpdateSaysWhatItLetsGo: the person sees which EIPs a rule gives up,
// and an EIP that the rule gets after the approval is not given up with them.
func TestNatUpdateSaysWhatItLetsGo(t *testing.T) {
	t.Parallel()
	e := newApprovalEnv(t, "")
	n := e.nat(t)
	keep, keepAddr := e.eipAt(t, "192.0.2.40")
	drop, dropAddr := e.eipAt(t, "192.0.2.42")
	_, lateAddr := e.eipAt(t, "192.0.2.43")
	snat := natPath + "/snat_rules/" + jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, natPath+"/snat_rules",
		`{"snat_rule":{"nat_gateway_id":"`+n.gateway+`","network_id":"`+n.subnet+`","floating_ip_id":"`+keep+`,`+drop+`"}}`), "snat_rule", "id")
	d1, d1Addr := e.eipAt(t, "192.0.2.50")
	d2, _ := e.eipAt(t, "192.0.2.51")
	d3, _ := e.eipAt(t, "192.0.2.52")
	dnat := natPath + "/dnat_rules/" + jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, natPath+"/dnat_rules", `{"dnat_rule":`+n.dnat(d1)+`}`), "dnat_rule", "id")
	e.finish(t)

	snatTo := func(addrs string) string {
		return `{"snat_rule":{"nat_gateway_id":"` + n.gateway + `","public_ip_address":"` + addrs + `"}}`
	}
	dnatTo := func(id string) string {
		return `{"dnat_rule":{"nat_gateway_id":"` + n.gateway + `","floating_ip_id":"` + id + `"}}`
	}
	for _, c := range []struct{ name, path, body, shown, change, undo string }{
		{"snat keeps one", snat, snatTo(keepAddr), "takes no other EIP, lets go of " + dropAddr, snatTo(keepAddr + "," + dropAddr + "," + lateAddr), snatTo(keepAddr + "," + dropAddr)},
		{"snat takes another", snat, snatTo(lateAddr), keepAddr + ", " + dropAddr, snatTo(keepAddr), ""},
		{"dnat takes another", dnat, dnatTo(d2), d1Addr, dnatTo(d3), ""},
	} {
		e.rules.use(t, `{"id":"r","actions":["nat:snatRules:update","nat:dnatRules:update"]}`)
		asked := e.refused(t, approval.CodeNeeded, http.MethodPut, c.path, c.body)
		if !slices.ContainsFunc(e.waiting(t), func(x approval.Target) bool { return x.Name == c.shown }) {
			t.Errorf("%s: %q is not shown in %+v", c.name, c.shown, e.waiting(t))
		}
		e.approve(t, asked)
		// Somebody else changes what the rule holds.
		if code, out := e.do(e.admin, http.MethodPut, c.path, c.change); code != http.StatusOK {
			t.Fatalf("%s: change: %d %s", c.name, code, out)
		}
		again := e.refused(t, approval.CodeNeeded, http.MethodPut, c.path, c.body)
		if waitsAs(again) == waitsAs(asked) {
			t.Errorf("%s: the old approval still counts", c.name)
		}
		if c.undo != "" {
			e.rules.use(t, "")
			e.must(t, http.StatusOK, http.MethodPut, c.path, c.undo)
		}
	}
}
