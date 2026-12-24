package nat

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/services/vpc"
)

// TestNATPermissionsAreScoped: creating gateways and transit subnets, and
// creating and deleting rules, is checked on every resource Huawei's action
// table requires (api-natgateway Permission). A statement limited to one of
// them applies: its Deny refuses, and an Allow of just these is enough.
func TestNATPermissionsAreScoped(t *testing.T) {
	t.Parallel()
	const eip1, eip2 = "11111111-1111-4111-8111-111111111101", "11111111-1111-4111-8111-111111111102"
	dnat := func(gw, port string) string {
		return `{"nat_gateway_id":"` + gw + `","private_ip":"10.0.1.50","internal_service_port":` + port + `,"protocol":"tcp","floating_ip_id":"` + eip2 + `","external_service_port":` + port + `}`
	}
	for _, tc := range []struct {
		name, action, method, path, body string
		want                             int
		resources                        []string // all the request needs
	}{
		{
			"create gateway", "natGateways:create", http.MethodPost, natV2("/nat_gateways"),
			`{"nat_gateway":{"name":"new","router_id":"$vpc","internal_network_id":"$subnet2","spec":"1"}}`, http.StatusCreated,
			[]string{"nat:*:*:gateway:*", "vpc:*:*:vpc:$vpc", "vpc:*:*:subnet:$subnet2"},
		},
		{
			"create private gateway", "privateNatGateways:create", http.MethodPost, natV3("/private-nat/gateways"),
			`{"gateway":{"name":"new","spec":"Small","downlink_vpcs":[{"virsubnet_id":"$subnet2"}]}}`, http.StatusCreated,
			[]string{"nat:*:*:privateGateway:*", "vpc:*:*:subnet:$subnet2"},
		},
		{
			"create transit subnet", "transitSubnets:create", http.MethodPost, natV3("/private-nat/transit-subnets"),
			`{"transit_subnet":{"name":"new","virsubnet_id":"$subnet2","virsubnet_project_id":"` + tagAuthProject + `"}}`, http.StatusCreated,
			[]string{"nat:*:*:transitSubnet:*", "vpc:*:*:subnet:$subnet2"},
		},
		{
			"create SNAT rule", "snatRules:create", http.MethodPost, natV2("/snat_rules"),
			`{"snat_rule":{"nat_gateway_id":"$gateway","cidr":"10.0.2.0/24","floating_ip_id":"` + eip1 + `"}}`, http.StatusCreated,
			[]string{"nat:*:*:gateway:$gateway", "nat:*:*:snatRule:*"},
		},
		{
			"delete SNAT rule", "snatRules:delete", http.MethodDelete, natV2("/nat_gateways/$gateway/snat_rules/$snat"), "", http.StatusNoContent,
			[]string{"nat:*:*:gateway:$gateway", "nat:*:*:snatRule:$snat"},
		},
		{
			"create DNAT rule", "dnatRules:create", http.MethodPost, natV2("/dnat_rules"),
			`{"dnat_rule":` + dnat("$gateway", "8080") + `}`, http.StatusCreated,
			[]string{"nat:*:*:gateway:$gateway", "nat:*:*:dnatRule:*"},
		},
		{
			"create DNAT rules", "dnatRules:create", http.MethodPost, natV2("/dnat_rules/batch"),
			`{"dnat_rules":[` + dnat("$gateway", "8080") + `,` + dnat("$gateway", "8081") + `]}`, http.StatusCreated,
			[]string{"nat:*:*:gateway:$gateway", "nat:*:*:dnatRule:*"},
		},
		{
			"delete DNAT rule", "dnatRules:delete", http.MethodDelete, natV2("/nat_gateways/$gateway/dnat_rules/$dnat"), "", http.StatusNoContent,
			[]string{"nat:*:*:gateway:$gateway", "nat:*:*:dnatRule:$dnat"},
		},
		{
			"create private SNAT rule", "privateNatSnatRules:create", http.MethodPost, natV3("/private-nat/snat-rules"),
			`{"snat_rule":{"gateway_id":"$private","cidr":"10.0.1.0/24","transit_ip_ids":["$transit"]}}`, http.StatusCreated,
			[]string{"nat:*:*:privateGateway:$private", "nat:*:*:privateTransitIp:$transit", "nat:*:*:privateSnatRule:*"},
		},
		{
			"create private DNAT rule", "privateNatDnatRules:create", http.MethodPost, natV3("/private-nat/dnat-rules"),
			`{"dnat_rule":{"gateway_id":"$private","private_ip_address":"10.0.1.50","transit_ip_id":"$transit","protocol":"any"}}`, http.StatusCreated,
			[]string{"nat:*:*:privateGateway:$private", "nat:*:*:privateTransitIp:$transit", "nat:*:*:privateDnatRule:*"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			g := newTagAuthRig(t, store.NewMemory())
			v, s1 := g.mustVPCAndSubnet(t, "v1", "10.0.0.0/16", "10.0.1.0/24", "10.0.1.1")
			_, transit := g.mustVPCAndSubnet(t, "v2", "10.21.0.0/16", "10.21.1.0/24", "10.21.1.1")
			s2, err := g.vpcSvc.CreateSubnet(t.Context(), tagAuthTenant, vpc.CreateSubnetOption{
				Name: "s2", CIDR: "10.0.2.0/24", GatewayIP: "10.0.2.1", VPCID: v.ID,
			})
			if err != nil {
				t.Fatal(err)
			}
			g.settle(t)
			gw := g.mustPublicGW(t, "gw", v.ID, s1.ID)
			snat, _, err := g.svc.createSnatRule(t.Context(), tagAuthTenant, createSnatRuleOption{NatGatewayID: gw.ID, NetworkID: &s1.ID, FloatingIPID: eip1})
			if err != nil {
				t.Fatal(err)
			}
			private := g.mustPrivateGW(t, "private", s1.ID)
			g.mustTransitSubnet(t, "transit", transit.ID)
			tip := g.mustTransitIP(t, transit.ID)
			code, out, _ := g.doNAT(t, natAllowAll, http.MethodPost, natV2("/dnat_rules"), `{"dnat_rule":`+dnat(gw.ID, "80")+`}`)
			if code != http.StatusCreated {
				t.Fatalf("create DNAT rule = %d %s", code, out)
			}
			g.settle(t)
			dnats, err := g.svc.dnatRules(tagAuthTenant).List(t.Context(), nil)
			if err != nil || len(dnats) != 1 {
				t.Fatalf("DNAT rules: %v %v", dnats, err)
			}
			expand := strings.NewReplacer("$vpc", v.ID, "$subnet2", s2.ID, "$gateway", gw.ID, "$snat", snat.ID, "$dnat", dnats[0].ID,
				"$private", private.ID, "$transit", tip.ID).Replace

			statement := func(effect string, resources ...string) string {
				return `{"Effect":"` + effect + `","Action":["nat:` + tc.action + `"],"Resource":["` + strings.Join(resources, `","`) + `"]}`
			}
			check := func(want int, statements string) {
				t.Helper()
				code, out, _ := g.doNAT(t, `{"Version":"5.0","Statement":[`+statements+`]}`, tc.method, expand(tc.path), expand(tc.body))
				if code != want {
					t.Errorf("with %s = %d %s, want %d", statements, code, out, want)
				}
			}
			all := make([]string, len(tc.resources))
			for i, r := range tc.resources {
				all[i] = expand(r)
			}
			for i, r := range all {
				check(http.StatusForbidden, statement("Allow", "*")+","+statement("Deny", r))
				check(http.StatusForbidden, statement("Allow", slices.Delete(slices.Clone(all), i, i+1)...))
			}
			check(tc.want, statement("Allow", all...))
		})
	}
}
