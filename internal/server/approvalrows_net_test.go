package server

var netAlong = map[string]alongCase{
	"nat:dnatRules:create": {takes: alongCall{"", "/v2/p/dnat_rules", `{}`}},
	"nat:dnatRules:update": {
		takes: alongCall{"nat:r:a:dnatRule:x", "/v2/p/dnat_rules/x", `{"dnat_rule":{"floating_ip_id":"e"}}`},
		not:   []alongCall{{"nat:r:a:dnatRule:x", "/v2/p/dnat_rules/x", `{"dnat_rule":{"description":"d"}}`}},
		also:  []alongCall{{"nat:r:a:dnatRule:x", "/v2/p/dnat_rules/x", `{"dnat_rule":{"global_eip_id":"e"}}`}},
	},
	"nat:snatRules:create": {takes: alongCall{"", "/v2/p/snat_rules", `{}`}},
	"nat:snatRules:update": {
		takes: alongCall{"nat:r:a:snatRule:x", "/v2/p/snat_rules/x", `{"snat_rule":{"public_ip_address":"1.2.3.4"}}`},
		not:   []alongCall{{"nat:r:a:snatRule:x", "/v2/p/snat_rules/x", `{"snat_rule":{"description":"d"}}`}},
		also:  []alongCall{{"nat:r:a:snatRule:x", "/v2/p/snat_rules/x", `{"snat_rule":{"global_eip_id":"e"}}`}},
	},
	"vpc:securityGroups:delete": {takes: alongCall{"vpc:r:a:securityGroup:x", "/v1/p/security-groups/x", ""}},
}
