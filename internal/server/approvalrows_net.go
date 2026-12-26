package server

// netRows are those of security groups and NAT rules.
var netRows = approvalRows{
	along: map[string]taken{
		"nat:dnatRules:create": {actions: []string{"eip:publicIps:associateInstance"}},
		"nat:dnatRules:update": {actions: []string{"eip:publicIps:associateInstance"}, inBody: []string{"floating_ip_id", "global_eip_id"}},
		"nat:snatRules:create": {actions: []string{"eip:publicIps:associateInstance"}},
		"nat:snatRules:update": {actions: []string{"eip:publicIps:associateInstance"}, inBody: []string{"public_ip_address", "global_eip_id"}},

		"vpc:securityGroups:delete": {actions: []string{"vpc:securityGroupRules:delete"}},
	},
	listed: map[string]string{
		"nat:snatRules:update": "it can name an EIP by its address, which another EIP can take",
	},
}
