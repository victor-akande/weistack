package server

// netRows are those of security groups and NAT rules. The services list
// what goes; a condition here only says that it depends on the request.
var netRows = approvalRows{
	holds: map[string]taken{
		"nat:dnatRules:create": {actions: []string{"eip:publicIps:associateInstance"}},
		"nat:dnatRules:update": {actions: []string{"eip:publicIps:associateInstance"}, inBody: []string{"floating_ip_id"}},
		"nat:snatRules:create": {actions: []string{"eip:publicIps:associateInstance"}},
		"nat:snatRules:update": {actions: []string{"eip:publicIps:associateInstance"}, inBody: []string{"public_ip_address"}},

		"vpc:securityGroups:delete": {actions: []string{"vpc:securityGroupRules:delete"}},
	},
}
