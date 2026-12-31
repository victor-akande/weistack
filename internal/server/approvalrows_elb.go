package server

// elbRows are those of load balancers. The service lists what goes; a
// condition here only says that it depends on the request.
var elbRows = approvalRows{
	holds: map[string]taken{
		"elb:l7policies:delete": {actions: []string{"elb:l7rules:delete"}},
		"elb:l7policies:update": {actions: []string{"elb:l7rules:delete"}, inBody: []string{"rules"}},
		"elb:listeners:delete":  {actions: []string{"elb:l7policies:delete", "elb:l7rules:delete"}, when: forced},
		"elb:loadbalancers:create": {
			// The id is that of a shared bandwidth, for a new EIP.
			actions: []string{"eip:publicIps:associateInstance", "eip:bandwidths:insertPublicIps"}, inBody: []string{"publicip_ids", "id"},
		},
		"elb:loadbalancers:delete": {actions: []string{
			"elb:listeners:delete", "elb:l7policies:delete", "elb:l7rules:delete",
			"elb:pools:delete", "elb:members:delete", "elb:healthmonitors:delete",
		}, when: forced},
		"elb:pools:delete": {actions: []string{"elb:members:delete", "elb:healthmonitors:delete"}, when: forced},
	},
}
