package server

// coreRows are those of a server's delete, disks, EIPs and users. The
// services list what goes; a condition here only says that it depends on the
// request.
var coreRows = approvalRows{
	along: map[string]taken{
		"iam:policies:createVersionV5": {actions: []string{"iam:policies:setDefaultVersionV5"}, when: setsDefault},
	},
	holds: map[string]taken{
		"ecs:cloudServers:deleteServers": {actions: []string{"evs:volumes:delete", "evs:snapshots:delete", "eip:publicIps:delete", "eip:bandwidths:delete"}},

		"evs:volumes:create": {actions: []string{"ecs:cloudServers:attach"}, inBody: []string{"server_id"}},
		"evs:volumes:delete": {actions: []string{"evs:snapshots:delete"}},

		"eip:bandwidths:insertPublicIps": {actions: []string{"eip:bandwidths:delete"}},
		"eip:publicIps:create": {
			// The id is that of a shared bandwidth.
			actions: []string{"eip:publicIps:associateInstance", "eip:bandwidths:insertPublicIps"}, inBody: []string{"port_id", "id"},
		},
		"eip:publicIps:delete": {actions: []string{"eip:bandwidths:delete"}},
		"eip:publicIps:update": {
			actions: []string{"eip:publicIps:associateInstance", "eip:publicIps:disassociateInstance"},
			inBody:  []string{"port_id", "associate_instance_type", "associate_instance_id"},
		},

		"iam:users:delete":       {actions: []string{"iam::deleteAccessKey"}},
		"iam:users:deleteUserV5": {actions: []string{"iam:credentials:deleteCredentialV5"}},
	},
}
