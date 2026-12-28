package server

// kpsRows are those of key pairs, and of making a server, which can name
// one.
var kpsRows = approvalRows{
	refused: map[string]string{
		"ecs:serverKeypairs:create": "its body can name another resource, and not by an ID",

		"kps::deleteFailedTask": "without a task ID it deletes every failed task",
	},
	holds: map[string]taken{
		// Its publicip can name an EIP that exists, or a shared bandwidth.
		"ecs:cloudServers:createServers": {actions: []string{"eip:publicIps:associateInstance", "eip:bandwidths:insertPublicIps"}, inBody: []string{"publicip"}},
	},
}
