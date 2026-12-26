package server

// kpsRows are those of key pairs, and of making a server, which can name
// one.
var kpsRows = approvalRows{
	along: map[string]taken{
		// Its publicip can name an EIP that exists, or a shared bandwidth.
		"ecs:cloudServers:createServers": {actions: []string{"eip:publicIps:associateInstance", "eip:bandwidths:insertPublicIps"}, inBody: []string{"publicip"}},
	},
	listed: map[string]string{
		"kps:SSHKeyPair:bind": "it binds the key pair later, by its name",
	},
	refused: map[string]string{
		"ecs:cloudServers:createServers": "it names a key pair by name",
		"ecs:serverKeypairs:create":      "its body can name another resource, and not by an ID",

		"kps::deleteFailedTask": "without a task ID it deletes every failed task",
	},
}
