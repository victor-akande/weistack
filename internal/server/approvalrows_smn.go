package server

// smnRows are those of topics. The service lists what goes with a topic.
var smnRows = approvalRows{
	holds: map[string]taken{
		"smn:topic:delete": {actions: []string{"smn:topic:deleteSubscription"}},
	},
}
