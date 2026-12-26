package server

// smnRows are those of topics.
var smnRows = approvalRows{
	along: map[string]taken{
		"smn:topic:delete": {actions: []string{"smn:topic:deleteSubscription"}},
	},
	listed: map[string]string{
		"smn:topic:publish": "it can name a template by name, and its recipients change",
	},
}
