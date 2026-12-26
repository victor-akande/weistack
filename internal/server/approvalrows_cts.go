package server

// ctsRows are those of trackers and notifications.
var ctsRows = approvalRows{
	along: map[string]taken{
		// The bucket that the traces go to can be a new one.
		"cts:tracker:create": {actions: []string{"obs:bucket:createBucket"}, inBody: []string{"is_obs_created"}},
		"cts:tracker:update": {actions: []string{"obs:bucket:createBucket"}, inBody: []string{"is_obs_created"}},
	},
	refused: map[string]string{
		"cts:notification:create": "it names a topic and an agency by name",
		"cts:notification:delete": "its query names the notifications",
		"cts:notification:update": "its body names the notification",
		"cts:tracker:create":      "it names a bucket and an agency by name",
		"cts:tracker:delete":      "it names trackers by name, or all of them",
		"cts:tracker:update":      "it names a tracker, a bucket and an agency by name",
	},
}
