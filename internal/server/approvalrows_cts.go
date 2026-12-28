package server

// ctsRows are those of trackers and notifications.
var ctsRows = approvalRows{
	along: map[string]taken{
		// The bucket that the traces go to can be a new one.
		"cts:tracker:create": {actions: []string{"obs:bucket:createBucket"}, inBody: []string{"is_obs_created"}},
		"cts:tracker:update": {actions: []string{"obs:bucket:createBucket"}, inBody: []string{"is_obs_created"}},
	},
	listed: map[string]string{
		"cts:notification:update": "it can name a topic by its name",
		"cts:tracker:update":      "it can name a bucket by its name",
	},
	refused: map[string]string{
		"cts:notification:create": "it names a topic and an agency by name",
		"cts:tracker:create":      "it names a bucket and an agency by name",
	},
}
