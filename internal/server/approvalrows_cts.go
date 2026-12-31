package server

// ctsRows are those of trackers and notifications. The service lists the
// bucket that a tracker makes.
var ctsRows = approvalRows{
	holds: map[string]taken{
		"cts:tracker:create": {actions: []string{"obs:bucket:createBucket"}, inBody: []string{"is_obs_created"}},
		"cts:tracker:update": {actions: []string{"obs:bucket:createBucket"}, inBody: []string{"is_obs_created"}},
	},
}
