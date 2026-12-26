package app

import (
	"net/http"
	"testing"
)

// ctsCases are those of trackers.
var ctsCases = map[string]alongCase{
	"make a tracker with a bucket": {
		checked: "cts:tracker:create", on: []string{"obs:bucket:createBucket"}, takes: []string{"made cts.trackers", "made obs.buckets"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			e.mustOBS(t, http.MethodPut, "/tracked", "")
			e.must(t, http.StatusOK, http.MethodGet, "/cts/v3/"+approvalProject+"/trackers", "") // the first use makes the system tracker
			return http.MethodPost, "/cts/v3/" + approvalProject + "/tracker",
				`{"tracker_type":"data","tracker_name":"objects","obs_info":{"bucket_name":"made-by-cts","is_obs_created":true},` +
					`"data_bucket":{"data_bucket_name":"tracked","data_event":["WRITE"]}}`, nil
		},
	},
	"change a tracker to a new bucket": {
		checked: "cts:tracker:update", on: []string{"obs:bucket:createBucket"}, takes: []string{"made obs.buckets"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			e.must(t, http.StatusOK, http.MethodGet, "/cts/v3/"+approvalProject+"/trackers", "")
			return http.MethodPut, "/cts/v3/" + approvalProject + "/tracker",
				`{"tracker_type":"system","tracker_name":"system","obs_info":{"bucket_name":"made-by-cts","is_obs_created":true}}`, nil
		},
	},
}
