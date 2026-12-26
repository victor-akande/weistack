package server

var ctsAlong = map[string]alongCase{
	"cts:tracker:create": {
		takes: alongCall{"", "/v3/p/tracker", `{"obs_info":{"bucket_name":"b","is_obs_created":true}}`},
		not:   []alongCall{{"", "/v3/p/tracker", `{"obs_info":{"bucket_name":"b"}}`}},
	},
	"cts:tracker:update": {
		takes: alongCall{"", "/v3/p/tracker", `{"obs_info":{"bucket_name":"b","is_obs_created":true}}`},
		not:   []alongCall{{"", "/v3/p/tracker", `{"obs_info":{"bucket_name":"b"}}`}},
	},
}
