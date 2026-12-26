package server

const elbLB, elbListener, elbPool = "elb:r:a:loadbalancer:x", "elb:r:a:listener:x", "elb:r:a:pool:x"

var elbAlong = map[string]alongCase{
	"elb:l7policies:delete": {takes: alongCall{"elb:r:a:l7policy:x", "/v3/p/elb/l7policies/x", ""}},
	"elb:l7policies:update": {
		takes: alongCall{"elb:r:a:l7policy:x", "/v3/p/elb/l7policies/x", `{"l7policy":{"rules":[]}}`},
		not:   []alongCall{{"elb:r:a:l7policy:x", "/v3/p/elb/l7policies/x", `{"l7policy":{"name":"n"}}`}},
	},
	"elb:listeners:delete": {
		takes: alongCall{elbListener, "/v3/p/elb/listeners/x/force", ""},
		not:   []alongCall{{elbListener, "/v3/p/elb/listeners/x", ""}, {elbListener, "/v3/p/elb/listeners/%78", ""}},
	},
	"elb:loadbalancers:create": {
		takes: alongCall{"", "/v3/p/elb/loadbalancers", `{"loadbalancer":{"publicip_ids":["e"]}}`},
		not: []alongCall{
			{"", "/v3/p/elb/loadbalancers", `{"loadbalancer":{"name":"n"}}`},
			{"", "/v3/p/elb/loadbalancers", `{"loadbalancer":{"publicip":{"network_type":"5_bgp","bandwidth":{"share_type":"PER","size":1}}}}`},
		},
		also: []alongCall{{"", "/v3/p/elb/loadbalancers", `{"loadbalancer":{"publicip":{"bandwidth":{"share_type":"WHOLE","id":"b"}}}}`}},
	},
	"elb:loadbalancers:delete": {
		takes: alongCall{elbLB, "/v3/p/elb/loadbalancers/x/force%2Delb", ""},
		not:   []alongCall{{elbLB, "/v3/p/elb/loadbalancers/x", ""}},
	},
	"elb:pools:delete": {
		takes: alongCall{elbPool, "/v3/p/elb/pools/x/delete-cascade", ""},
		not:   []alongCall{{elbPool, "/v3/p/elb/pools/x", ""}},
	},
}
