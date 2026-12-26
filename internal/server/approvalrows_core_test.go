package server

var coreAlong = map[string]alongCase{
	"ecs:cloudServers:deleteServers": {takes: alongCall{"ecs:r:a:instance:x", "/v1/p/cloudservers/delete", `{"servers":[{"id":"x"}]}`}},
	"evs:volumes:create": {
		takes: alongCall{"", "/v2.1/p/cloudvolumes", `{"volume":{"size":1},"SERVER\u005fid":"s"}`},
		not:   []alongCall{{"", "/v2.1/p/cloudvolumes", `{"volume":{"size":1}}`}},
	},
	"evs:volumes:delete":             {takes: alongCall{"evs:r:a:volume:x", "/v2/p/cloudvolumes/x", ""}},
	"eip:bandwidths:insertPublicIps": {takes: alongCall{"vpc:r:a:bandwidth:x", "/v2.0/p/bandwidths/x/insert", `{}`}},
	"eip:publicIps:create": {
		takes: alongCall{"", "/v1/p/publicips", `{"publicip":{"port_id":"p"}}`},
		not:   []alongCall{{"", "/v1/p/publicips", `{"publicip":{"type":"5_bgp"},"bandwidth":{"share_type":"PER"}}`}},
		also:  []alongCall{{"", "/v1/p/publicips", `{"publicip":{"type":"5_bgp"},"bandwidth":{"share_type":"WHOLE","id":"b"}}`}},
	},
	"eip:publicIps:delete": {takes: alongCall{"vpc:r:a:publicip:x", "/v1/p/publicips/x", ""}},
	"eip:publicIps:update": {
		takes: alongCall{"vpc:r:a:publicip:x", "/v1/p/publicips/x", `{"publicip":{"port_id":"p"}}`},
		not: []alongCall{
			{"vpc:r:a:publicip:x", "/v1/p/publicips/x", `{"publicip":{"alias":"a"}}`},
			{"vpc:r:a:publicip:x", "/v1/p/publicips/x", `{"publicip":{"IP_version":4}}`},
			{"vpc:r:a:publicip:x", "/vpc/v3/p/eip/publicips/x", `{"publicip":{}}`},
			{"vpc:r:a:publicip:x", "/v3/p/eip/publicips/x/", `{"publicip":{"description":"d"}}`},
		},
		also: []alongCall{
			{"vpc:r:a:publicip:x", "/v3/p/eip/publicips/x", `{"publicip":{"associate_instance_type":"PORT"}}`},
			{"vpc:r:a:publicip:x", "/v3/p/eip/publicips/x", `{"publicip":{"associate_instance_id":"p"}}`},
			// v1 lets go when the body sets nothing, whatever else it says.
			{"vpc:r:a:publicip:x", "/v1/p/publicips/x", `{"publicip":{}}`},
			{"vpc:r:a:publicip:x", "/v1/p/publicips/x", `{"publicip":{"alias":null}}`},
			{"vpc:r:a:publicip:x", "/v1/p/publicips/x", `{"publicip":{"alias":"a","ALIAS":null}}`},
			{"vpc:r:a:publicip:x", "/v1/p/publicips/x", `{"alias":"a","publicip":{"x":"alias"}}`},
			{"vpc:r:a:publicip:x", "/v1/p/publicips/x", `{"publicip":{"alias":7}}`},
			{"vpc:r:a:publicip:x", "/v1/eip/publicips/x", `{"publicip":{}}`},
		},
	},
	"iam:policies:createVersionV5": {
		takes: alongCall{"iam::a:policy:x", "/v5/policies/x/versions", `{"policy_document":"{}","set_as_default":true}`},
		not: []alongCall{
			{"iam::a:policy:x", "/v5/policies/x/versions", `{"policy_document":"{}"}`},
			{"iam::a:policy:x", "/v5/policies/x/versions", `{"policy_document":"{}","set_as_default":false}`},
		},
		also: []alongCall{
			{"iam::a:policy:x", "/v5/policies/x/versions", `{"set_as_default":false,"SET_as_default":true}`},
			{"iam::a:policy:x", "/v5/policies/x/versions", `{"set_as_default":"true"}`},
		},
	},
	"iam:users:delete":       {takes: alongCall{"", "/v3/users/x", ""}},
	"iam:users:deleteUserV5": {takes: alongCall{"iam::a:user:x", "/v5/users/x", ""}},
}
