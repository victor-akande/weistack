package server

var kpsAlong = map[string]alongCase{
	"ecs:cloudServers:createServers": {
		takes: alongCall{"", "/v1/p/cloudservers", `{"server":{"publicip":{"id":"e"}}}`},
		not:   []alongCall{{"", "/v1/p/cloudservers", `{"server":{"name":"n"}}`}},
	},
}
