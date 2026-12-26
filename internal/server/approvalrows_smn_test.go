package server

var smnAlong = map[string]alongCase{
	"smn:topic:delete": {takes: alongCall{"smn:r:a:topic:x", "/v2/p/notifications/topics/x", ""}},
}
