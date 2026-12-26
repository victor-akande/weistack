package app

import (
	"net/http"
	"slices"
	"testing"
)

// kpsCases are those of key pairs, and of making a server, which can name
// one.
var kpsCases = map[string]alongCase{
	"make a server with an EIP, v1":   newServerWithEIP("v1"),
	"make a server with an EIP, v1.1": newServerWithEIP("v1.1"),
	"make a server with an EIP in a shared bandwidth": {
		checked: "ecs:cloudServers:createServers", on: []string{"eip:bandwidths:insertPublicIps"},
		takes: append(slices.Repeat([]string{"made vpc.securityGroupRules"}, 4),
			"made ecs.cloudservers", "made evs.volumes", "made vpc.publicips", "made vpc.securityGroups"),
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			vpc, subnet := e.network(t)
			return http.MethodPost, "/ecs/v1/" + approvalProject + "/cloudservers", serverBody(vpc, subnet,
				`,"publicip":{"eip":{"iptype":"5_bgp","bandwidth":{"sharetype":"WHOLE","id":"`+e.sharedBandwidth(t)+`"}}}`), nil
		},
	},
}

func newServerWithEIP(version string) alongCase {
	return alongCase{
		checked: "ecs:cloudServers:createServers", on: []string{"eip:publicIps:associateInstance"},
		// The first server of a project makes the default security group.
		takes: append(slices.Repeat([]string{"made vpc.securityGroupRules"}, 4),
			"attached vpc.publicips", "made ecs.cloudservers", "made evs.volumes", "made vpc.securityGroups"),
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			vpc, subnet := e.network(t)
			eip, _ := e.eip(t)
			return http.MethodPost, "/ecs/" + version + "/" + approvalProject + "/cloudservers",
				serverBody(vpc, subnet, `,"publicip":{"id":"`+eip+`"}`), nil
		},
	}
}
