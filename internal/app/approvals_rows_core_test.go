package app

import (
	"net/http"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/inventory"
)

const (
	eipsPath  = "/vpc/v1/" + approvalProject + "/publicips"
	eipsPath3 = "/vpc/v3/" + approvalProject + "/eip/publicips"
	evsPath   = "/evs/v2/" + approvalProject

	sharedPath = "/vpc/v2.0/" + approvalProject + "/bandwidths"
)

// coreCases are those of a server's delete, disks, EIPs and users.
var coreCases = map[string]alongCase{
	"delete a server with all it has": {
		checked: "ecs:cloudServers:deleteServers",
		on:      []string{"evs:volumes:delete", "evs:snapshots:delete", "eip:publicIps:delete", "eip:bandwidths:delete"},
		takes:   []string{"gone ecs.cloudservers", "gone evs.volumes", "gone evs.snapshots", "gone vpc.publicips", "gone vpc.bandwidths"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			server, port := e.serverWithPort(t)
			e.snapshot(t, e.only(t, inventory.EVSVolumes))
			eip, _ := e.eip(t)
			e.must(t, http.StatusOK, http.MethodPut, eipsPath+"/"+eip, `{"publicip":{"port_id":"`+port+`"}}`)
			return http.MethodPost, "/ecs/v1/" + approvalProject + "/cloudservers/delete",
				`{"servers":[{"id":"` + server + `"}],"delete_publicip":true,"delete_volume":true}`, nil
		},
	},
	"delete a server and keep its EIP": {
		checked: "ecs:cloudServers:deleteServers", on: []string{"evs:volumes:delete"},
		takes: []string{"gone ecs.cloudservers", "gone evs.volumes", "released vpc.publicips"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			server, port := e.serverWithPort(t)
			eip, _ := e.eip(t)
			e.must(t, http.StatusOK, http.MethodPut, eipsPath+"/"+eip, `{"publicip":{"port_id":"`+port+`"}}`)
			return http.MethodPost, "/ecs/v1/" + approvalProject + "/cloudservers/delete", `{"servers":[{"id":"` + server + `"}]}`, nil
		},
	},
	"delete a disk with a snapshot": {
		checked: "evs:volumes:delete", on: []string{"evs:snapshots:delete"}, takes: []string{"gone evs.volumes", "gone evs.snapshots"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			disk := e.disk(t)
			e.snapshot(t, disk)
			return http.MethodDelete, evsPath + "/cloudvolumes/" + disk, "", nil
		},
	},
	"make a disk on a server": {
		checked: "evs:volumes:create", on: []string{"ecs:cloudServers:attach"}, takes: []string{"made evs.volumes"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			server, _ := e.serverWithPort(t)
			return http.MethodPost, "/evs/v2.1/" + approvalProject + "/cloudvolumes", diskBody + `,"server_id":"` + server + `"}`, nil
		},
	},
	"make a disk on a server, and the key that encrypts it": {
		checked: "evs:volumes:create", on: []string{"ecs:cloudServers:attach"}, takes: []string{"made evs.volumes", "made kms.keys"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			server, _ := e.serverWithPort(t)
			return http.MethodPost, "/evs/v2.1/" + approvalProject + "/cloudvolumes",
				strings.Replace(diskBody, `"size":10`, `"size":10,"metadata":{"__system__encrypted":"1"}`, 1) + `,"server_id":"` + server + `"}`, nil
		},
	},
	"delete an EIP": {
		checked: "eip:publicIps:delete", on: []string{"eip:bandwidths:delete"}, takes: []string{"gone vpc.publicips", "gone vpc.bandwidths"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			eip, _ := e.eip(t)
			return http.MethodDelete, eipsPath + "/" + eip, "", nil
		},
	},
	"put an EIP into a shared bandwidth": {
		checked: "eip:bandwidths:insertPublicIps", on: []string{"eip:bandwidths:delete"}, takes: []string{"gone vpc.bandwidths"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			eip, _ := e.eip(t)
			return http.MethodPost, sharedPath + "/" + e.sharedBandwidth(t) + "/insert", `{"bandwidth":{"publicip_info":[{"publicip_id":"` + eip + `"}]}}`, nil
		},
	},
	"make an EIP on a server": {
		checked: "eip:publicIps:create", on: []string{"eip:publicIps:associateInstance"}, takes: []string{"made vpc.publicips", "made vpc.bandwidths"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			_, port := e.serverWithPort(t)
			return http.MethodPost, eipsPath,
				`{"publicip":{"type":"5_bgp","port_id":"` + port + `"},"bandwidth":{"name":"b","size":1,"share_type":"PER"}}`, nil
		},
	},
	"make an EIP in a shared bandwidth": {
		checked: "eip:publicIps:create", on: []string{"eip:bandwidths:insertPublicIps"}, takes: []string{"made vpc.publicips"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			return http.MethodPost, eipsPath, `{"publicip":{"type":"5_bgp"},"bandwidth":{"id":"` + e.sharedBandwidth(t) + `","share_type":"WHOLE"}}`, nil
		},
	},
	"let go of an EIP by an empty update, v1": updateEIP("released", eipsPath, func(string) string { return `{"publicip":{}}` }),
	"make a policy's new default version": {
		checked: "iam:policies:createVersionV5", on: []string{"iam:policies:setDefaultVersionV5"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			const doc = `"policy_document":"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"vpc:*:*\"]}]}"`
			path := "/iam/v5/policies/" + jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, "/iam/v5/policies", `{"policy_name":"net",`+doc+`}`), "policy", "policy_id")
			return http.MethodPost, path + "/versions", `{"set_as_default":true,` + doc + `}`, func() bool {
				return strings.Contains(e.must(t, http.StatusOK, http.MethodGet, path, ""), `"default_version_id":"v1"`)
			}
		},
	},
	"attach an EIP, v1":    updateEIP("attached", eipsPath, func(port string) string { return `{"publicip":{"port_id":"` + port + `"}}` }),
	"let go of an EIP, v1": updateEIP("released", eipsPath, func(string) string { return `{"publicip":{"port_id":""}}` }),
	"attach an EIP, v3": updateEIP("attached", eipsPath3, func(port string) string {
		return `{"publicip":{"associate_instance_type":"PORT","associate_instance_id":"` + port + `"}}`
	}),
	"let go of an EIP, v3": updateEIP("released", eipsPath3, func(string) string {
		return `{"publicip":{"associate_instance_type":"","associate_instance_id":""}}`
	}),
	// An update that sets nothing lets go of it too, as Terraform sends.
	"let go of an EIP, v1, with an empty update": updateEIP("released", eipsPath, func(string) string { return `{"publicip":{}}` }),
	"delete a user": {
		checked: "iam:users:delete", on: []string{"iam::deleteAccessKey"}, unseen: "iam::deleteAccessKey", takes: []string{"gone iam.users"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			user, key := e.userWithKey(t)
			return http.MethodDelete, "/iam/v3/users/" + user, "", key
		},
	},
	"delete a user, v5": {
		checked: "iam:users:deleteUserV5", on: []string{"iam:credentials:deleteCredentialV5"}, unseen: "iam:credentials:deleteCredentialV5", takes: []string{"gone iam.users"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			user, key := e.userWithKey(t)
			return http.MethodDelete, "/iam/v5/users/" + user, "", key
		},
	},
}

// sharedBandwidth makes one.
func (e approvalEnv) sharedBandwidth(t *testing.T) string {
	t.Helper()
	return jsonField(t, e.must(t, http.StatusOK, http.MethodPost, sharedPath, `{"bandwidth":{"name":"shared","size":5}}`), "bandwidth", "id")
}

// updateEIP is an update of an EIP that attaches it, or lets go of it.
func updateEIP(verb, base string, body func(port string) string) alongCase {
	on := map[string]string{"attached": "eip:publicIps:associateInstance", "released": "eip:publicIps:disassociateInstance"}[verb]
	return alongCase{
		checked: "eip:publicIps:update", on: []string{on}, takes: []string{verb + " vpc.publicips"},
		prepare: func(t *testing.T, e approvalEnv) (string, string, string, func() bool) {
			_, port := e.serverWithPort(t)
			eip, _ := e.eip(t)
			if verb == "released" {
				e.must(t, http.StatusOK, http.MethodPut, eipsPath+"/"+eip, `{"publicip":{"port_id":"`+port+`"}}`)
			}
			return http.MethodPut, base + "/" + eip, body(port), nil
		},
	}
}

const diskBody = `{"volume":{"name":"d","availability_zone":"ap-southeast-1a","volume_type":"SSD","size":10}`

// disk makes one, and only finds the only resource of a type.
func (e approvalEnv) disk(t *testing.T) string {
	t.Helper()
	e.must(t, http.StatusAccepted, http.MethodPost, "/evs/v2.1/"+approvalProject+"/cloudvolumes", diskBody+`}`)
	e.finish(t)
	return e.only(t, inventory.EVSVolumes)
}

func (e approvalEnv) only(t *testing.T, typ inventory.Type) (id string) {
	t.Helper()
	for _, r := range e.resources(t) {
		if r.Type == typ {
			if id != "" {
				t.Fatalf("there are two %s", typ)
			}
			id = r.ID
		}
	}
	if id == "" {
		t.Fatalf("there is no %s", typ)
	}
	return id
}

func (e approvalEnv) snapshot(t *testing.T, disk string) string {
	t.Helper()
	id := jsonField(t, e.must(t, http.StatusAccepted, http.MethodPost, evsPath+"/cloudsnapshots",
		`{"snapshot":{"name":"s","volume_id":"`+disk+`","force":true}}`), "snapshot", "id")
	e.finish(t)
	return id
}

// serverWithPort makes a server, and returns the port of its network card.
func (e approvalEnv) serverWithPort(t *testing.T) (server, port string) {
	t.Helper()
	vpc, subnet := e.network(t)
	server = e.server(t, vpc, subnet)
	return server, e.port(t, server)
}

func (e approvalEnv) port(t *testing.T, server string) string {
	t.Helper()
	out := e.must(t, http.StatusOK, http.MethodGet, "/ecs/v1/"+approvalProject+"/cloudservers/"+server, "")
	return between(t, out, `"OS-EXT-IPS:port_id":"`, `"`)
}

// userWithKey makes a user who has an access key, and tells whether the
// key is still there.
func (e approvalEnv) userWithKey(t *testing.T) (user string, key func() bool) {
	t.Helper()
	const base = "/iam/v3.0/OS-CREDENTIAL/credentials"
	user = jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, "/iam/v3/users", `{"user":{"name":"bob"}}`), "user", "id")
	id := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, base, `{"credential":{"user_id":"`+user+`"}}`), "credential", "access")
	return user, func() bool {
		code, _ := e.do(e.admin, http.MethodGet, base+"/"+id, "")
		return code == http.StatusOK
	}
}
