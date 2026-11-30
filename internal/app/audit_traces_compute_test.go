package app

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/identity"
)

// computeWait bounds how long a test waits for a resource to settle.
const computeWait = 20 * time.Second

// computeNet is the VPC, subnet and security group of the compute trace
// tests' servers and instances.
type computeNet struct{ vpc, subnet, group string }

// computeNetwork creates a VPC, a subnet in it and a security group.
func computeNetwork(t *testing.T, c *canaryClient, name string) computeNet {
	t.Helper()
	base := "/vpc/v1/" + c.project
	var vpc struct {
		VPC struct {
			ID string `json:"id"`
		} `json:"vpc"`
	}
	computeDecode(t, c.mustDo(t, http.MethodPost, base+"/vpcs", `{"vpc":{"name":"`+name+`-vpc","cidr":"192.168.0.0/16"}}`, http.StatusOK), &vpc)
	var subnet struct {
		Subnet struct {
			ID string `json:"id"`
		} `json:"subnet"`
	}
	computeDecode(t, c.mustDo(t, http.MethodPost, base+"/subnets",
		`{"subnet":{"name":"`+name+`-subnet","cidr":"192.168.1.0/24","gateway_ip":"192.168.1.1","vpc_id":"`+vpc.VPC.ID+`"}}`, http.StatusOK), &subnet)
	var group struct {
		Group struct {
			ID string `json:"id"`
		} `json:"security_group"`
	}
	computeDecode(t, c.mustDo(t, http.MethodPost, base+"/security-groups", `{"security_group":{"name":"`+name+`-sg"}}`, http.StatusOK), &group)
	return computeNet{vpc: vpc.VPC.ID, subnet: subnet.Subnet.ID, group: group.Group.ID}
}

// computeServerBody is a server create request; extra is added to the
// server object, starting with a comma.
func computeServerBody(n computeNet, name, extra string) string {
	return `{"server":{"name":"` + name + `","imageRef":"455b5860-f96d-5d89-baaa-ec6adb758c5b","flavorRef":"s6.large.2",` +
		`"vpcid":"` + n.vpc + `","nics":[{"subnet_id":"` + n.subnet + `"}],"root_volume":{"volumetype":"GPSSD"}` + extra + `}}`
}

func computeDecode(t *testing.T, body string, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(body), v); err != nil {
		t.Fatalf("decoding %s: %v", body, err)
	}
}

// computeAwait polls path until its body holds want.
func computeAwait(t *testing.T, c *canaryClient, path, want string) {
	t.Helper()
	deadline := time.Now().Add(computeWait)
	for {
		status, out := c.do(t, http.MethodGet, path, "", false, nil)
		if status == http.StatusOK && strings.Contains(out, want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("GET %s = %d %s, still without %s", path, status, out, want)
		}
		time.Sleep(computeWait / 200)
	}
}

// computeNobody returns a client signing as a new IAM user who holds no
// permission.
func computeNobody(t *testing.T, admin *canaryClient) *canaryClient {
	t.Helper()
	var user struct {
		User struct {
			UserID string `json:"user_id"`
		} `json:"user"`
	}
	computeDecode(t, admin.mustDo(t, http.MethodPost, "/iam/v5/users", `{"name":"trace-nobody","enabled":true}`, http.StatusCreated), &user)
	var key struct {
		Credential struct {
			Access string `json:"access"`
			Secret string `json:"secret"`
		} `json:"credential"`
	}
	computeDecode(t, admin.mustDo(t, http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/credentials",
		`{"credential":{"user_id":"`+user.User.UserID+`"}}`, http.StatusCreated), &key)
	return &canaryClient{
		inst: admin.inst, project: admin.project, observed: map[string]bool{},
		creds: identity.Credentials{AccessKey: key.Credential.Access, SecretKey: key.Credential.Secret},
	}
}

// computeTrace is the trace a request must leave.
type computeTrace struct {
	operation, outcome string
	name, resource, id string
	resourceName       string // "" is not checked
	readOnly, derived  bool
}

// TestComputeTraces: in ECS, IMS, EVS and RDS a create, an update, a
// delete and a request IAM denies each leave an event with the trace
// name, resource type and resource of CTS.
func TestComputeTraces(t *testing.T) {
	t.Parallel()
	data, tls := t.TempDir(), t.TempDir()
	vars := persistVars(data)
	vars["WEISTACK_IAM"], vars["WEISTACK_TLS_DIR"] = "enforce", tls
	inst := startInstance(t, vars)
	creds, err := adminFromDir(tls)
	if err != nil {
		t.Fatal(err)
	}
	admin := &canaryClient{inst: inst, creds: creds, project: backupProject, observed: map[string]bool{}}
	nobody := computeNobody(t, admin)
	p := admin.project
	net := computeNetwork(t, admin, "trace")
	var want []computeTrace
	expect := func(op, outcome, name, resource, id string) {
		want = append(want, computeTrace{operation: op, outcome: outcome, name: name, resource: resource, id: id})
	}

	// ECS: a server, renamed, refused a stop, then (after IMS) deleted.
	var created struct {
		ServerIDs []string `json:"serverIds"`
	}
	computeDecode(t, admin.mustDo(t, http.MethodPost, "/ecs/v1/"+p+"/cloudservers", computeServerBody(net, "trace-server", ""), http.StatusOK), &created)
	if len(created.ServerIDs) != 1 {
		t.Fatalf("created servers %v, want one", created.ServerIDs)
	}
	server := created.ServerIDs[0]
	serverPath := "/ecs/v1/" + p + "/cloudservers/" + server
	computeAwait(t, admin, serverPath, `"status":"ACTIVE"`)
	admin.mustDo(t, http.MethodPut, serverPath, `{"server":{"name":"trace-server-2"}}`, http.StatusOK)
	nobody.mustDo(t, http.MethodPut, serverPath, `{"server":{"name":"trace-server-3"}}`, http.StatusForbidden)
	nobody.mustDo(t, http.MethodPost, "/ecs/v1/"+p+"/cloudservers/action", `{"os-stop":{"servers":[{"id":"`+server+`"}]}}`, http.StatusForbidden)
	want = append(want, computeTrace{operation: "CreatePostPaidServers", outcome: audit.OutcomeAllowed, name: "createServer", resource: "ecs", id: server, resourceName: "trace-server"})
	expect("UpdateServer", audit.OutcomeAllowed, "updateServer", "ecs", server)
	expect("UpdateServer", audit.OutcomeDenied, "updateServer", "ecs", server)
	expect("BatchStopServers", audit.OutcomeDenied, "stopServer", "ecs", server)

	// IMS: an image of the server, renamed, refused a delete, deleted.
	var job struct {
		JobID string `json:"job_id"`
	}
	computeDecode(t, admin.mustDo(t, http.MethodPost, "/ims/v2/cloudimages/action",
		`{"name":"trace-image","instance_id":"`+server+`"}`, http.StatusOK), &job)
	var done struct {
		Entities struct {
			ImageID string `json:"image_id"`
		} `json:"entities"`
	}
	computeDecode(t, admin.mustDo(t, http.MethodGet, "/ims/v1/"+p+"/jobs/"+job.JobID, "", http.StatusOK), &done)
	image := done.Entities.ImageID
	imagePath := "/ims/v2/images/" + image
	computeAwait(t, admin, imagePath, `"status":"active"`)
	admin.mustDo(t, http.MethodPatch, "/ims/v2/cloudimages/"+image, `[{"op":"replace","path":"/name","value":"trace-image-2"}]`, http.StatusOK)
	nobody.mustDo(t, http.MethodDelete, imagePath, "", http.StatusForbidden)
	admin.mustDo(t, http.MethodDelete, imagePath, "", http.StatusNoContent)
	want = append(want, computeTrace{operation: "CreateImage", outcome: audit.OutcomeAllowed, name: "createImage", resource: "ims", id: image, resourceName: "trace-image"})
	expect("UpdateImage", audit.OutcomeAllowed, "updateImage", "ims", image)
	expect("GlanceDeleteImage", audit.OutcomeDenied, "deleteImage", "image", image)
	expect("GlanceDeleteImage", audit.OutcomeAllowed, "deleteImage", "image", image)
	want = append(want, computeTrace{operation: "ShowJob", outcome: audit.OutcomeAllowed, name: "showJob", resource: "ims", id: job.JobID, readOnly: true, derived: true})

	admin.mustDo(t, http.MethodPost, "/ecs/v1/"+p+"/cloudservers/delete", `{"servers":[{"id":"`+server+`"}]}`, http.StatusOK)
	expect("DeleteServers", audit.OutcomeAllowed, "deleteServer", "ecs", server)

	// EVS: a volume, renamed, tagged, refused a delete, deleted.
	var volumes struct {
		VolumeIDs []string `json:"volume_ids"`
	}
	computeDecode(t, admin.mustDo(t, http.MethodPost, "/evs/v2.1/"+p+"/cloudvolumes",
		`{"volume":{"name":"trace-volume","availability_zone":"ap-southeast-1a","volume_type":"SSD","size":10}}`, http.StatusAccepted), &volumes)
	if len(volumes.VolumeIDs) != 1 {
		t.Fatalf("created volumes %v, want one", volumes.VolumeIDs)
	}
	volume := volumes.VolumeIDs[0]
	volumePath := "/evs/v2/" + p + "/cloudvolumes/" + volume
	computeAwait(t, admin, volumePath, `"status":"available"`)
	admin.mustDo(t, http.MethodPut, volumePath, `{"volume":{"name":"trace-volume-2"}}`, http.StatusOK)
	admin.mustDo(t, http.MethodPost, volumePath+"/tags/action", `{"action":"delete","tags":[{"key":"k","value":"v"}]}`, http.StatusNoContent)
	nobody.mustDo(t, http.MethodDelete, volumePath, "", http.StatusForbidden)
	admin.mustDo(t, http.MethodDelete, volumePath, "", http.StatusOK)
	want = append(want, computeTrace{operation: "CreateVolume", outcome: audit.OutcomeAllowed, name: "createVolume", resource: "evs", id: volume, resourceName: "trace-volume"})
	expect("UpdateVolume", audit.OutcomeAllowed, "updateVolume", "evs", volume)
	want = append(want, computeTrace{operation: "BatchDeleteVolumeTags", outcome: audit.OutcomeAllowed, name: "batchDeleteVolumeTags", resource: "evs", id: volume, derived: true})
	expect("DeleteVolume", audit.OutcomeDenied, "deleteVolume", "evs", volume)
	expect("DeleteVolume", audit.OutcomeAllowed, "deleteVolume", "evs", volume)

	// RDS: an instance, restarted, refused a restart and a delete,
	// deleted.
	var instance struct {
		Instance struct {
			ID string `json:"id"`
		} `json:"instance"`
	}
	computeDecode(t, admin.mustDo(t, http.MethodPost, "/rds/v3/"+p+"/instances",
		`{"name":"trace-rds","datastore":{"type":"MySQL","version":"8.0"},"flavor_ref":"rds.mysql.n1.large.2",`+
			`"volume":{"type":"CLOUDSSD","size":100},"region":"ap-southeast-1","availability_zone":"ap-southeast-1a",`+
			`"vpc_id":"`+net.vpc+`","subnet_id":"`+net.subnet+`","security_group_id":"`+net.group+`","password":"Weistack@2026"}`,
		http.StatusAccepted), &instance)
	rdsID := instance.Instance.ID
	rdsList := "/rds/v3/" + p + "/instances?id=" + rdsID
	rdsPath := "/rds/v3/" + p + "/instances/" + rdsID
	computeAwait(t, admin, rdsList, `"status":"ACTIVE"`)
	admin.mustDo(t, http.MethodPost, rdsPath+"/action", `{"restart":{}}`, http.StatusAccepted)
	computeAwait(t, admin, rdsList, `"status":"ACTIVE"`)
	nobody.mustDo(t, http.MethodPost, rdsPath+"/action", `{"restart":{}}`, http.StatusForbidden)
	nobody.mustDo(t, http.MethodDelete, rdsPath, "", http.StatusForbidden)
	admin.mustDo(t, http.MethodDelete, rdsPath, "", http.StatusAccepted)
	want = append(want, computeTrace{operation: "CreateInstance", outcome: audit.OutcomeAllowed, name: "createInstance", resource: "instance", id: rdsID, resourceName: "trace-rds"})
	expect("StartInstanceRestartAction", audit.OutcomeAllowed, "instanceRestart", "instance", rdsID)
	expect("StartInstanceRestartAction", audit.OutcomeDenied, "instanceRestart", "instance", rdsID)
	expect("DeleteInstance", audit.OutcomeDenied, "deleteInstance", "instance", rdsID)
	expect("DeleteInstance", audit.OutcomeAllowed, "deleteInstance", "instance", rdsID)

	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}
	for _, w := range want {
		evs := auditEvents(t, data, audit.Filter{Kinds: []string{audit.KindAPI}, Operation: w.operation, Outcome: w.outcome, ResourceID: w.id})
		if len(evs) == 0 {
			t.Errorf("%s (%s) on %s: no event", w.operation, w.outcome, w.id)
			continue
		}
		for _, e := range evs {
			if e.Op.TraceName != w.name || e.Op.ResourceType != w.resource || e.Op.Derived != w.derived ||
				e.Op.ReadOnly != w.readOnly || w.resourceName != "" && e.Op.ResourceName != w.resourceName {
				t.Errorf("%s (%s) on %s: op %+v, want trace %s, resource type %s, name %q, derived %v",
					w.operation, w.outcome, w.id, e.Op, w.name, w.resource, w.resourceName, w.derived)
			}
		}
	}
	// An asynchronous request names its job.
	if evs := auditEvents(t, data, audit.Filter{Operation: "CreateImage", ResourceID: image}); len(evs) != 1 || evs[0].Links.JobID != job.JobID {
		t.Errorf("CreateImage events %+v, want one naming job %s", evs, job.JobID)
	}
}

// TestComputeUserDataHidden: a server echoes its user data in its
// details under "OS-EXT-SRV-ATTR:user_data", which the global secret
// names miss; ShowServer, ListServersDetails and UpdateServer hide it by
// path. This is a canary test of its own rather than a canaryFlow: the
// server's record keeps its user data, which TestAuditCanary would find
// in the backup it makes.
func TestComputeUserDataHidden(t *testing.T) {
	t.Parallel()
	data, tls := t.TempDir(), t.TempDir()
	vars := persistVars(data)
	vars["WEISTACK_IAM"], vars["WEISTACK_TLS_DIR"] = "enforce", tls
	inst := startInstance(t, vars)
	creds, err := adminFromDir(tls)
	if err != nil {
		t.Fatal(err)
	}
	c := &canaryClient{inst: inst, creds: creds, project: backupProject, observed: map[string]bool{}}
	net := computeNetwork(t, c, "user-data")
	var created struct {
		ServerIDs []string `json:"serverIds"`
	}
	computeDecode(t, c.mustDo(t, http.MethodPost, "/ecs/v1/"+c.project+"/cloudservers",
		computeServerBody(net, "user-data-server", `,"user_data":"`+c.canary()+`"`), http.StatusOK), &created)
	if len(created.ServerIDs) != 1 {
		t.Fatalf("created servers %v, want one", created.ServerIDs)
	}
	server := "/ecs/v1/" + c.project + "/cloudservers/" + created.ServerIDs[0]
	for _, call := range []struct{ method, path, body string }{
		{http.MethodGet, server, ""},
		{http.MethodGet, "/ecs/v1/" + c.project + "/cloudservers/detail", ""},
		{http.MethodPut, server, `{"server":{"user_data":"` + c.canary() + `"}}`},
	} {
		if out := c.mustDo(t, call.method, call.path, call.body, http.StatusOK); !strings.Contains(out, canaryPrefix) {
			t.Fatalf("%s %s does not return the user data: %s", call.method, call.path, out)
		}
	}
	api := c.mustDo(t, http.MethodGet, "/_weistack/audit?limit="+strconv.Itoa(audit.MaxQueryLimit), "", http.StatusOK)
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}
	places := map[string][]byte{"GET /_weistack/audit": []byte(api)}
	segs, err := filepath.Glob(filepath.Join(data, auditDir, "*.seg"))
	if err != nil || len(segs) == 0 {
		t.Fatalf("segments: %v, %v", segs, err)
	}
	for _, s := range segs {
		raw, err := os.ReadFile(s)
		if err != nil {
			t.Fatal(err)
		}
		places["segment "+filepath.Base(s)] = raw
	}
	for place, b := range places {
		if i := bytes.Index(b, []byte(canaryPrefix)); i >= 0 {
			t.Errorf("%s holds the user data: …%s…", place, snippet(b, i))
		}
	}
	for _, op := range []string{"ShowServer", "ListServersDetails", "UpdateServer"} {
		evs := auditEvents(t, data, audit.Filter{Operation: op})
		if len(evs) != 1 || !strings.Contains(evs[0].Response, `"OS-EXT-SRV-ATTR:user_data":"`+audit.HiddenValue+`"`) {
			t.Errorf("%s events = %+v, want one hiding the user data", op, evs)
		}
	}
}
