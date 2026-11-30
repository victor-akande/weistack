package app

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/identity"
)

// netSettleTimeout bounds the wait for a resource's lifecycle (PENDING
// to ACTIVE) before an operation that needs it settled.
const netSettleTimeout = 10 * time.Second

// netTrace is the trace one request must record.
type netTrace struct {
	op, name, resource, resourceID string
	status                         int
	denied, derived                bool
}

// TestNetworkTraces: VPC, EIP and NAT requests record the CTS trace of
// their operation, with its resource type and the resource acted on, for
// a create, an update, a delete, and a delete a user without permissions
// is denied. The EIP update is named by its body, and NAT's tag routes on
// the VPC endpoint record NAT's trace.
func TestNetworkTraces(t *testing.T) {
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
	nobody := &canaryClient{inst: inst, creds: netUserWithoutPermissions(t, admin), project: backupProject, observed: map[string]bool{}}
	p := backupProject
	var want []netTrace

	// VPC: a create, an update, a denied delete. The deletes come last,
	// once NAT no longer uses the subnet.
	vpcBase := "/vpc/v1/" + p + "/vpcs"
	vpcID := netField(t, admin.mustDo(t, http.MethodPost, vpcBase, `{"vpc":{"name":"traced-vpc","cidr":"192.168.0.0/16"}}`, http.StatusOK), "vpc", "id")
	subnetID := netField(t, admin.mustDo(t, http.MethodPost, "/vpc/v1/"+p+"/subnets",
		`{"subnet":{"name":"traced-subnet","cidr":"192.168.0.0/24","gateway_ip":"192.168.0.1","vpc_id":"`+vpcID+`"}}`, http.StatusOK), "subnet", "id")
	netSettle(t, admin, http.MethodPut, vpcBase+"/"+vpcID, `{"vpc":{"name":"traced-vpc-renamed"}}`, http.StatusOK)
	nobody.mustDo(t, http.MethodDelete, vpcBase+"/"+vpcID, "", http.StatusForbidden)
	want = append(want,
		netTrace{op: "CreateVpc", name: "createVpc", resource: "vpc", resourceID: vpcID, status: http.StatusOK},
		netTrace{op: "CreateSubnet", name: "createSubnet", resource: "subnet", resourceID: subnetID, status: http.StatusOK},
		netTrace{op: "UpdateVpc", name: "modifyVpc", resource: "vpc", resourceID: vpcID, status: http.StatusOK},
		netTrace{op: "DeleteVpc", name: "deleteVpc", resource: "vpc", resourceID: vpcID, status: http.StatusForbidden, denied: true},
	)

	// EIP, served under authz service vpc. Its update is a binding, an
	// unbinding or neither, by the body.
	pipBase := "/vpc/v1/" + p + "/publicips"
	pipID := netField(t, admin.mustDo(t, http.MethodPost, pipBase,
		`{"publicip":{"type":"5_bgp"},"bandwidth":{"name":"traced-bw","size":5,"share_type":"PER"}}`, http.StatusOK), "publicip", "id")
	netSettle(t, admin, http.MethodPut, pipBase+"/"+pipID, `{"publicip":{"alias":"traced-eip"}}`, http.StatusOK)
	// Each update leaves the EIP busy for a moment, so these wait it out.
	netSettle(t, admin, http.MethodPut, pipBase+"/"+pipID, `{"publicip":{}}`, http.StatusOK)
	// No such port: refused, but named a binding all the same.
	netSettle(t, admin, http.MethodPut, pipBase+"/"+pipID, `{"publicip":{"port_id":"00000000-0000-0000-0000-000000000000"}}`, http.StatusBadRequest)
	tags := "/vpc/v2.0/" + p + "/publicips/" + pipID + "/tags/action"
	admin.mustDo(t, http.MethodPost, tags, `{"action":"create","tags":[{"key":"k","value":"v"}]}`, http.StatusNoContent)
	admin.mustDo(t, http.MethodPost, tags, `{"action":"delete","tags":[{"key":"k"}]}`, http.StatusNoContent)
	nobody.mustDo(t, http.MethodDelete, pipBase+"/"+pipID, "", http.StatusForbidden)
	admin.mustDo(t, http.MethodDelete, pipBase+"/"+pipID, "", http.StatusNoContent)
	want = append(want,
		netTrace{op: "CreatePublicip", name: "createEip", resource: "eip", resourceID: pipID, status: http.StatusOK},
		netTrace{op: "UpdatePublicip", name: "updatePublicip", resource: "eip", resourceID: pipID, status: http.StatusOK, derived: true},
		netTrace{op: "UnbindPublicip", name: "unbindEip", resource: "eip", resourceID: pipID, status: http.StatusOK},
		netTrace{op: "BindPublicip", name: "bindEip", resource: "eip", resourceID: pipID, status: http.StatusBadRequest},
		netTrace{op: "BatchCreatePublicipTags", name: "batchCreatePublicipTags", resource: "eip", resourceID: pipID, status: http.StatusNoContent, derived: true},
		netTrace{op: "BatchDeletePublicipTags", name: "batchDeletePublicipTags", resource: "eip", resourceID: pipID, status: http.StatusNoContent, derived: true},
		netTrace{op: "DeletePublicip", name: "deleteEip", resource: "eip", resourceID: pipID, status: http.StatusForbidden, denied: true},
		netTrace{op: "DeletePublicip", name: "deleteEip", resource: "eip", resourceID: pipID, status: http.StatusNoContent},
	)

	// NAT, with a tag set through the VPC endpoint.
	natBase := "/nat/v2/" + p + "/nat_gateways"
	natBody := `{"nat_gateway":{"name":"traced-nat","router_id":"` + vpcID + `","internal_network_id":"` + subnetID + `","spec":"1"}}`
	natID := netField(t, netSettle(t, admin, http.MethodPost, natBase, natBody, http.StatusCreated), "nat_gateway", "id")
	netSettle(t, admin, http.MethodPut, natBase+"/"+natID, `{"nat_gateway":{"description":"traced"}}`, http.StatusOK)
	admin.mustDo(t, http.MethodPost, "/vpc/v2.0/"+p+"/nat_gateways/"+natID+"/tags", `{"tag":{"key":"k","value":"v"}}`, http.StatusNoContent)
	nobody.mustDo(t, http.MethodDelete, natBase+"/"+natID, "", http.StatusForbidden)
	admin.mustDo(t, http.MethodDelete, natBase+"/"+natID, "", http.StatusNoContent)
	want = append(want,
		netTrace{op: "CreateNatGateway", name: "createNatGateway", resource: "natgateways", resourceID: natID, status: http.StatusCreated},
		netTrace{op: "UpdateNatGateway", name: "updateNatGateway", resource: "natgateways", resourceID: natID, status: http.StatusOK},
		netTrace{op: "CreateNatGatewayTag", name: "batchUpdateTags", resource: "tag", resourceID: natID, status: http.StatusNoContent},
		netTrace{op: "DeleteNatGateway", name: "deleteNatGateway", resource: "natgateways", resourceID: natID, status: http.StatusForbidden, denied: true},
		netTrace{op: "DeleteNatGateway", name: "deleteNatGateway", resource: "natgateways", resourceID: natID, status: http.StatusNoContent},
	)

	// The VPC's deletes, once the gateway is gone.
	netSettle(t, admin, http.MethodDelete, vpcBase+"/"+vpcID+"/subnets/"+subnetID, "", http.StatusNoContent)
	netSettle(t, admin, http.MethodDelete, vpcBase+"/"+vpcID, "", http.StatusNoContent)
	want = append(want,
		netTrace{op: "DeleteSubnet", name: "deleteSubnet", resource: "subnet", resourceID: subnetID, status: http.StatusNoContent},
		netTrace{op: "DeleteVpc", name: "deleteVpc", resource: "vpc", resourceID: vpcID, status: http.StatusNoContent},
	)

	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}
	for _, w := range want {
		evs := auditEvents(t, data, audit.Filter{Operation: w.op, Limit: audit.MaxQueryLimit})
		found := false
		for _, e := range evs {
			if e.Op.TraceName != w.name || e.Op.ResourceType != w.resource || e.Op.Derived != w.derived {
				t.Errorf("%s event: trace %q, resource type %q, derived %v; want %q, %q, %v",
					w.op, e.Op.TraceName, e.Op.ResourceType, e.Op.Derived, w.name, w.resource, w.derived)
			}
			if e.Result.Status != w.status || (e.Decision.Outcome == audit.OutcomeDenied) != w.denied {
				continue
			}
			found = true
			if e.Op.ResourceID != w.resourceID {
				t.Errorf("%s event (status %d): resource ID %q, want %q", w.op, w.status, e.Op.ResourceID, w.resourceID)
			}
		}
		if !found {
			t.Errorf("no %s event with status %d (denied %v) among %d", w.op, w.status, w.denied, len(evs))
		}
	}
}

// netSettle repeats a request as c until it answers want, while the
// resources it needs leave their pending state, and returns the body.
func netSettle(t *testing.T, c *canaryClient, method, target, body string, want int) string {
	t.Helper()
	deadline := time.Now().Add(netSettleTimeout)
	for {
		status, out := c.do(t, method, target, body, false, nil)
		if status == want {
			return out
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s %s = %d %s, want %d", method, target, status, out, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// netUserWithoutPermissions creates, as the administrator, an IAM user
// that holds no permission, and returns its access key.
func netUserWithoutPermissions(t *testing.T, admin *canaryClient) identity.Credentials {
	t.Helper()
	user := admin.mustDo(t, http.MethodPost, "/iam/v5/users", `{"name":"traced-nobody","enabled":true}`, http.StatusCreated)
	uid := netField(t, user, "user", "user_id")
	key := admin.mustDo(t, http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/credentials", `{"credential":{"user_id":"`+uid+`"}}`, http.StatusCreated)
	return identity.Credentials{AccessKey: netField(t, key, "credential", "access"), SecretKey: netField(t, key, "credential", "secret")}
}

// netField returns the string at keys in a JSON object.
func netField(t *testing.T, body string, keys ...string) string {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("decoding %s: %v", body, err)
	}
	for _, k := range keys {
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("no %v in %s", keys, body)
		}
		v = m[k]
	}
	s, ok := v.(string)
	if !ok || s == "" {
		t.Fatalf("no %v in %s", keys, body)
	}
	return s
}
