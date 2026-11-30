package app

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/identity"
)

// The DEW traces (KMS, CSMS, KPS): a create, an update, a delete and a
// refused request of each service record CTS's trace name, resource type
// and resource ID. The canary flows below send the secrets only these
// operations carry: the message KMS signs or MACs, and the root password
// a KPS bind sends for the server.

func init() {
	canaryFlows["kms signed and maced messages"] = func(t *testing.T, c *canaryClient) {
		base := "/kms/v1.0/" + c.project + "/kms/"
		sign := createKMSKey(t, c, "canary-sign", "EC_P256", "SIGN_VERIFY")
		msg := base64Canary(c)
		sig := field(t, c.mustDo(t, http.MethodPost, base+"sign",
			`{"key_id":"`+sign+`","signing_algorithm":"ECDSA_SHA_256","message_type":"RAW","message":"`+msg+`"}`, http.StatusOK), "signature")
		c.mustDo(t, http.MethodPost, base+"verify",
			`{"key_id":"`+sign+`","signing_algorithm":"ECDSA_SHA_256","message_type":"RAW","message":"`+msg+`","signature":"`+sig+`"}`, http.StatusOK)

		mac := createKMSKey(t, c, "canary-mac", "HMAC_256", "GENERATE_VERIFY_MAC")
		msg = base64Canary(c)
		tag := field(t, c.mustDo(t, http.MethodPost, base+"generate-mac",
			`{"key_id":"`+mac+`","mac_algorithm":"HMAC_SHA_256","message":"`+msg+`"}`, http.StatusOK), "mac")
		c.mustDo(t, http.MethodPost, base+"verify-mac",
			`{"key_id":"`+mac+`","mac_algorithm":"HMAC_SHA_256","message":"`+msg+`","mac":"`+tag+`"}`, http.StatusOK)
		c.saw(sig, tag)
	}
	canaryFlows["kms data keys"] = func(t *testing.T, c *canaryClient) {
		base := "/kms/v1.0/" + c.project + "/kms/"
		id := createKMSKey(t, c, "canary-envelope", "", "")
		out := c.mustDo(t, http.MethodPost, base+"create-datakey", `{"key_id":"`+id+`"}`, http.StatusOK)
		plain, sealed := field(t, out, "plain_text"), field(t, out, "cipher_text")
		got := field(t, c.mustDo(t, http.MethodPost, base+"decrypt-datakey",
			`{"key_id":"`+id+`","cipher_text":"`+sealed+`","datakey_cipher_length":"`+strconv.Itoa(len(plain)/2)+`"}`, http.StatusOK), "data_key")
		if got != plain {
			t.Errorf("decrypt-datakey = %q, want the key create-datakey made", got)
		}
		c.saw(got)
	}
	canaryFlows["kps bind password"] = func(t *testing.T, c *canaryClient) {
		base := "/kms/v3/" + c.project + "/keypairs"
		c.mustDo(t, http.MethodPost, base, `{"keypair":{"name":"canary-bind"}}`, http.StatusOK)
		auth := `"auth":{"type":"password","key":"` + c.canary() + `"}`
		c.mustDo(t, http.MethodPost, base+"/associate",
			`{"keypair_name":"canary-bind","server":{"id":"canary-server",`+auth+`}}`, http.StatusAccepted)
		c.mustDo(t, http.MethodPost, base+"/batch-associate",
			`{"batch_keypairs":[{"keypair_name":"canary-bind","server":{"id":"canary-server",`+auth+`}}]}`, http.StatusAccepted)
		c.mustDo(t, http.MethodPost, base+"/disassociate", `{"server":{"id":"canary-server",`+auth+`}}`, http.StatusAccepted)
	}
}

// base64Canary returns a canary that is valid Base64, as KMS's messages
// must be.
func base64Canary(c *canaryClient) string {
	s := c.canary()
	for len(s)%4 != 0 {
		s += "A"
	}
	return s
}

// saw adds secrets a response returned under a field the global names
// do not cover, for the canary test to look for.
func (c *canaryClient) saw(secrets ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range secrets {
		if len(s) >= minObservedSecret {
			c.observed[s] = true
		}
	}
}

// createKMSKey creates a key with the spec and usage ("" for the
// default) and returns its ID.
func createKMSKey(t *testing.T, c *canaryClient, alias, spec, usage string) string {
	t.Helper()
	body := `{"key_alias":"` + alias + `"`
	if spec != "" {
		body += `,"key_spec":"` + spec + `","key_usage":"` + usage + `"`
	}
	out := c.mustDo(t, http.MethodPost, "/kms/v1.0/"+c.project+"/kms/create-key", body+"}", http.StatusOK)
	return field(t, out, "key_info.key_id")
}

// field returns the string at a dotted path of a JSON object.
func field(t *testing.T, body, path string) string {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("%s: %v", body, err)
	}
	for _, k := range strings.Split(path, ".") {
		m, _ := v.(map[string]any)
		v = m[k]
	}
	s, ok := v.(string)
	if !ok {
		t.Fatalf("no string at %s in %s", path, body)
	}
	return s
}

// wantTrace is an event the test expects.
type wantTrace struct {
	op, name, resourceType, resourceID, resourceName string
	status                                           int
}

func TestDEWTraces(t *testing.T) {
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

	// A user without permissions, for the refused requests.
	uid := field(t, admin.mustDo(t, http.MethodPost, "/iam/v5/users", `{"name":"dew-auditor"}`, http.StatusCreated), "user.user_id")
	out := admin.mustDo(t, http.MethodPost, "/iam/v5/users/"+uid+"/access-keys", "", http.StatusCreated)
	nobody := &canaryClient{inst: inst, project: backupProject, observed: map[string]bool{}, creds: identity.Credentials{
		AccessKey: field(t, out, "access_key.access_key_id"), SecretKey: field(t, out, "access_key.secret_access_key"),
	}}

	var want []wantTrace
	const (
		ok, accepted, refused = http.StatusOK, http.StatusAccepted, http.StatusForbidden
		noContent             = http.StatusNoContent
	)

	// KMS: the key named in the body, or in the path.
	kms := "/kms/v1.0/" + backupProject + "/kms/"
	key := createKMSKey(t, admin, "audit-key", "", "")
	admin.mustDo(t, http.MethodPost, kms+"update-key-alias", `{"key_id":"`+key+`","key_alias":"audit-key-2"}`, ok)
	admin.mustDo(t, http.MethodPost, kms+key+"/tags/action", `{"action":"delete","tags":[{"key":"k"}]}`, noContent)
	nobody.mustDo(t, http.MethodPost, kms+"enable-key", `{"key_id":"`+key+`"}`, refused)
	nobody.mustDo(t, http.MethodDelete, kms+key+"/tags/k", "", refused)
	admin.mustDo(t, http.MethodPost, kms+"schedule-key-deletion", `{"key_id":"`+key+`","pending_days":"30"}`, ok)
	want = append(want,
		wantTrace{"CreateKey", "createKey", "cmk", key, "audit-key", ok},
		wantTrace{"UpdateKeyAlias", "updateKeyAlias", "cmk", key, "audit-key", ok},
		wantTrace{"BatchDeleteKmsTags", "batchDeleteKmsTags", "cmk", key, "", noContent},
		wantTrace{"EnableKey", "enableKey", "cmk", key, "", refused},
		wantTrace{"DeleteTag", "deleteKeyTag", "cmk", key, "", refused},
		wantTrace{"DeleteKey", "scheduleKeyDeletion", "cmk", key, "audit-key-2", ok},
	)

	// CSMS: the secret named in the path, with its ID.
	secrets := "/kms/v1/" + backupProject + "/secrets"
	sec := field(t, admin.mustDo(t, http.MethodPost, secrets, `{"name":"audit-secret","secret_string":"s3cr3t-value"}`, ok), "secret.id")
	admin.mustDo(t, http.MethodPut, secrets+"/audit-secret", `{"description":"audited"}`, ok)
	nobody.mustDo(t, http.MethodDelete, secrets+"/audit-secret", "", refused)
	admin.mustDo(t, http.MethodDelete, secrets+"/audit-secret", "", noContent)
	want = append(want,
		wantTrace{"CreateSecret", "createSecret", "secret", sec, "audit-secret", ok},
		wantTrace{"UpdateSecret", "updateSecret", "secret", sec, "audit-secret", ok},
		wantTrace{"DeleteSecret", "forceDeleteSecret", "secret", sec, "audit-secret", refused},
		wantTrace{"DeleteSecret", "forceDeleteSecret", "secret", sec, "audit-secret", noContent},
	)

	// KPS: a key pair's name is its ID.
	keypairs := "/kms/v3/" + backupProject + "/keypairs"
	admin.mustDo(t, http.MethodPost, keypairs, `{"keypair":{"name":"audit-kp"}}`, ok)
	admin.mustDo(t, http.MethodPut, keypairs+"/audit-kp", `{"keypair":{"description":"audited"}}`, ok)
	nobody.mustDo(t, http.MethodDelete, keypairs+"/audit-kp", "", refused)
	admin.mustDo(t, http.MethodDelete, keypairs+"/audit-kp", "", noContent)
	admin.mustDo(t, http.MethodPost, keypairs+"/disassociate", `{"server":{"id":"audit-server"}}`, accepted)
	want = append(want,
		wantTrace{"CreateKeypair", "createOrImportKeypair", "keypair", "audit-kp", "audit-kp", ok},
		wantTrace{"UpdateKeypairDescription", "updateKeypairDescription", "keypair", "audit-kp", "audit-kp", ok},
		wantTrace{"DeleteKeypair", "deleteKeypair", "keypair", "audit-kp", "audit-kp", refused},
		wantTrace{"DeleteKeypair", "deleteKeypair", "keypair", "audit-kp", "audit-kp", noContent},
		wantTrace{"DisassociateKeypair", "unbindKeypair", "keypair", "audit-server", "", accepted},
	)

	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}
	for _, w := range want {
		evs := auditEvents(t, data, audit.Filter{Operation: w.op, ResourceID: w.resourceID, Limit: audit.MaxQueryLimit})
		var found *audit.Event
		for i := range evs {
			if evs[i].Result.Status == w.status {
				found = &evs[i]
			}
		}
		if found == nil {
			t.Errorf("%s %s: no event with status %d in %+v", w.op, w.resourceID, w.status, evs)
			continue
		}
		e := found.Op
		if e.TraceName != w.name || e.ResourceType != w.resourceType || e.ResourceName != w.resourceName || found.Kind != audit.KindAPI {
			t.Errorf("%s %d: trace %q, type %q, name %q; want %q, %q, %q",
				w.op, w.status, e.TraceName, e.ResourceType, e.ResourceName, w.name, w.resourceType, w.resourceName)
		}
		if outcome := found.Decision.Outcome; (w.status == refused) != (outcome == audit.OutcomeDenied) {
			t.Errorf("%s %d: outcome %q", w.op, w.status, outcome)
		}
	}
}
