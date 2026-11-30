package app

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
)

// OBS's SSE-C keys travel in headers, which the log never keeps; WeiStack
// answers SSE-C with 501 before reading them, but the request is still
// recorded.
func init() {
	canaryFlows["obs sse-c key headers"] = func(t *testing.T, c *canaryClient) {
		admin := obsTraceClient{addr: c.inst.addr, creds: c.creds}
		admin.mustDo(t, http.MethodPut, "/canary-sse-bucket", "", nil, http.StatusOK)
		// A base64 key whose text is a canary.
		key := c.canary()
		key += strings.Repeat("A", obsSSECKeyChars-len(key)) + "="
		h := http.Header{}
		h.Set("x-obs-server-side-encryption-customer-algorithm", "AES256")
		h.Set("x-obs-server-side-encryption-customer-key", key)
		h.Set("x-obs-server-side-encryption-customer-key-MD5", c.canary())
		admin.mustDo(t, http.MethodPut, "/canary-sse-bucket/object", "data", h, http.StatusNotImplemented)
	}
}

// obsSSECKeyChars is the length of a base64 SSE-C key (32 bytes) before
// its padding.
const obsSSECKeyChars = 43

// obsTraceClient sends OBS requests signed with an OBS v2 signature, by
// path prefix, signed over the path without it.
type obsTraceClient struct {
	addr  string
	creds identity.Credentials
}

func (c obsTraceClient) do(t *testing.T, method, target, body string, header http.Header) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+c.addr+"/obs"+target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, vs := range header {
		req.Header[k] = vs
	}
	sigcheck.SignV2(req, sigcheck.SchemeOBS, c.creds.AccessKey, c.creds.SecretKey, req.URL.EscapedPath()[len("/obs"):], time.Now())
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	defer res.Body.Close()
	out, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	return res.StatusCode, string(out)
}

func (c obsTraceClient) mustDo(t *testing.T, method, target, body string, header http.Header, want int) {
	t.Helper()
	if status, out := c.do(t, method, target, body, header); status != want {
		t.Fatalf("%s %s = %d %s, want %d", method, target, status, out, want)
	}
}

// obsTraceUser creates, as the administrator, a user who holds no
// permissions, and returns an access key of theirs.
func obsTraceUser(t *testing.T, admin *canaryClient, name string) identity.Credentials {
	t.Helper()
	var domains struct {
		Domains []struct {
			ID string `json:"id"`
		} `json:"domains"`
	}
	if err := json.Unmarshal([]byte(admin.mustDo(t, http.MethodGet, "/iam/v3/auth/domains", "", http.StatusOK)), &domains); err != nil || len(domains.Domains) == 0 {
		t.Fatalf("domains: %+v, %v", domains, err)
	}
	var user struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}
	out := admin.mustDo(t, http.MethodPost, "/iam/v3.0/OS-USER/users",
		`{"user":{"name":"`+name+`","domain_id":"`+domains.Domains[0].ID+`"}}`, http.StatusCreated)
	if err := json.Unmarshal([]byte(out), &user); err != nil || user.User.ID == "" {
		t.Fatalf("create user: %s, %v", out, err)
	}
	var cred struct {
		Credential struct {
			Access string `json:"access"`
			Secret string `json:"secret"`
		} `json:"credential"`
	}
	out = admin.mustDo(t, http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/credentials",
		`{"credential":{"user_id":"`+user.User.ID+`"}}`, http.StatusCreated)
	if err := json.Unmarshal([]byte(out), &cred); err != nil || cred.Credential.Secret == "" {
		t.Fatalf("create access key: %s, %v", out, err)
	}
	return identity.Credentials{AccessKey: cred.Credential.Access, SecretKey: cred.Credential.Secret}
}

// TestOBSTraces: OBS's management and data operations, allowed and
// denied, are recorded under Huawei's trace names, resource types and
// resource names (the bucket, or "<bucket>:<key>" for an object).
func TestOBSTraces(t *testing.T) {
	t.Parallel()
	data, tls := t.TempDir(), t.TempDir()
	vars := persistVars(data)
	vars["WEISTACK_IAM"], vars["WEISTACK_TLS_DIR"] = "enforce", tls
	inst := startInstance(t, vars)
	creds, err := adminFromDir(tls)
	if err != nil {
		t.Fatal(err)
	}
	iam := &canaryClient{inst: inst, creds: creds, project: backupProject, observed: map[string]bool{}}
	admin := obsTraceClient{addr: inst.addr, creds: creds}
	nobody := obsTraceClient{addr: inst.addr, creds: obsTraceUser(t, iam, "obs-trace-nobody")}

	const bucket, key = "trace-bucket", "dir/object.txt"
	object := bucket + ":" + key
	encryption := `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault>` +
		`<SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`

	admin.mustDo(t, http.MethodPut, "/"+bucket, "", nil, http.StatusOK)
	admin.mustDo(t, http.MethodPut, "/"+bucket+"?encryption", encryption, nil, http.StatusOK)
	admin.mustDo(t, http.MethodGet, "/"+bucket+"?policy", "", nil, http.StatusNotFound)
	admin.mustDo(t, http.MethodPut, "/"+bucket+"/"+key, "hello", nil, http.StatusOK)
	nobody.mustDo(t, http.MethodGet, "/"+bucket+"/"+key, "", nil, http.StatusForbidden)
	nobody.mustDo(t, http.MethodPut, "/denied-bucket", "", nil, http.StatusForbidden)
	admin.mustDo(t, http.MethodDelete, "/"+bucket+"/"+key, "", nil, http.StatusNoContent)
	admin.mustDo(t, http.MethodDelete, "/"+bucket+"?encryption", "", nil, http.StatusNoContent)
	admin.mustDo(t, http.MethodDelete, "/"+bucket, "", nil, http.StatusNoContent)
	admin.mustDo(t, http.MethodGet, "/", "", nil, http.StatusOK)
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}

	for _, want := range []struct {
		operation, outcome          string
		trace, resourceType, id     string
		readOnly, derived, rejected bool
	}{
		{operation: "CreateBucket", outcome: audit.OutcomeAllowed, trace: "createBucket", resourceType: "bucket", id: bucket},
		{operation: "PutBucketEncryption", outcome: audit.OutcomeAllowed, trace: "setBucketEncryption", resourceType: "bucket", id: bucket},
		{operation: "GetBucket?policy", outcome: audit.OutcomeAllowed, trace: "getBucketPolicy", resourceType: "bucket", id: bucket, readOnly: true, derived: true, rejected: true},
		{operation: "PutObject", outcome: audit.OutcomeAllowed, trace: "PUT.OBJECT", resourceType: "OBJECT", id: object},
		{operation: "GetObject", outcome: audit.OutcomeDenied, trace: "GET.OBJECT", resourceType: "OBJECT", id: object, readOnly: true, rejected: true},
		{operation: "CreateBucket", outcome: audit.OutcomeDenied, trace: "createBucket", resourceType: "bucket", id: "denied-bucket", rejected: true},
		{operation: "DeleteObject", outcome: audit.OutcomeAllowed, trace: "DELETE.OBJECT", resourceType: "OBJECT", id: object},
		{operation: "DeleteBucketEncryption", outcome: audit.OutcomeAllowed, trace: "deleteBucketEncryption", resourceType: "bucket", id: bucket},
		{operation: "DeleteBucket", outcome: audit.OutcomeAllowed, trace: "deleteBucket", resourceType: "bucket", id: bucket},
		{operation: "ListBuckets", outcome: audit.OutcomeAllowed, trace: "listAllMyBuckets", resourceType: "bucket", readOnly: true},
	} {
		evs := auditEvents(t, data, audit.Filter{Operation: want.operation, Outcome: want.outcome, Limit: audit.MaxQueryLimit})
		if len(evs) != 1 {
			t.Errorf("%s %s: %d events, want 1: %+v", want.operation, want.outcome, len(evs), evs)
			continue
		}
		e := evs[0]
		if e.Op.Service != "OBS" || e.Op.TraceName != want.trace || e.Op.ResourceType != want.resourceType ||
			e.Op.ResourceID != want.id || e.Op.ResourceName != want.id ||
			e.Op.ReadOnly != want.readOnly || e.Op.Derived != want.derived ||
			(e.Result.Status >= http.StatusBadRequest) != want.rejected {
			t.Errorf("%s %s: event %+v, result %+v", want.operation, want.outcome, e.Op, e.Result)
		}
		// OBS bodies are streamed, never kept.
		if e.Request != "" || e.Response != "" {
			t.Errorf("%s: kept the bodies %q, %q", want.operation, e.Request, e.Response)
		}
	}
}
