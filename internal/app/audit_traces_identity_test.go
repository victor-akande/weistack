package app

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/identity"
)

// The identity services' traces: IAM (classic and 5.0), STS and EPS.

// The token and temporary-credential requests carry bearer secrets the
// global names miss: the token a request rescopes or exchanges, and the
// MFA passcode of a password login.
func init() {
	canaryFlows["iam token bodies"] = func(t *testing.T, c *canaryClient) {
		identityBody := func(methods, extra string) string {
			return `{"auth":{"identity":{"methods":` + methods + `,` + extra + `}}}`
		}
		token := `"token":{"id":"` + c.canary() + `"}`
		totp := `"totp":{"user":{"id":"u1","passcode":"` + c.canary() + `"}}`
		password := `"password":{"user":{"id":"u1","password":"` + c.canary() + `"}}`
		for _, body := range []string{
			identityBody(`["token"]`, token),
			identityBody(`["password","totp"]`, password+","+totp),
			identityBody(`["password"]`, password+","+token+","+totp),
		} {
			c.do(t, http.MethodPost, "/iam/v3/auth/tokens", body, true, nil)
		}
		c.do(t, http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/securitytokens", identityBody(`["token"]`, token), false, nil)
		c.do(t, http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/securitytokens",
			identityBody(`["assume_role"]`, `"assume_role":{"agency_name":"none","domain_id":"none"},`+token), false, nil)
	}
}

// identityTrace is what one event must say.
type identityTrace struct {
	op       string
	status   int
	name     string
	resource string
	id       string
	derived  bool
}

// jsonField returns the string at path in a JSON object.
func jsonField(t *testing.T, body string, path ...string) string {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		t.Fatalf("decoding %s: %v", body, err)
	}
	for _, k := range path {
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("%s: no %v", body, path)
		}
		v = m[k]
	}
	s, ok := v.(string)
	if !ok {
		t.Fatalf("%s: %v is not a string", body, path)
	}
	return s
}

// postToken sends an unsigned token request and returns the status, the
// token and the body.
func postToken(t *testing.T, inst *instance, body string) (int, string, string) {
	t.Helper()
	res, err := http.Post("http://"+inst.addr+"/iam/v3/auth/tokens", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, res.Header.Get("X-Subject-Token"), string(out)
}

// TestIdentityTraces: creates, updates, deletes and denied requests of
// IAM, STS and EPS each record their CTS trace and resource, and no
// password or token reaches the log.
func TestIdentityTraces(t *testing.T) {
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
	account := jsonField(t, admin.mustDo(t, http.MethodGet, "/sts/v5/caller-identity", "", http.StatusOK), "account_id")

	// IAM 5.0: a user, renamed, given a key, and deleted.
	out := admin.mustDo(t, http.MethodPost, "/iam/v5/users", `{"name":"traced-user"}`, http.StatusCreated)
	userID := jsonField(t, out, "user", "user_id")
	admin.mustDo(t, http.MethodPut, "/iam/v5/users/"+userID, `{"new_user_name":"traced-renamed"}`, http.StatusOK)
	out = admin.mustDo(t, http.MethodPost, "/iam/v5/users/"+userID+"/access-keys", "", http.StatusCreated)
	keyID := jsonField(t, out, "access_key", "access_key_id")
	admin.mustDo(t, http.MethodDelete, "/iam/v5/users/"+userID+"/access-keys/"+keyID, "", http.StatusNoContent)

	// A user with no permissions, for the denied requests.
	out = admin.mustDo(t, http.MethodPost, "/iam/v5/users", `{"name":"traced-nobody"}`, http.StatusCreated)
	nobodyID := jsonField(t, out, "user", "user_id")
	out = admin.mustDo(t, http.MethodPost, "/iam/v5/users/"+nobodyID+"/access-keys", "", http.StatusCreated)
	nobody := &canaryClient{inst: inst, project: backupProject, observed: map[string]bool{}, creds: identity.Credentials{
		AccessKey: jsonField(t, out, "access_key", "access_key_id"), SecretKey: jsonField(t, out, "access_key", "secret_access_key"),
	}}
	nobody.mustDo(t, http.MethodDelete, "/iam/v5/users/"+userID, "", http.StatusForbidden)
	admin.mustDo(t, http.MethodDelete, "/iam/v5/users/"+userID, "", http.StatusNoContent)

	// Classic IAM: a group, a custom policy, a user with a password and
	// its tokens, temporary credentials, and an agency.
	out = admin.mustDo(t, http.MethodPost, "/iam/v3/groups", `{"group":{"name":"traced-group"}}`, http.StatusCreated)
	groupID := jsonField(t, out, "group", "id")
	nobody.mustDo(t, http.MethodPatch, "/iam/v3/groups/"+groupID, `{"group":{"description":"denied"}}`, http.StatusForbidden)
	admin.mustDo(t, http.MethodPatch, "/iam/v3/groups/"+groupID, `{"group":{"description":"traced"}}`, http.StatusOK)
	admin.mustDo(t, http.MethodDelete, "/iam/v3/groups/"+groupID, "", http.StatusNoContent)

	out = admin.mustDo(t, http.MethodPost, "/iam/v3.0/OS-ROLE/roles",
		`{"role":{"display_name":"TracedPolicy","type":"AX","description":"d","policy":{"Version":"1.1",`+
			`"Statement":[{"Effect":"Allow","Action":["obs:bucket:GetBucketAcl"],"Resource":["obs:*:*:bucket:*"]}]}}}`, http.StatusCreated)
	roleID := jsonField(t, out, "role", "id")

	password := strings.Join([]string{"Traced", "-pw-", "7Q"}, "")
	out = admin.mustDo(t, http.MethodPost, "/iam/v3/users", `{"user":{"name":"traced-login","password":"`+password+`"}}`, http.StatusCreated)
	loginID := jsonField(t, out, "user", "id")
	status, token, body := postToken(t, inst,
		`{"auth":{"identity":{"methods":["password"],"password":{"user":{"id":"`+loginID+`","password":"`+password+`"}}}}}`)
	if status != http.StatusCreated || token == "" {
		t.Fatalf("password token = %d %s", status, body)
	}
	if status, scoped, body := postToken(t, inst, `{"auth":{"identity":{"methods":["token"],"token":{"id":"`+token+`"}}}}`); status != http.StatusCreated || scoped == "" {
		t.Fatalf("scoped token = %d %s", status, body)
	}
	if status, _, body := postToken(t, inst,
		`{"auth":{"identity":{"methods":["password"],"password":{"user":{"id":"`+loginID+`","password":"wrong"}}}}}`); status != http.StatusUnauthorized {
		t.Fatalf("wrong password = %d %s", status, body)
	}
	out = admin.mustDo(t, http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/securitytokens", `{"auth":{"identity":{"methods":["token"]}}}`, http.StatusCreated)
	tempKey := jsonField(t, out, "credential", "access")

	out = admin.mustDo(t, http.MethodPost, "/iam/v3.0/OS-AGENCY/agencies",
		`{"agency":{"name":"traced-agency","domain_id":"`+account+`","trust_domain_id":"`+account+`"}}`, http.StatusCreated)
	agencyID := jsonField(t, out, "agency", "id")
	out = admin.mustDo(t, http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/securitytokens",
		`{"auth":{"identity":{"methods":["assume_role"],"assume_role":{"agency_name":"traced-agency","domain_id":"`+account+`"}}}}`, http.StatusCreated)
	agencyKey := jsonField(t, out, "credential", "access")

	// STS: assuming the agency, allowed and denied.
	urn := "iam::" + account + ":agency:traced-agency"
	assume := `{"agency_urn":"` + urn + `","agency_session_name":"traced-session"}`
	admin.mustDo(t, http.MethodPost, "/sts/v5/agencies/assume", assume, http.StatusOK)
	nobody.mustDo(t, http.MethodPost, "/sts/v5/agencies/assume", assume, http.StatusForbidden)

	// EPS serves only its list.
	admin.mustDo(t, http.MethodGet, "/eps/v1.0/enterprise-projects", "", http.StatusOK)
	nobody.mustDo(t, http.MethodGet, "/eps/v1.0/enterprise-projects", "", http.StatusForbidden)

	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}

	for _, want := range []identityTrace{
		{"CreateUserV5", http.StatusCreated, "createUserV5", "user", userID, false},
		{"UpdateUserV5", http.StatusOK, "updateUserV5", "user", userID, false},
		{"CreateAccessKeyV5", http.StatusCreated, "createAccessKeyV5", "AccessKey", keyID, false},
		{"DeleteAccessKeyV5", http.StatusNoContent, "deleteAccessKeyV5", "AccessKey", keyID, false},
		{"DeleteUserV5", http.StatusForbidden, "deleteUserV5", "user", userID, false},
		{"DeleteUserV5", http.StatusNoContent, "deleteUserV5", "user", userID, false},
		{"KeystoneCreateGroup", http.StatusCreated, "createGroup", "userGroup", groupID, false},
		{"KeystoneUpdateGroup", http.StatusForbidden, "updateGroup", "userGroup", groupID, false},
		{"KeystoneUpdateGroup", http.StatusOK, "updateGroup", "userGroup", groupID, false},
		{"KeystoneDeleteGroup", http.StatusNoContent, "deleteGroup", "userGroup", groupID, false},
		{"CreateCloudServiceCustomPolicy", http.StatusCreated, "createRole", "Policy", roleID, false},
		{"KeystoneCreateUser", http.StatusCreated, "createUser", "user", loginID, false},
		{"KeystoneCreateUserToken", http.StatusCreated, "createTokenByPwd", "token", loginID, false},
		{"KeystoneCreateUserToken", http.StatusUnauthorized, "createTokenByPwd", "token", loginID, false},
		{"KeystoneCreateScopedToken", http.StatusCreated, "createTokenByToken", "token", loginID, true},
		{"CreateTemporaryAccessKey", http.StatusCreated, "createV3SecurityTokenByToken", "securityToken", tempKey, false},
		{"CreateAgency", http.StatusCreated, "createAgency", "agency", agencyID, false},
		{"CreateTemporaryAccessKeyByAgency", http.StatusCreated, "createV3SecurityTokenByAssumeRole", "securityToken", agencyKey, false},
		{"AssumeAgency", http.StatusOK, "agencyAssume", "agency", agencyID + ":traced-session", false},
		{"AssumeAgency", http.StatusForbidden, "agencyAssume", "agency", urn, false},
		{"ListEnterpriseProject", http.StatusOK, "listEnterpriseProject", "enterpriseProject", "", true},
		{"ListEnterpriseProject", http.StatusForbidden, "listEnterpriseProject", "enterpriseProject", "", true},
	} {
		// The event of that status, the one naming the resource if
		// several have it (two users are created).
		var found *audit.Event
		evs := auditEvents(t, data, audit.Filter{Operation: want.op, Limit: audit.MaxQueryLimit})
		for i := range evs {
			if evs[i].Result.Status == want.status && (found == nil || evs[i].Op.ResourceID == want.id) {
				found = &evs[i]
			}
		}
		if found == nil {
			t.Errorf("%s: no event with status %d in %+v", want.op, want.status, evs)
			continue
		}
		op := found.Op
		if op.TraceName != want.name || op.ResourceType != want.resource || op.ResourceID != want.id || op.Derived != want.derived {
			t.Errorf("%s %d: trace %q, resource %q %q, derived %v; want %q, %q %q, %v",
				want.op, want.status, op.TraceName, op.ResourceType, op.ResourceID, op.Derived, want.name, want.resource, want.id, want.derived)
		}
		if want.status == http.StatusForbidden && found.Decision.Outcome != audit.OutcomeDenied {
			t.Errorf("%s denied: decision %+v", want.op, found.Decision)
		}
		for _, secret := range []string{password, token} {
			if strings.Contains(found.Request, secret) || strings.Contains(found.Response, secret) {
				t.Errorf("%s %d keeps a password or token: %s %s", want.op, want.status, found.Request, found.Response)
			}
		}
	}
	// The scoped token's request is kept, with the token it rescopes hidden.
	for _, e := range auditEvents(t, data, audit.Filter{Operation: "KeystoneCreateScopedToken"}) {
		if !strings.Contains(e.Request, `"id":"`+audit.HiddenValue+`"`) {
			t.Errorf("scoped token request = %s", e.Request)
		}
	}
}
