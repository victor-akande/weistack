package app

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/victor-akande/weistack/internal/core/identity"
)

// call sends a request signed with c, which must answer want, and returns
// the body.
func (e agentEnv) call(t *testing.T, want int, c identity.Credentials, method, path, body string) string {
	t.Helper()
	code, out := e.do(t, c, "", method, path, body)
	if code != want {
		t.Fatalf("%s %s = %d %s, want %d", method, path, code, out, want)
	}
	return out
}

// accountID is the emulator's own account.
func (e agentEnv) accountID(t *testing.T) string {
	t.Helper()
	var d struct {
		Domains []struct{ ID string }
	}
	if err := json.Unmarshal([]byte(e.call(t, http.StatusOK, e.admin, http.MethodGet, "/iam/v3/auth/domains", "")), &d); err != nil || len(d.Domains) == 0 {
		t.Fatalf("domains: %v %v", d, err)
	}
	return d.Domains[0].ID
}

const testUserPassword = "Test-Passw0rd-one"

// newUser makes an IAM user with a password and an access key, in the
// admin group if inAdmin.
func (e agentEnv) newUser(t *testing.T, name string, inAdmin bool) (string, identity.Credentials) {
	t.Helper()
	id := jsonField(t, e.call(t, http.StatusCreated, e.admin, http.MethodPost, "/iam/v3/users",
		`{"user":{"name":"`+name+`","password":"`+testUserPassword+`"}}`), "user", "id")
	key := e.call(t, http.StatusCreated, e.admin, http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/credentials", `{"credential":{"user_id":"`+id+`"}}`)
	if inAdmin {
		var g struct {
			Groups []struct{ ID string }
		}
		if err := json.Unmarshal([]byte(e.call(t, http.StatusOK, e.admin, http.MethodGet, "/iam/v3/groups?name=admin", "")), &g); err != nil || len(g.Groups) != 1 {
			t.Fatalf("the admin group: %v %v", g, err)
		}
		e.call(t, http.StatusNoContent, e.admin, http.MethodPut, "/iam/v3/groups/"+g.Groups[0].ID+"/users/"+id, "")
	}
	return id, identity.Credentials{AccessKey: jsonField(t, key, "credential", "access"), SecretKey: jsonField(t, key, "credential", "secret")}
}

// temporaryOf returns temporary credentials of c's user, with extra
// members in the request's identity.
func (e agentEnv) temporaryOf(t *testing.T, c identity.Credentials, extra string) session {
	t.Helper()
	out := e.call(t, http.StatusCreated, c, http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/securitytokens", `{"auth":{"identity":{"methods":["token"]`+extra+`}}}`)
	return session{
		creds: identity.Credentials{AccessKey: jsonField(t, out, "credential", "access"), SecretKey: jsonField(t, out, "credential", "secret")},
		token: jsonField(t, out, "credential", "securitytoken"),
	}
}

// openAgency makes an agency that trusts the account itself, and holds
// the IAM 5.0 policy doc. It returns its URN.
func (e agentEnv) openAgency(t *testing.T, name, doc string) string {
	t.Helper()
	account := e.accountID(t)
	quote := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	trust := `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["sts:agencies:assume"],"Principal":{"IAM":["` + account + `"]}}]}`
	agency := jsonField(t, e.call(t, http.StatusCreated, e.admin, http.MethodPost, "/iam/v5/agencies",
		`{"agency_name":"`+name+`","trust_policy":`+quote(trust)+`}`), "agency", "agency_id")
	policy := jsonField(t, e.call(t, http.StatusCreated, e.admin, http.MethodPost, "/iam/v5/policies",
		`{"policy_name":"`+name+`-policy","policy_document":`+quote(doc)+`}`), "policy", "policy_id")
	e.call(t, http.StatusOK, e.admin, http.MethodPost, "/iam/v5/policies/"+policy+"/attach-agency", `{"agency_id":"`+agency+`"}`)
	return "iam::" + account + ":agency:" + name
}

const allowEverything = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["*:*:*"]}]}`

// TestTemporaryCredentialsMakeNoPermanentKey: whoever they act as, and
// whatever they are allowed, temporary credentials neither create nor
// activate an access key, in either API. They may still delete one.
func TestTemporaryCredentialsMakeNoPermanentKey(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	_, boss := e.newUser(t, "boss", true)
	code, out := e.do(t, boss, "", http.MethodPost, "/sts/v5/agencies/assume",
		`{"agency_urn":"`+e.openAgency(t, "manager", allowEverything)+`","agency_session_name":"s1"}`)
	if code != http.StatusOK {
		t.Fatalf("assume = %d %s", code, out)
	}
	agency, _ := stsSession(t, out)

	const classic, v5 = "/iam/v3.0/OS-CREDENTIAL/credentials", "/iam/v5/users/"
	for name, s := range map[string]session{
		"administrator": e.temporaryOf(t, e.admin, ""),
		"IAM user":      e.temporaryOf(t, boss, ""),
		"agency":        agency,
	} {
		// Each acts on a user with room for one more key.
		id, key := e.newUser(t, "target-of-"+map[string]string{"administrator": "admin", "IAM user": "user", "agency": "agency"}[name], false)
		e.call(t, http.StatusOK, e.admin, http.MethodPut, v5+id+"/access-keys/"+key.AccessKey, `{"status":"inactive"}`)
		for _, c := range []struct{ method, path, body, code string }{
			{http.MethodPost, classic, `{"credential":{"user_id":"` + id + `"}}`, "IAM.0002"},
			{http.MethodPut, classic + "/" + key.AccessKey, `{"credential":{"status":"active"}}`, "IAM.0002"},
			{http.MethodPost, v5 + id + "/access-keys", "", "PAP5.0001"},
			{http.MethodPut, v5 + id + "/access-keys/" + key.AccessKey, `{"status":"active"}`, "PAP5.0001"},
		} {
			code, out := e.do(t, s.creds, s.token, c.method, c.path, c.body)
			if code != http.StatusForbidden || jsonField(t, out, "error_code") != c.code {
				t.Errorf("%s: %s %s = %d %s, want 403 %s", name, c.method, c.path, code, out, c.code)
			}
		}
		if code, _ := e.do(t, key, "", http.MethodGet, "/iam/v3/auth/domains", ""); code != http.StatusUnauthorized {
			t.Errorf("%s: the inactive key now answers %d", name, code)
		}
		if code, out := e.do(t, s.creds, s.token, http.MethodDelete, v5+id+"/access-keys/"+key.AccessKey, ""); code != http.StatusNoContent {
			t.Errorf("%s: deleting a key = %d %s", name, code, out)
		}
	}
}

// TestTemporaryCredentialsTakeNothingPermanent: the administrator's
// temporary credentials use the admin API, except for what would outlive
// them: a new account's keys, a backup, which holds every secret, the stored
// state, which holds password hashes, and a suspended agent's access. Without enforcement nothing is refused.
func TestTemporaryCredentialsTakeNothingPermanent(t *testing.T) {
	t.Parallel()
	e := newAgentEnvWith(t, persistVars(t.TempDir()))
	e.mustRun(t, "create", "bot", "-policy", "readonly")
	e.mustRun(t, "suspend", "bot")
	s := e.temporaryOf(t, e.admin, "")
	routes := []struct {
		method, path, body string
		want               int // for the administrator's own key
	}{
		{http.MethodPost, "/_weistack/accounts", `{"name":"partner"}`, http.StatusCreated},
		{http.MethodGet, "/_weistack/backup", "", http.StatusOK},
		{http.MethodGet, "/_weistack/state", "", http.StatusOK},
		{http.MethodPost, "/_weistack/agents/bot/resume", "", http.StatusOK},
	}
	for _, c := range routes {
		code, out := e.do(t, s.creds, s.token, c.method, c.path, c.body)
		if code != http.StatusForbidden || jsonField(t, out, "error_code") != "WeiStack.0403" {
			t.Errorf("temporary credentials: %s %s = %d %.200q, want 403", c.method, c.path, code, out)
		}
	}
	for _, path := range []string{"/_weistack/accounts", "/_weistack/agents"} {
		if code, out := e.do(t, s.creds, s.token, http.MethodGet, path, ""); code != http.StatusOK {
			t.Errorf("temporary credentials: GET %s = %d %s", path, code, out)
		}
	}
	if code, out := e.do(t, s.creds, s.token, http.MethodPost, "/_weistack/agents/bot/suspend", ""); code != http.StatusOK {
		t.Errorf("temporary credentials: suspending = %d %s", code, out)
	}
	for _, c := range routes {
		if code, out := e.do(t, e.admin, "", c.method, c.path, c.body); code != c.want {
			t.Errorf("the administrator's key: %s %s = %d %.200q, want %d", c.method, c.path, code, out, c.want)
		}
	}

	open := newAgentEnvWith(t, map[string]string{"WEISTACK_IAM": "accept"})
	s = open.temporaryOf(t, open.admin, "")
	if code, out := open.do(t, s.creds, s.token, http.MethodPost, "/_weistack/accounts", `{"name":"partner"}`); code != http.StatusCreated {
		t.Errorf("-iam=accept: adding an account = %d %.200q", code, out)
	}
}
