package iam

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/sigcheck"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	policydoc "github.com/victor-akande/weistack/internal/core/policy"
)

const securityTokens = "/v3.0/OS-CREDENTIAL/securitytokens"

// temporary asks for temporary credentials, signed with ak.
func (e *env) temporary(t *testing.T, ak, identityBody string) (ak2, token string) {
	t.Helper()
	w, out := e.do(t, http.MethodPost, securityTokens, `{"auth":{"identity":`+identityBody+`}}`, as(ak)...)
	if w.Code != http.StatusCreated {
		t.Fatalf("securitytokens %s = %d %v", identityBody, w.Code, out)
	}
	c := obj(out["credential"])
	if _, err := time.Parse(keystoneTime, c["expires_at"].(string)); err != nil || c["secret"] == "" {
		t.Fatalf("credential = %v (%v)", c, err)
	}
	return c["access"].(string), c["securitytoken"].(string)
}

// allowsAs evaluates an action for p in a scope, as authz would,
// session policies included.
func (e *env) allowsAs(t *testing.T, p identity.Principal, sc authz.Scope, action string) bool {
	t.Helper()
	g, err := e.svc.Grants(t.Context(), p, sc)
	if err != nil {
		t.Fatal(err)
	}
	a := actions.MustLookup(action)
	req := policydoc.Request{Action: a.Name, Aliases: a.Aliases, Keys: g.Keys}
	if !g.All && !policydoc.Evaluate(req, g.Sources).Allowed {
		return false
	}
	return len(g.Session) == 0 || policydoc.Evaluate(req, g.Session).Allowed
}

func TestTemporaryCredentialsForOneself(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	now := time.Now()
	e.svc.now = func() time.Time { return now }
	partner, root, err := e.svc.NewAccount(t.Context(), "partner", nil)
	if err != nil {
		t.Fatal(err)
	}

	ak, token := e.temporary(t, root.AccessKey, `{"methods":["token"],"token":{"duration_seconds":1800}}`)
	p, secret, ok := e.svc.Temporary(t.Context(), ak, token)
	if !ok || secret == "" || !p.Temporary || p.AccountID != partner.ID || p.UserID != partner.RootUserID() || p.Session != nil {
		t.Fatalf("Temporary = %+v, %v", p, ok)
	}
	// The access key's own secret, and nobody else's.
	if _, _, ok := e.svc.Temporary(t.Context(), root.AccessKey, token); ok {
		t.Error("a security token resolved another access key")
	}
	tampered := []byte(token)
	tampered[len(tampered)/2] ^= 1
	if _, _, ok := e.svc.Temporary(t.Context(), ak, string(tampered)); ok {
		t.Error("a tampered security token resolved")
	}
	// Requests made with them act as their user.
	w, out := e.do(t, http.MethodGet, "/v3/auth/domains", "", append(as(ak), "X-Security-Token", token)...)
	if d := obj(list(out["domains"])[0]); w.Code != http.StatusOK || d["id"] != partner.ID {
		t.Errorf("domains with temporary credentials = %d %v", w.Code, out)
	}
	// They expire.
	now = now.Add(1801 * time.Second)
	if _, _, ok := e.svc.Temporary(t.Context(), ak, token); ok {
		t.Error("expired credentials resolved")
	}

	// A classic policy limits them on OBS only.
	ak, token = e.temporary(t, root.AccessKey, `{"methods":["token"],"policy":{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["obs:object:getObject"]}]}}`)
	p, _, ok = e.svc.Temporary(t.Context(), ak, token)
	if !ok || p.Session == nil || p.Session.OBSPolicy == "" {
		t.Fatalf("Temporary with a policy = %+v, %v", p, ok)
	}
	if !e.allowsAs(t, p, globalScope, "obs:object:getObject") || e.allowsAs(t, p, globalScope, "obs:object:putObject") {
		t.Error("the session policy does not limit OBS")
	}
	if !e.allowsAs(t, p, projectScope, "vpc:vpcs:create") {
		t.Error("the session policy limits a service other than OBS")
	}

	for _, body := range []string{
		`{"methods":["token"],"token":{"duration_seconds":899}}`,
		`{"methods":["token"],"token":{"duration_seconds":86401}}`,
		`{"methods":["password"]}`,
		`{"methods":["token"],"policy":{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["*"]}]}}`,
	} {
		w, out := e.do(t, http.MethodPost, securityTokens, `{"auth":{"identity":`+body+`}}`, as(root.AccessKey)...)
		if w.Code != http.StatusBadRequest || out["error_code"] != "IAM.0073" {
			t.Errorf("%s = %d %v", body, w.Code, out)
		}
	}
}

func TestTemporaryUserCannotManagePermanentAccessKeys(t *testing.T) {
	t.Parallel()
	for mode, refused := range map[string]bool{config.IAMEnforce: true, config.IAMAccept: false} {
		e := newEnvIAM(t, mode)
		userID, tmp := e.newSession(t, "temporary-user", `{"auth":{"identity":{"methods":["token"]}}}`)
		for _, c := range []struct {
			method, path, body string
			status             int
		}{
			{http.MethodPut, "/v3.0/OS-CREDENTIAL/credentials/" + tmp.permanent, `{"credential":{"description":"updated"}}`, http.StatusOK},
			{http.MethodPost, "/v3.0/OS-CREDENTIAL/credentials", `{"credential":{"user_id":"` + userID + `"}}`, http.StatusCreated},
		} {
			want := c.status
			if refused {
				want = http.StatusForbidden
			}
			code, out := e.signedSession(t, tmp.creds, tmp.token, c.method, c.path, c.body)
			if code != want {
				t.Errorf("%s: %s as a temporary user = %d %v, want %d", mode, c.method, code, out, want)
			}
		}
	}
}

func TestAssumingAgencies(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	partner, root, err := e.svc.NewAccount(t.Context(), "partner", nil)
	if err != nil {
		t.Fatal(err)
	}
	a := e.newClassicAgency(t, `{"name":"ops","domain_id":"`+testAccount.ID+`","trust_domain_name":"partner"}`)
	id := a["id"].(string)
	role := e.roleID(t, "VPC ReadOnlyAccess")
	e.want(t, http.StatusNoContent, http.MethodPut, "/v3.0/OS-AGENCY/projects/"+testProject+"/agencies/"+id+"/roles/"+role, "")

	// The partner assumes the agency, in the account that made it.
	ak, token := e.temporary(t, root.AccessKey,
		`{"methods":["assume_role"],"assume_role":{"agency_name":"ops","domain_name":"`+testAccount.Name+`","session_user":{"name":"alice"}}}`)
	p, _, ok := e.svc.Temporary(t.Context(), ak, token)
	if !ok || p.AccountID != testAccount.ID || p.AgencyID != id || p.AgencyName != "ops" || p.SessionName != "alice" || p.UserID != "" {
		t.Fatalf("Temporary = %+v, %v", p, ok)
	}
	if got := p.URN(testAccount); got != "sts::"+testAccount.ID+":assumed-agency:ops/alice" {
		t.Errorf("URN = %s", got)
	}
	// It may do what the agency was granted, and no more.
	if !e.allowsAs(t, p, projectScope, "vpc:vpcs:list") || e.allowsAs(t, p, projectScope, "vpc:vpcs:create") {
		t.Error("the agency's grants do not apply")
	}

	// Trust: the agency trusts the partner, not its own account.
	if !e.svc.Trusts(t.Context(), testAccount.ID, id, identity.Principal{AccountID: partner.ID, UserID: partner.RootUserID()}, nil) {
		t.Error("the agency does not trust the partner")
	}
	if e.svc.Trusts(t.Context(), testAccount.ID, id, identity.Principal{AccountID: testAccount.ID, UserID: testAccount.RootUserID()}, nil) {
		t.Error("the agency trusts its own account")
	}
	trust := strings.ReplaceAll(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["sts:agencies:assume"],"Principal":{"IAM":["iam::PARTNER:user:dev"]}}]}`, "PARTNER", partner.ID)
	v5 := obj(e.want(t, http.StatusCreated, http.MethodPost, "/v5/agencies", `{"agency_name":"ci","trust_policy":`+docJSON(trust)+`}`)["agency"])
	v5ID := v5["agency_id"].(string)
	if !e.svc.Trusts(t.Context(), testAccount.ID, v5ID, identity.Principal{AccountID: partner.ID, UserID: "u", UserName: "dev"}, nil) ||
		e.svc.Trusts(t.Context(), testAccount.ID, v5ID, identity.Principal{AccountID: partner.ID, UserID: "u", UserName: "ops"}, nil) {
		t.Error("a trust policy naming a user")
	}
	if got, longest, ok := e.svc.FindAgency(t.Context(), testAccount.ID, "ci"); !ok || got != v5ID || longest != time.Hour {
		t.Errorf("FindAgency = %s, %v, %v", got, longest, ok)
	}

	for _, name := range []string{"bob", strings.Repeat("a", 65), "1alice", "al ice"} {
		w, out := e.do(t, http.MethodPost, securityTokens,
			`{"auth":{"identity":{"methods":["assume_role"],"assume_role":{"agency_name":"ops","domain_id":"`+testAccount.ID+`","session_user":{"name":"`+name+`"}}}}}`, as(root.AccessKey)...)
		if w.Code != http.StatusBadRequest || out["error_code"] != "IAM.0073" {
			t.Errorf("session_user %q = %d %v", name, w.Code, out)
		}
	}

	// Unknown agencies, and credentials of a deleted one.
	w, out := e.do(t, http.MethodPost, securityTokens,
		`{"auth":{"identity":{"methods":["assume_role"],"assume_role":{"agency_name":"nobody","domain_id":"`+testAccount.ID+`"}}}}`, as(root.AccessKey)...)
	if w.Code != http.StatusForbidden || out["error_code"] != "IAM.0002" {
		t.Errorf("an unknown agency = %d %v", w.Code, out)
	}
	e.want(t, http.StatusNoContent, http.MethodDelete, "/v3.0/OS-AGENCY/agencies/"+id, "")
	if _, _, ok := e.svc.Temporary(t.Context(), ak, token); ok {
		t.Error("a deleted agency's credentials resolved")
	}
}

// TestClassicSessionLimit: a trust agency's max_session_duration limits
// the sessions the classic operation gives; a classic agency has none.
func TestClassicSessionLimit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	const limit = 2 * minSessionDuration
	trust := `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["sts:agencies:assume"],"Principal":{"IAM":["` + testAccount.ID + `"]}}]}`
	e.want(t, http.StatusCreated, http.MethodPost, "/v5/agencies",
		`{"agency_name":"short","trust_policy":`+docJSON(trust)+`,"max_session_duration":`+strconv.Itoa(limit)+`}`)
	e.newClassicAgency(t, `{"name":"ops","domain_id":"`+testAccount.ID+`","trust_domain_name":"`+testAccount.Name+`"}`)
	for _, tc := range []struct {
		agency string
		secs   int // 0: not sent
		want   int
	}{
		{"short", 0, http.StatusCreated},
		{"short", limit, http.StatusCreated},
		{"short", limit + 1, http.StatusBadRequest},
		{"short", maxClassicDuration, http.StatusBadRequest},
		{"ops", maxClassicDuration, http.StatusCreated},
		{"ops", maxClassicDuration + 1, http.StatusBadRequest},
	} {
		secs := ""
		if tc.secs > 0 {
			secs = `,"duration_seconds":` + strconv.Itoa(tc.secs)
		}
		w, out := e.do(t, http.MethodPost, securityTokens,
			`{"auth":{"identity":{"methods":["assume_role"],"assume_role":{"agency_name":"`+tc.agency+`","domain_id":"`+testAccount.ID+`"`+secs+`}}}}`)
		if w.Code != tc.want || (tc.want == http.StatusBadRequest && out["error_code"] != "IAM.0073") {
			t.Errorf("%s for %d s = %d %v, want %d", tc.agency, tc.secs, w.Code, out, tc.want)
		}
	}
}

func TestSessionPolicies(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	pol := e.newPolicy(t, "reader", "")
	p := identity.Principal{AccountID: testAccount.ID, UserID: testAccount.RootUserID(), Temporary: true,
		Session: &identity.Session{Policy: `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:*:list*"]}]}`}}
	if !e.allowsAs(t, p, projectScope, "vpc:vpcs:list") || e.allowsAs(t, p, projectScope, "vpc:vpcs:create") {
		t.Error("an inline session policy does not limit the root user")
	}
	p.Session = &identity.Session{PolicyIDs: []string{pol["policy_id"].(string)}}
	if !e.svc.SessionPolicies(t.Context(), testAccount.ID, p.Session.PolicyIDs) || e.svc.SessionPolicies(t.Context(), testAccount.ID, []string{"nope"}) {
		t.Error("SessionPolicies")
	}
	g, err := e.svc.Grants(t.Context(), p, projectScope)
	if err != nil || len(g.Session) != 1 {
		t.Errorf("Grants with policy_ids = %+v, %v", g, err)
	}
}

func TestReissueKeepsOBSPolicy(t *testing.T) {
	t.Parallel()
	body := `{"auth":{"identity":{"methods":["token"],"policy":{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["obs:*:*"]}]}}}}`
	for mode, want := range map[string]int{config.IAMEnforce: http.StatusBadRequest, config.IAMAccept: http.StatusCreated} {
		e := newEnvIAM(t, mode)
		_, first := e.newSession(t, "reissue-user", body)
		code, out := e.signedSession(t, first.creds, first.token, http.MethodPost, securityTokens, body)
		if code != want {
			t.Errorf("%s: reissuing with a policy = %d %v, want %d", mode, code, out, want)
		}
	}
}

type testSession struct {
	creds            identity.Credentials
	token, permanent string
}

// newSession creates a user with a key and gets temporary credentials
// for it with the securitytokens body given.
func (e *env) newSession(t *testing.T, name, body string) (string, testSession) {
	t.Helper()
	userID := obj(e.signedWant(t, testAdmin, http.StatusCreated, http.MethodPost, "/v3/users",
		`{"user":{"name":"`+name+`"}}`)["user"])["id"].(string)
	key := obj(e.signedWant(t, testAdmin, http.StatusCreated, http.MethodPost, "/v3.0/OS-CREDENTIAL/credentials",
		`{"credential":{"user_id":"`+userID+`"}}`)["credential"])
	permanent := identity.Credentials{AccessKey: key["access"].(string), SecretKey: key["secret"].(string)}
	tmp := obj(e.signedWant(t, permanent, http.StatusCreated, http.MethodPost, securityTokens, body)["credential"])
	return userID, testSession{
		creds:     identity.Credentials{AccessKey: tmp["access"].(string), SecretKey: tmp["secret"].(string)},
		token:     tmp["securitytoken"].(string),
		permanent: permanent.AccessKey,
	}
}

// signedSession is signed with temporary credentials and their token.
func (e *env) signedSession(t *testing.T, c identity.Credentials, token, method, path, body string) (int, map[string]any) {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = "iam.myhuaweicloud.com"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Security-Token", token)
	sigcheck.SignSDKHMAC(r, c.AccessKey, c.SecretKey, r.URL.Path, []byte(body), time.Now())
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// Temporary credentials carry the permanent key at their root, and its
// user, through every session made from them. A token without the two
// still works, and names none.
func TestTemporaryCredentialsCarryTheirRoot(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	issue := func(p identity.Principal) (identity.Principal, identity.TemporaryCredentials) {
		t.Helper()
		c, err := e.svc.IssueTemporary(t.Context(), p, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		got, _, ok := e.svc.Temporary(t.Context(), c.AccessKey, c.SecurityToken)
		if !ok {
			t.Fatalf("the credentials of %+v do not resolve", p)
		}
		return got, c
	}
	user := identity.Principal{AccountID: testAccount.ID, Admin: true, RootKey: "HPUAROOT", RootUser: "ann", RootUserID: "u-1"}
	p, _ := issue(user)
	for hop := range 3 {
		if p.RootKey != "HPUAROOT" || p.RootUser != "ann" || p.RootUserID != "u-1" || !p.Temporary {
			t.Fatalf("after %d sessions: root %q of %q", hop+1, p.RootKey, p.RootUser)
		}
		next, ok := identity.Principal{AccountID: testAccount.ID, Admin: true, RootKey: "HPUAOTHER"}.DerivedFrom(p)
		if !ok {
			t.Fatal("the chain is too long")
		}
		p, _ = issue(next)
	}
	if p.Via == nil || len(p.Via.Links) != 3 {
		t.Fatalf("lineage = %+v, want 3 sessions", p.Via)
	}

	user.RootKey, user.RootUser, user.RootUserID = "", "", ""
	old, c := issue(user)
	raw, err := base64.RawURLEncoding.DecodeString(c.SecurityToken)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := e.svc.vault.Open(raw, securityTokenLabel)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain, "root_key") || strings.Contains(plain, "root_user") || old.RootKey != "" || old.RootUser != "" || old.RootUserID != "" {
		t.Errorf("a token without a root names one: %+v", old)
	}
}
