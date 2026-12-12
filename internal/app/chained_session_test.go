package app

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/identity"
)

// chainEnv is an enforcing WeiStack with a 15 minute agent that may assume
// agencies, and its session.
func chainEnv(t *testing.T) (agentEnv, session, time.Time, string) {
	t.Helper()
	e := newAgentEnv(t)
	doc := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(doc, []byte(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["sts:agencies:assume","iam:tokens:assume"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	e.mustRun(t, "create", "chain", "-ttl", "15m", "-policy-file", doc)
	f := e.readAgentFile(t, "chain")
	status, out := e.do(t, identity.Credentials{AccessKey: f.AccessKey, SecretKey: f.SecretKey}, "", http.MethodPost, "/sts/v5/agencies/assume",
		`{"agency_urn":"`+f.AgencyURN+`","agency_session_name":"agent","duration_seconds":900}`)
	if status != http.StatusOK {
		t.Fatalf("assume the agent: %d %s", status, out)
	}
	s, end := stsSession(t, out)
	account, _, _ := strings.Cut(strings.TrimPrefix(f.AgencyURN, "iam::"), ":")
	return e, s, end, account
}

// stsSession reads an AssumeAgency response.
func stsSession(t *testing.T, out string) (session, time.Time) {
	t.Helper()
	var res struct {
		Credentials struct {
			AccessKeyID     string `json:"access_key_id"`
			SecretAccessKey string `json:"secret_access_key"`
			SecurityToken   string `json:"security_token"`
			Expiration      string `json:"expiration"`
		} `json:"credentials"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("%s: %v", out, err)
	}
	end, err := time.Parse(time.RFC3339, res.Credentials.Expiration)
	if err != nil {
		t.Fatal(err)
	}
	c := res.Credentials
	return session{creds: identity.Credentials{AccessKey: c.AccessKeyID, SecretKey: c.SecretAccessKey}, token: c.SecurityToken}, end
}

// selfAssumingAgency creates a trust agency of account that trusts the
// account and may itself assume agencies, so its sessions can chain.
func selfAssumingAgency(t *testing.T, e agentEnv, account, name string) string {
	t.Helper()
	trust := `{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"sts:agencies:assume\"],\"Principal\":{\"IAM\":[\"` + account + `\"]}}]}`
	status, out := e.do(t, e.admin, "", http.MethodPost, "/iam/v5/agencies",
		`{"agency_name":"`+name+`","trust_policy":"`+trust+`","max_session_duration":43200}`)
	if status != http.StatusCreated {
		t.Fatalf("create agency: %d %s", status, out)
	}
	var ag struct {
		Agency struct {
			ID string `json:"agency_id"`
		} `json:"agency"`
	}
	_ = json.Unmarshal([]byte(out), &ag)
	status, out = e.do(t, e.admin, "", http.MethodPost, "/iam/v5/policies",
		`{"policy_name":"`+name+`-assume","policy_document":"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"sts:agencies:assume\"]}]}"}`)
	if status != http.StatusCreated {
		t.Fatalf("create policy: %d %s", status, out)
	}
	var pol struct {
		Policy struct {
			ID string `json:"policy_id"`
		} `json:"policy"`
	}
	_ = json.Unmarshal([]byte(out), &pol)
	if status, out = e.do(t, e.admin, "", http.MethodPost, "/iam/v5/policies/"+pol.Policy.ID+"/attach-agency",
		`{"agency_id":"`+ag.Agency.ID+`"}`); status != http.StatusOK {
		t.Fatalf("attach: %d %s", status, out)
	}
	return "iam::" + account + ":agency:" + name
}

// TestChainedSessionEndsWithItsParent: a session that assumes an agency
// (role chaining) gets credentials that end no later than it does, however
// often the chain repeats. Before the fix a 15 minute agent session got an
// hour, and a fresh hour at every further hop.
func TestChainedSessionEndsWithItsParent(t *testing.T) {
	t.Parallel()
	e, s, end, account := chainEnv(t)
	hop := selfAssumingAgency(t, e, account, "hop")
	cur := s
	for i := range 4 {
		status, out := e.do(t, cur.creds, cur.token, http.MethodPost, "/sts/v5/agencies/assume",
			`{"agency_urn":"`+hop+`","agency_session_name":"hop`+strconv.Itoa(i)+`","duration_seconds":3600}`)
		if status != http.StatusOK {
			t.Fatalf("hop %d: %d %s", i, status, out)
		}
		next, exp := stsSession(t, out)
		if exp.After(end) {
			t.Errorf("hop %d ends %v, %v after the agent's session", i, exp, exp.Sub(end).Round(time.Second))
		}
		cur = next
	}
}

// TestChainedSessionEndsWhenItsAgentIsRevoked: revoking or suspending an
// agent ends the sessions chained from it, though they belong to another
// agency.
func TestChainedSessionEndsWhenItsAgentIsRevoked(t *testing.T) {
	t.Parallel()
	for _, how := range [][]string{{"suspend", "chain"}, {"revoke", "chain", "-now"}} {
		t.Run(how[0], func(t *testing.T) {
			t.Parallel()
			e, s, _, account := chainEnv(t)
			hop := selfAssumingAgency(t, e, account, "hop")
			assume := func(c session, name string) (int, string) {
				return e.do(t, c.creds, c.token, http.MethodPost, "/sts/v5/agencies/assume",
					`{"agency_urn":"`+hop+`","agency_session_name":"`+name+`"}`)
			}
			status, out := assume(s, "first")
			if status != http.StatusOK {
				t.Fatalf("hop: %d %s", status, out)
			}
			first, _ := stsSession(t, out)
			status, out = assume(first, "second")
			if status != http.StatusOK {
				t.Fatalf("second hop: %d %s", status, out)
			}
			second, _ := stsSession(t, out)
			e.mustRun(t, how...)
			for name, c := range map[string]session{"first": first, "second": second} {
				if status, _ := assume(c, "after"); status != http.StatusUnauthorized {
					t.Errorf("after %s, the %s chained session acts: %d, want 401", how[0], name, status)
				}
			}
		})
	}
}

// TestClassicAgencyFromASessionEndsWithIt: the classic path, IAM's
// assume_role token method, is bounded the same way.
func TestClassicAgencyFromASessionEndsWithIt(t *testing.T) {
	t.Parallel()
	e, s, end, account := chainEnv(t)
	status, out := e.do(t, e.admin, "", http.MethodPost, "/iam/v3.0/OS-AGENCY/agencies",
		`{"agency":{"name":"classic-hop","domain_id":"`+account+`","trust_domain_id":"`+account+`","duration":"ONEDAY"}}`)
	if status != http.StatusCreated {
		t.Skipf("a classic agency trusting its own account: %d %s", status, out)
	}
	status, out = e.do(t, s.creds, s.token, http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/securitytokens",
		`{"auth":{"identity":{"methods":["assume_role"],"assume_role":{"agency_name":"classic-hop","domain_id":"`+account+`","duration_seconds":86400}}}}`)
	if status != http.StatusCreated {
		t.Fatalf("assume_role from a session: %d %s", status, out)
	}
	var res struct {
		Credential struct {
			ExpiresAt string `json:"expires_at"`
		} `json:"credential"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatal(err)
	}
	exp, err := time.Parse(time.RFC3339, res.Credential.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	if exp.After(end) {
		t.Errorf("classic credentials from a 15 minute session end %v, %v after it", exp, exp.Sub(end).Round(time.Second))
	}
}
