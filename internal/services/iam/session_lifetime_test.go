package iam

import (
	"net/http"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
)

// sessionEnv is an enforcing IAM service with an agency session of the given length.
func sessionEnv(t *testing.T, ttl time.Duration) (*env, identity.TemporaryCredentials, identity.Credentials) {
	t.Helper()
	e := newEnvIAM(t, config.IAMEnforce)
	out := e.signedWant(t, testAdmin, http.StatusCreated, http.MethodPost, "/v5/agencies",
		`{"agency_name":"bounded","trust_policy":"`+trustPartner+`","max_session_duration":3600}`)
	agencyID := obj(out["agency"])["agency_id"].(string)
	p, ok := e.svc.AgencyPrincipal(t.Context(), testAccount.ID, agencyID, "bounded-1")
	if !ok {
		t.Fatal("no agency principal")
	}
	sess, err := e.svc.IssueTemporary(t.Context(), p, ttl)
	if err != nil {
		t.Fatal(err)
	}
	_, secret, ok := e.svc.Temporary(t.Context(), sess.AccessKey, sess.SecurityToken)
	if !ok {
		t.Fatal("the session does not resolve")
	}
	return e, sess, identity.Credentials{AccessKey: sess.AccessKey, SecretKey: secret}
}

// mint asks a session, as itself, for temporary credentials of the given length.
func mint(t *testing.T, e *env, sess identity.TemporaryCredentials, creds identity.Credentials, seconds string) (int, time.Time) {
	t.Helper()
	code, resp := e.signedSession(t, creds, sess.SecurityToken, http.MethodPost, securityTokens,
		`{"auth":{"identity":{"methods":["token"],"token":{"duration_seconds":`+seconds+`}}}}`)
	if code != http.StatusCreated {
		return code, time.Time{}
	}
	exp, err := time.Parse(keystoneTime, obj(resp["credential"])["expires_at"].(string))
	if err != nil {
		t.Fatal(err)
	}
	return code, exp
}

// TestSessionCannotOutliveItself: an agency session, which is what an AI agent
// holds, must not mint credentials that outlive it. Before the fix a 15 minute
// session obtained credentials valid for 24 hours, and could do so again with
// them, so the length of an agent's session bounded nothing.
func TestSessionCannotOutliveItself(t *testing.T) {
	t.Parallel()
	e, sess, creds := sessionEnv(t, 15*time.Minute)
	code, exp := mint(t, e, sess, creds, "86400")
	if code != http.StatusCreated {
		return // refusing is as good as capping
	}
	if exp.After(sess.ExpiresAt) {
		t.Errorf("a %v session minted credentials valid until %v, %v past its own expiry",
			15*time.Minute, exp, exp.Sub(sess.ExpiresAt).Round(time.Minute))
	}
}

// TestMintedCredentialsKeepTheirSessionsEnd: credentials minted from a
// credential that was itself minted from a session still end with the first.
func TestMintedCredentialsKeepTheirSessionsEnd(t *testing.T) {
	t.Parallel()
	e, sess, creds := sessionEnv(t, 20*time.Minute)
	code, resp := e.signedSession(t, creds, sess.SecurityToken, http.MethodPost, securityTokens,
		`{"auth":{"identity":{"methods":["token"],"token":{"duration_seconds":86400}}}}`)
	if code != http.StatusCreated {
		t.Fatalf("minting from a session: %d", code)
	}
	c := obj(resp["credential"])
	second := identity.TemporaryCredentials{
		AccessKey: c["access"].(string), SecretKey: c["secret"].(string), SecurityToken: c["securitytoken"].(string),
	}
	code, exp := mint(t, e, second, identity.Credentials{AccessKey: second.AccessKey, SecretKey: second.SecretKey}, "86400")
	if code == http.StatusCreated && exp.After(sess.ExpiresAt) {
		t.Errorf("a second generation ends %v, after the first session's end %v", exp, sess.ExpiresAt)
	}
}

// TestShorterRequestIsHonoured: the cap only shortens. A request for less than
// the session has left gets what it asked for.
func TestShorterRequestIsHonoured(t *testing.T) {
	t.Parallel()
	e, sess, creds := sessionEnv(t, time.Hour)
	code, exp := mint(t, e, sess, creds, "900")
	if code != http.StatusCreated {
		t.Fatalf("a 15 minute request from an hour-long session: %d", code)
	}
	if left := exp.Sub(sess.ExpiresAt); left > 0 {
		t.Errorf("minted credentials end %v after their session", left)
	}
	if got, want := time.Until(exp), 14*time.Minute; got < want {
		t.Errorf("a 900 s request got only %v", got.Round(time.Second))
	}
}
