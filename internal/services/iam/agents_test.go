package iam

import (
	"errors"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/agents"
)

const adminKey = "ADMINKEY000000000000"

// newAgent makes agent name's user and agency through the API, as
// `weistack agent create` does, registers it, and returns it with a
// session of its agency lasting ttl.
func (e *env) newAgent(t *testing.T, name string, ttl time.Duration) (a Agent, ak, token string) {
	t.Helper()
	ident := agents.IdentityName(name)
	w, out := e.do(t, http.MethodPost, "/v5/users", `{"name":"`+ident+`"}`, as(adminKey)...)
	if w.Code != http.StatusCreated {
		t.Fatalf("create user = %d %v", w.Code, out)
	}
	userID := obj(out["user"])["user_id"].(string)
	w, out = e.do(t, http.MethodPost, "/v5/agencies",
		`{"agency_name":"`+ident+`","trust_policy":"`+trustPartner+`","max_session_duration":`+strconv.Itoa(int(ttl/time.Second))+`}`, as(adminKey)...)
	if w.Code != http.StatusCreated {
		t.Fatalf("create agency = %d %v", w.Code, out)
	}
	agencyID := obj(out["agency"])["agency_id"].(string)
	a, err := e.svc.RegisterAgent(t.Context(), Agent{Name: name, UserID: userID, AgencyID: agencyID, Policy: "readonly", TTLSeconds: int(ttl / time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	p, ok := e.svc.AgencyPrincipal(t.Context(), testAccount.ID, agencyID, name+"-1")
	if !ok {
		t.Fatal("no agency principal")
	}
	creds, err := e.svc.IssueTemporary(t.Context(), p, ttl)
	if err != nil {
		t.Fatal(err)
	}
	return a, creds.AccessKey, creds.SecurityToken
}

func (e *env) sessionWorks(t *testing.T, ak, token string) bool {
	t.Helper()
	_, _, ok := e.svc.Temporary(t.Context(), ak, token)
	return ok
}

func TestAgentRegistration(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, _, _ := e.newAgent(t, "bot", time.Hour)
	if a.CreatedAt.IsZero() || a.Suspended || a.RevokedAt != nil {
		t.Fatalf("registered = %+v", a)
	}
	if _, err := e.svc.RegisterAgent(t.Context(), a); !errors.Is(err, agents.ErrExists) {
		t.Errorf("registering twice: %v", err)
	}
	for _, bad := range []Agent{
		{Name: "", UserID: a.UserID, AgencyID: a.AgencyID, TTLSeconds: 3600},
		{Name: "has space", UserID: a.UserID, AgencyID: a.AgencyID, TTLSeconds: 3600},
		{Name: "other", UserID: a.UserID, AgencyID: a.AgencyID, TTLSeconds: 3600}, // not its user's name
		{Name: "bot2", UserID: "nobody", AgencyID: a.AgencyID, TTLSeconds: 3600},
		{Name: "bot", UserID: a.UserID, AgencyID: a.AgencyID, TTLSeconds: 0},
	} {
		if _, err := e.svc.RegisterAgent(t.Context(), bad); !errors.Is(err, agents.ErrInvalid) && !errors.Is(err, agents.ErrExists) {
			t.Errorf("RegisterAgent(%+v) = %v", bad, err)
		}
	}
	all, err := e.svc.ListAgents(t.Context())
	if err != nil || len(all) != 1 || all[0].Name != "bot" {
		t.Fatalf("ListAgents = %+v, %v", all, err)
	}
}

func TestAgentSuspendAndResume(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, ak, token := e.newAgent(t, "bot", time.Hour)
	if !e.sessionWorks(t, ak, token) {
		t.Fatal("a live session does not resolve")
	}

	a, changed, err := e.svc.SuspendAgent(t.Context(), "bot", "administrator", "looked wrong")
	if err != nil || !changed || !a.Suspended || a.SuspendedBy != "administrator" || a.Cause != "looked wrong" {
		t.Fatalf("SuspendAgent = %+v %v %v", a, changed, err)
	}
	if e.sessionWorks(t, ak, token) {
		t.Error("a suspended agent's session still resolves")
	}
	if !e.svc.AgentSuspended(t.Context(), testAccount.ID, agents.IdentityName("bot")) {
		t.Error("AgentSuspended = false")
	}
	if _, changed, _ := e.svc.SuspendAgent(t.Context(), "bot", "breaker", "again"); changed {
		t.Error("suspending twice changed the agent")
	}

	a, changed, err = e.svc.ResumeAgent(t.Context(), "bot")
	if err != nil || !changed || a.Suspended || a.Cause != "" {
		t.Fatalf("ResumeAgent = %+v %v %v", a, changed, err)
	}
	if !e.sessionWorks(t, ak, token) {
		t.Error("a resumed agent's session does not resolve")
	}
	if _, _, err := e.svc.SuspendAgent(t.Context(), "ghost", "administrator", ""); !errors.Is(err, agents.ErrNotFound) {
		t.Errorf("suspending no agent: %v", err)
	}
}

func TestAgentBreakerTrips(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	limit, window := 3, time.Minute
	e.svc.breaker = breaker{limit: limit, window: window}
	now := time.Now()
	e.svc.now = func() time.Time { return now }
	e.newAgent(t, "bot", time.Hour)
	ident := agents.IdentityName("bot")

	// Denials that fall out of the window do not add up.
	for range limit - 1 {
		if _, tripped := e.svc.AgentDenied(t.Context(), testAccount.ID, ident); tripped {
			t.Fatal("tripped early")
		}
	}
	now = now.Add(window + time.Second)
	for i := range limit {
		name, tripped := e.svc.AgentDenied(t.Context(), testAccount.ID, ident)
		if want := i == limit-1; tripped != want || (tripped && name != "bot") {
			t.Fatalf("denial %d: tripped = %v %q", i+1, tripped, name)
		}
	}
	// Not an agent, or another account: never counted.
	for range 2 * limit {
		if _, tripped := e.svc.AgentDenied(t.Context(), testAccount.ID, "deployer"); tripped {
			t.Fatal("a plain agency tripped")
		}
		if _, tripped := e.svc.AgentDenied(t.Context(), "0123456789abcdef0123456789abcdef", ident); tripped {
			t.Fatal("another account's agency tripped")
		}
	}

	off := newEnv(t)
	off.newAgent(t, "bot", time.Hour)
	for range 2 * limit {
		if _, tripped := off.svc.AgentDenied(t.Context(), testAccount.ID, ident); tripped {
			t.Fatal("tripped with the breaker off")
		}
	}
}

func TestAgentRevoke(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ttl := time.Hour
	now := time.Now()
	e.svc.now = func() time.Time { return now }
	a, ak, token := e.newAgent(t, "bot", ttl)

	r, err := e.svc.RevokeAgent(t.Context(), "bot", false)
	if err != nil || r.RevokedAt == nil || r.RetireAt == nil || !r.RetireAt.Equal(r.RevokedAt.Add(ttl)) {
		t.Fatalf("RevokeAgent = %+v, %v", r, err)
	}
	// The user (and so its key) is gone: no new session.
	if w, _ := e.do(t, http.MethodGet, "/v5/users/"+a.UserID, ""); w.Code != http.StatusNotFound {
		t.Errorf("the agent's user after revoke = %d", w.Code)
	}
	// The live session runs on, as on Huawei.
	if !e.sessionWorks(t, ak, token) {
		t.Error("revoking ended a live session")
	}
	if _, _, err := e.svc.ResumeAgent(t.Context(), "bot"); !errors.Is(err, agents.ErrRevoked) {
		t.Errorf("resuming a revoked agent: %v", err)
	}
	// Retired once every session has expired.
	if retired, err := e.svc.RetireAgents(t.Context()); err != nil || len(retired) != 0 {
		t.Fatalf("RetireAgents early = %+v, %v", retired, err)
	}
	now = now.Add(ttl)
	retired, err := e.svc.RetireAgents(t.Context())
	if err != nil || len(retired) != 1 {
		t.Fatalf("RetireAgents = %+v, %v", retired, err)
	}
	if w, _ := e.do(t, http.MethodGet, "/v5/agencies/"+a.AgencyID, ""); w.Code != http.StatusNotFound {
		t.Errorf("the agent's agency after retiring = %d", w.Code)
	}
	if _, err := e.svc.GetAgent(t.Context(), "bot"); !errors.Is(err, agents.ErrNotFound) {
		t.Errorf("GetAgent after retiring: %v", err)
	}
}

func TestAgentRevokeNow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, ak, token := e.newAgent(t, "bot", time.Hour)
	if _, err := e.svc.RevokeAgent(t.Context(), "bot", true); err != nil {
		t.Fatal(err)
	}
	if e.sessionWorks(t, ak, token) {
		t.Error("revoke now left a session working")
	}
	if w, _ := e.do(t, http.MethodGet, "/v5/agencies/"+a.AgencyID, ""); w.Code != http.StatusNotFound {
		t.Errorf("the agent's agency after revoke now = %d", w.Code)
	}
	if all, _ := e.svc.ListAgents(t.Context()); len(all) != 0 {
		t.Errorf("agents after revoke now = %+v", all)
	}
}
