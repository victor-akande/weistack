package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/agents"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
)

// fakeAgents keeps one agent, "bot", and trips after trip denials.
type fakeAgents struct {
	mu      sync.Mutex
	trip    int
	denials int
	bot     agents.Record
	revoked bool
}

func (f *fakeAgents) RegisterAgent(_ context.Context, a agents.Record) (agents.Record, error) {
	return a, nil
}

func (f *fakeAgents) ListAgents(context.Context) ([]agents.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return []agents.Record{f.bot}, nil
}

func (f *fakeAgents) GetAgent(_ context.Context, name string) (agents.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if name != f.bot.Name {
		return agents.Record{}, agents.ErrNotFound
	}
	return f.bot, nil
}

func (f *fakeAgents) SuspendAgent(_ context.Context, name, by, cause string) (agents.Record, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if name != f.bot.Name {
		return agents.Record{}, false, agents.ErrNotFound
	}
	if f.bot.Suspended {
		return f.bot, false, nil
	}
	f.bot.Suspended, f.bot.SuspendedBy, f.bot.Cause = true, by, cause
	return f.bot, true, nil
}

func (f *fakeAgents) ResumeAgent(_ context.Context, name string) (agents.Record, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if name != f.bot.Name {
		return agents.Record{}, false, agents.ErrNotFound
	}
	changed := f.bot.Suspended
	f.bot.Suspended, f.bot.SuspendedBy, f.bot.Cause = false, "", ""
	return f.bot, changed, nil
}

func (f *fakeAgents) RevokeAgent(_ context.Context, name string, now bool) (agents.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if name != f.bot.Name {
		return agents.Record{}, agents.ErrNotFound
	}
	at := enforceNow
	retire := at.Add(time.Hour)
	if now {
		retire = at
	}
	f.bot.RevokedAt, f.bot.RetireAt, f.revoked = &at, &retire, true
	return f.bot, nil
}

func (f *fakeAgents) RetireAgents(context.Context) ([]agents.Record, error) { return nil, nil }

func (f *fakeAgents) AgentDenied(_ context.Context, _, agencyName string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if agencyName != agents.IdentityName(f.bot.Name) {
		return "", false
	}
	f.denials++
	return f.bot.Name, f.denials == f.trip
}

func (f *fakeAgents) TripCause() string { return "too many denials" }

const (
	agentKey    = "AGENTSESSIONKEY00000"
	agentSecret = "agent-secret"
)

func newAgentsEnv(t *testing.T, trip int) (*auditEnv, *fakeAgents) {
	t.Helper()
	fake := &fakeAgents{trip: trip, bot: agents.Record{Name: "bot", AgencyID: "agency-1"}}
	e := newAuditEnv(t, config.IAMEnforce, func(o *Options) { o.Agents = fake })
	err := e.srv.dir.Register(agentKey, identity.Principal{
		AccountID: enforceAccount.ID, AgencyID: "agency-1", AgencyName: agents.IdentityName("bot"), SessionName: "bot-1",
	}, agentSecret)
	if err != nil {
		t.Fatal(err)
	}
	return e, fake
}

// systemEvents returns the system events named op.
func (c *capture) systemEvents(op string) []audit.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []audit.Event
	for _, e := range c.events {
		if e.Kind == audit.KindSystem && e.Op.Operation == op {
			out = append(out, e)
		}
	}
	return out
}

func TestAgentBreakerSuspendsOnDenials(t *testing.T) {
	t.Parallel()
	trip := 3
	e, fake := newAgentsEnv(t, trip)
	for i := range trip {
		// The trip's system event follows the denied request's, so only
		// the status is checked here.
		if code, _ := e.send(t, http.MethodPost, auditThings, agentKey, agentSecret); code != http.StatusForbidden {
			t.Fatalf("denial %d = %d", i+1, code)
		}
		if got := len(e.sink.systemEvents("agent.suspended")); (i == trip-1) != (got == 1) {
			t.Fatalf("after denial %d: %d agent.suspended events", i+1, got)
		}
	}
	ev := e.sink.systemEvents("agent.suspended")[0]
	if !strings.Contains(ev.Decision.Detail, "agent=bot by=breaker") || ev.Links.Origin == "" || ev.Op.ResourceID != "agency-1" {
		t.Errorf("agent.suspended = %+v", ev)
	}
	if !fake.bot.Suspended || fake.bot.SuspendedBy != suspendedByBreaker {
		t.Errorf("agent = %+v", fake.bot)
	}

	// Allowed calls and authentication failures never count.
	before := fake.denials
	e.send(t, http.MethodGet, auditThings, agentKey, agentSecret)
	e.send(t, http.MethodPost, auditThings, agentKey, "wrong")
	if fake.denials != before {
		t.Errorf("denials counted %d, want %d", fake.denials, before)
	}
}

// adminCall sends an admin API request signed by the administrator.
func adminCall(t *testing.T, e *auditEnv, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	r := request(method, "http://localhost"+path, "")
	sigcheck.SignSDKHMAC(r, enforceAdmin.AccessKey, enforceAdmin.SecretKey, r.URL.Path, nil, enforceNow)
	w := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(w, r)
	return w
}

func TestAgentAdminAPI(t *testing.T) {
	t.Parallel()
	e, fake := newAgentsEnv(t, 0)

	if w := adminCall(t, e, http.MethodGet, "/_weistack/agents"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"name":"bot"`) {
		t.Fatalf("list = %d %s", w.Code, w.Body)
	}
	if w := adminCall(t, e, http.MethodGet, "/_weistack/agents/ghost"); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "WeiStack.0404") {
		t.Errorf("show ghost = %d %s", w.Code, w.Body)
	}

	if w := adminCall(t, e, http.MethodPost, "/_weistack/agents/bot/suspend"); w.Code != http.StatusOK || !fake.bot.Suspended {
		t.Fatalf("suspend = %d %s", w.Code, w.Body)
	}
	adminCall(t, e, http.MethodPost, "/_weistack/agents/bot/suspend") // no change, no second event
	if evs := e.sink.systemEvents("agent.suspended"); len(evs) != 1 || !strings.Contains(evs[0].Decision.Detail, "by=administrator") {
		t.Errorf("agent.suspended = %+v", evs)
	}
	if w := adminCall(t, e, http.MethodPost, "/_weistack/agents/bot/resume"); w.Code != http.StatusOK || fake.bot.Suspended {
		t.Fatalf("resume = %d %s", w.Code, w.Body)
	}
	if evs := e.sink.systemEvents("agent.resumed"); len(evs) != 1 {
		t.Errorf("agent.resumed = %+v", evs)
	}

	if w := adminCall(t, e, http.MethodPost, "/_weistack/agents/bot/revoke?now=true"); w.Code != http.StatusOK || !fake.revoked {
		t.Fatalf("revoke = %d %s", w.Code, w.Body)
	}
	if len(e.sink.systemEvents("agent.revoked")) != 1 || len(e.sink.systemEvents("agent.retired")) != 1 {
		t.Error("revoke now did not record agent.revoked and agent.retired")
	}

	// Only the administrator.
	r := request(http.MethodPost, "http://localhost/_weistack/agents/bot/suspend", "")
	sigcheck.SignSDKHMAC(r, agentKey, agentSecret, r.URL.Path, nil, enforceNow)
	w := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized {
		t.Errorf("an agent suspending itself = %d", w.Code)
	}
}
