package app

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/identity"
)

// testAgentRate is the -agent-rate of TestAgentRateLimit: a burst of
// twice that, then 429.
const testAgentRate = 2

// An agent over -agent-rate gets API Gateway's throttling error with
// Retry-After. Its sessions share one bucket; another agent, the
// administrator and the agent's bootstrap key are not limited. The
// refusal is audited as refused by rate and does not trip the breaker
// (#202).
func TestAgentRateLimit(t *testing.T) {
	t.Parallel()
	e := newAgentEnvWith(t, map[string]string{
		"WEISTACK_AGENT_RATE": strconv.Itoa(testAgentRate),
		"WEISTACK_AGENT_TRIP": "1/5m", // one denial would trip it
		"WEISTACK_AUDIT_SYNC": "true",
	})
	e.mustRun(t, "create", "busy", "-policy", "readonly")
	e.mustRun(t, "create", "calm", "-policy", "readonly")
	busy, calm := e.readAgentFile(t, "busy"), e.readAgentFile(t, "calm")
	first, second := e.mustAssume(t, busy), e.mustAssume(t, busy)
	other := e.mustAssume(t, calm)

	// The burst, spent across two sessions of the same agent.
	start := time.Now()
	for i := range 2 * testAgentRate {
		s := first
		if i%2 == 1 {
			s = second
		}
		if status := e.listVPCs(t, s, busy.ProjectID); status != http.StatusOK {
			t.Fatalf("request %d of the burst = %d, want 200", i+1, status)
		}
	}
	// Then many at once from each session: the bucket refills while they
	// run, so on a slow machine some pass, but never all.
	const atOnce = 12
	answers := map[string][]rawResponse{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for name, s := range map[string]session{"first": first, "second": second} {
		for range atOnce {
			wg.Go(func() {
				res := e.raw(t, s.creds, s.token, http.MethodGet, "/vpc/v1/"+busy.ProjectID+"/vpcs")
				mu.Lock()
				defer mu.Unlock()
				answers[name] = append(answers[name], res)
			})
		}
	}
	wg.Wait()
	passed, refused := 2*testAgentRate, 0
	for name, all := range answers {
		before := refused
		for _, res := range all {
			if res.status == http.StatusOK {
				passed++
				continue
			}
			refused++
			if res.status != http.StatusTooManyRequests || !strings.Contains(res.body, `"APIGW.0308"`) ||
				!strings.Contains(res.body, "The throttling threshold has been reached.") {
				t.Errorf("over the rate = %d %s, want 429 APIGW.0308", res.status, res.body)
			}
			if secs, err := strconv.Atoi(res.retryAfter); err != nil || secs < 1 {
				t.Errorf("Retry-After = %q, want whole seconds", res.retryAfter)
			}
		}
		if refused == before {
			t.Errorf("the %s session was never refused in %d requests at once", name, atOnce)
		}
	}
	// One bucket for both sessions: a full one, and what came back since.
	if most := 2*testAgentRate + int(time.Since(start).Seconds()*testAgentRate); passed > most {
		t.Errorf("%d requests passed, want at most %d", passed, most)
	}

	if status := e.listVPCs(t, other, calm.ProjectID); status != http.StatusOK {
		t.Errorf("another agent = %d, want 200", status)
	}
	for i := range 2*testAgentRate + 1 {
		if status, _ := e.do(t, e.admin, "", http.MethodGet, "/vpc/v1/"+busy.ProjectID+"/vpcs", ""); status != http.StatusOK {
			t.Fatalf("the administrator's request %d = %d, want 200", i+1, status)
		}
	}
	if status, _ := e.assume(t, busy); status != http.StatusOK {
		t.Errorf("the bootstrap key = %d, want 200", status)
	}

	status, out := e.do(t, e.admin, "", http.MethodGet, "/_weistack/audit?outcome=refused&limit=50", "")
	if status != http.StatusOK {
		t.Fatalf("audit = %d %s", status, out)
	}
	var page struct {
		Events []struct {
			Decision struct{ Outcome, By string } `json:"decision"`
			Actor    struct {
				AgencyName string `json:"agency_name"`
			} `json:"actor"`
		} `json:"events"`
	}
	if err := json.Unmarshal([]byte(out), &page); err != nil {
		t.Fatal(err)
	}
	rated := 0
	for _, ev := range page.Events {
		if ev.Decision.By == "rate" && strings.HasSuffix(ev.Actor.AgencyName, "busy") {
			rated++
		}
	}
	if rated != refused {
		t.Errorf("audit events refused by rate = %d, want %d: %s", rated, refused, out)
	}
	if list := e.mustRun(t, "list"); strings.Contains(list, "suspended") {
		t.Errorf("throttling tripped the breaker: %s", list)
	}
}

// -agent-rate 0 never throttles.
func TestAgentRateZeroIsNoLimit(t *testing.T) {
	t.Parallel()
	e := newAgentEnvWith(t, map[string]string{"WEISTACK_AGENT_RATE": "0"})
	e.mustRun(t, "create", "free", "-policy", "readonly")
	f := e.readAgentFile(t, "free")
	s := e.mustAssume(t, f)
	for i := range 4 * testAgentRate {
		if status := e.listVPCs(t, s, f.ProjectID); status != http.StatusOK {
			t.Fatalf("request %d = %d, want 200", i+1, status)
		}
	}
}

type rawResponse struct {
	status     int
	body       string
	retryAfter string
}

// raw is do, keeping the Retry-After header.
func (e agentEnv) raw(t *testing.T, creds identity.Credentials, token, method, path string) rawResponse {
	t.Helper()
	var r rawResponse
	r.status, r.body = e.doWith(t, creds, token, method, path, "", func(h http.Header) { r.retryAfter = h.Get("Retry-After") })
	return r
}
