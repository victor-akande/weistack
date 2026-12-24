package mcp

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/agents"
)

// fakeSTS answers AssumeAgency with sessions lasting ttl from now(), and
// counts them; any other request records its security token.
type fakeSTS struct {
	ttl     time.Duration
	now     func() time.Time
	assumed atomic.Int32
	token   atomic.Value
}

func (f *fakeSTS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/sts/v5/agencies/assume" {
		n := f.assumed.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"credentials": map[string]string{
			"access_key_id": "SESSION" + strconv.Itoa(int(n)), "secret_access_key": "sk",
			"security_token": "token-" + strconv.Itoa(int(n)),
			"expiration":     f.now().Add(f.ttl).UTC().Format("2006-01-02T15:04:05.000Z"),
		}})
		return
	}
	f.token.Store(r.Header.Get("X-Security-Token"))
	w.WriteHeader(http.StatusOK)
}

func TestCallerRenewsBeforeExpiry(t *testing.T) {
	t.Parallel()
	now := time.Now()
	clock := func() time.Time { return now }
	sts := &fakeSTS{ttl: time.Hour, now: clock}
	srv := httptest.NewServer(sts)
	t.Cleanup(srv.Close)
	c, err := NewCaller(agents.File{Name: "bot", AgencyURN: "urn", AccessKey: "AK", SecretKey: "SK", TTLSeconds: 3600}, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	c.now = clock

	call := func() string {
		t.Helper()
		if status, _, _, err := c.Do(t.Context(), http.MethodGet, "/vpc/v1/p/vpcs", "", nil, nil); err != nil || status != 200 {
			t.Fatalf("Do = %d, %v", status, err)
		}
		return sts.token.Load().(string)
	}
	first, second := call(), call()
	if first != "token-1" || second != "token-1" || sts.assumed.Load() != 1 {
		t.Fatalf("one session for two calls: %q %q, assumed %d", first, second, sts.assumed.Load())
	}
	// Within renewBefore of its expiry, a new session starts.
	now = now.Add(time.Hour - renewBefore + time.Second)
	if got := call(); got != "token-2" {
		t.Errorf("after renewal the token is %q", got)
	}
}

func TestCallerRefusesIncompleteFiles(t *testing.T) {
	t.Parallel()
	if _, err := NewCaller(agents.File{Name: "bot"}, "http://127.0.0.1:1"); err == nil {
		t.Error("an empty agent file was accepted")
	}
	f := agents.File{Name: "bot", AgencyURN: "urn", AccessKey: "AK", SecretKey: "SK", TTLSeconds: 60}
	if _, err := NewCaller(f, "https://127.0.0.1:1"); err == nil {
		t.Error("an https endpoint without a CA was accepted")
	}
}

func TestFillEscapesParameters(t *testing.T) {
	t.Parallel()
	s := &Server{file: agents.File{ProjectID: "proj"}}
	op := Operation{Operation: "ShowVpc", Path: "/vpc/v1/{project_id}/vpcs/{vpc_id}", PathParams: []string{"project_id", "vpc_id"}}
	got, err := s.fill(op, map[string]string{"vpc_id": "a/../b?x"})
	if err != nil || got != "/vpc/v1/proj/vpcs/a%2F..%2Fb%3Fx" {
		t.Errorf("fill = %q, %v", got, err)
	}
	for _, bad := range []map[string]string{{}, {"vpc_id": ""}, {"vpc_id": ".."}} {
		if _, err := s.fill(op, bad); err == nil {
			t.Errorf("fill(%v) accepted", bad)
		}
	}
}

// TestFillDefaultsTheAccountForConfig: {domain_id} defaults to the agent's
// account for Config's operations, and only for those.
func TestFillDefaultsTheAccountForConfig(t *testing.T) {
	t.Parallel()
	s := &Server{file: agents.File{ProjectID: "proj", AccountID: "acct"}}
	op := Operation{Service: "rms", Operation: "ShowTrackerConfig",
		Path: "/rms/v1/resource-manager/domains/{domain_id}/tracker-config", PathParams: []string{"domain_id"}}
	for want, params := range map[string]map[string]string{
		"acct":  nil,
		"other": {"domain_id": "other"},
	} {
		got, err := s.fill(op, params)
		if err != nil || got != "/rms/v1/resource-manager/domains/"+want+"/tracker-config" {
			t.Errorf("fill(%v) = %q, %v; want account %s", params, got, err, want)
		}
	}
	op.Service = "iam"
	if got, err := s.fill(op, nil); err == nil {
		t.Errorf("another service's {domain_id} was filled in: %q", got)
	}
}

// throttling answers AssumeAgency, and refuses the first refuse of the
// other requests with status (429 when 0) and retryAfter, as WeiStack's
// -agent-rate does.
type throttling struct {
	refuse     int32
	status     int
	retryAfter string
	calls      atomic.Int32
	fakeSTS
}

func (f *throttling) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/sts/v5/agencies/assume" {
		f.fakeSTS.ServeHTTP(w, r)
		return
	}
	if f.calls.Add(1) <= f.refuse {
		if f.retryAfter != "" {
			w.Header().Set("Retry-After", f.retryAfter)
		}
		w.WriteHeader(cmp.Or(f.status, http.StatusTooManyRequests))
		return
	}
	w.WriteHeader(http.StatusOK)
}

func TestCallerWaitsOutThrottling(t *testing.T) {
	t.Parallel()
	limit := strconv.Itoa(int(maxThrottleWait / time.Second))
	over := strconv.Itoa(int(maxThrottleWait/time.Second) + 1)
	for _, tc := range []struct {
		name       string
		refuse     int32
		refusal    int
		retryAfter string
		status     int
		calls      int32
		waits      []time.Duration
	}{
		{"once", 1, 0, "1", 200, 2, []time.Duration{time.Second}},
		{"OBS's 503 SlowDown", 1, http.StatusServiceUnavailable, "1", 200, 2, []time.Duration{time.Second}},
		{"a 503 without Retry-After", 1, http.StatusServiceUnavailable, "", 503, 1, nil},
		{"up to the retries", throttleRetries, 0, limit, 200, throttleRetries + 1,
			slices.Repeat([]time.Duration{maxThrottleWait}, throttleRetries)},
		{"no more than the retries", throttleRetries + 1, 0, "1", 429, throttleRetries + 1,
			slices.Repeat([]time.Duration{time.Second}, throttleRetries)},
		{"too long a wait", 1, 0, over, 429, 1, nil},
		{"no Retry-After", 1, 0, "", 429, 1, nil},
		{"not seconds", 1, 0, "Fri, 04 Dec 2026 10:00:00 GMT", 429, 1, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			now := time.Now()
			f := &throttling{refuse: tc.refuse, status: tc.refusal, retryAfter: tc.retryAfter,
				fakeSTS: fakeSTS{ttl: time.Hour, now: func() time.Time { return now }}}
			srv := httptest.NewServer(f)
			t.Cleanup(srv.Close)
			c, err := NewCaller(agents.File{Name: "bot", AgencyURN: "urn", AccessKey: "AK", SecretKey: "SK", TTLSeconds: 3600}, srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			var waits []time.Duration
			c.wait = func(_ context.Context, d time.Duration) bool {
				waits = append(waits, d)
				return true
			}
			status, _, _, err := c.Do(t.Context(), http.MethodGet, "/vpc/v1/p/vpcs", "", nil, nil)
			if err != nil || status != tc.status || f.calls.Load() != tc.calls {
				t.Errorf("Do = %d, %v after %d requests; want %d after %d", status, err, f.calls.Load(), tc.status, tc.calls)
			}
			if !slices.Equal(waits, tc.waits) {
				t.Errorf("waits = %v, want %v", waits, tc.waits)
			}
		})
	}
}

func TestCallerStopsWaitingWhenTheCallEnds(t *testing.T) {
	t.Parallel()
	now := time.Now()
	f := &throttling{refuse: 1, retryAfter: "1", fakeSTS: fakeSTS{ttl: time.Hour, now: func() time.Time { return now }}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c, err := NewCaller(agents.File{Name: "bot", AgencyURN: "urn", AccessKey: "AK", SecretKey: "SK", TTLSeconds: 3600}, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	c.wait = func(context.Context, time.Duration) bool { return false }
	if status, _, _, err := c.Do(t.Context(), http.MethodGet, "/vpc/v1/p/vpcs", "", nil, nil); err != nil || status != 429 || f.calls.Load() != 1 {
		t.Errorf("Do = %d, %v after %d requests; want the 429, not sent again", status, err, f.calls.Load())
	}
}
