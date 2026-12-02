package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
