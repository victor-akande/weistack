package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
)

// openTestLog opens an audit log in a temporary directory.
func openTestLog(t *testing.T) *audit.Log {
	t.Helper()
	l, err := audit.Open(audit.Options{
		Dir:           filepath.Join(t.TempDir(), "audit"),
		CheckpointKey: []byte("0123456789abcdef0123456789abcdef"),
		Logger:        slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

// seeded is the operation of the events seedAudit records.
const seeded = "SeededOperation"

// seedAudit records n API events, one second apart from base, the i-th
// with request ID req-i, and odd ones denied.
func seedAudit(t *testing.T, l *audit.Log, base time.Time, n int) {
	t.Helper()
	for i := range n {
		outcome := audit.OutcomeAllowed
		if i%2 == 1 {
			outcome = audit.OutcomeDenied
		}
		e := audit.Event{
			Time:     base.Add(time.Duration(i) * time.Second),
			Kind:     audit.KindAPI,
			Actor:    audit.Actor{PrincipalURN: fmt.Sprintf("iam::acct:user:u%d", i)},
			Op:       audit.Op{Service: "VPC", Operation: seeded, ResourceID: fmt.Sprintf("res-%d", i)},
			Decision: audit.Decision{Outcome: outcome},
			Links:    audit.Links{RequestID: fmt.Sprintf("req-%d", i), TraceID: fmt.Sprintf("trace-%d", i)},
		}
		if err := l.Record(context.Background(), e); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
}

type auditPage struct {
	Events     []audit.Event `json:"events"`
	NextMarker string        `json:"next_marker"`
}

// getAudit reads GET /_weistack/audit with query q, as the administrator.
func getAudit(t *testing.T, e *enforceEnv, q url.Values) (int, auditPage, map[string]any) {
	t.Helper()
	target := "http://localhost/_weistack/audit"
	if len(q) > 0 {
		target += "?" + q.Encode()
	}
	r := request(http.MethodGet, target, "")
	sigcheck.SignSDKHMAC(r, enforceAdmin.AccessKey, enforceAdmin.SecretKey, r.URL.Path, nil, enforceNow)
	w := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(w, r)
	var page auditPage
	var raw map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &page)
	_ = json.Unmarshal(w.Body.Bytes(), &raw)
	return w.Code, page, raw
}

func TestAuditEndpointNeedsTheAdministrator(t *testing.T) {
	t.Parallel()
	l := openTestLog(t)
	e := newEnforceEnv(t, config.IAMEnforce, func(o *Options) { o.Audit = l })
	const target = "http://localhost/_weistack/audit"
	if status, out := e.send(t, http.MethodGet, target, "", "", "", ""); status != http.StatusUnauthorized || out["error_code"] != "APIGW.0305" {
		t.Fatalf("unsigned = %d %v", status, out)
	}
	if status, out := e.send(t, http.MethodGet, target, "", userKey, userSecret, pathOf(target)); status != http.StatusForbidden || out["error_code"] != "WeiStack.0403" {
		t.Fatalf("an IAM user = %d %v", status, out)
	}
	if status, page, raw := getAudit(t, e, nil); status != http.StatusOK || page.Events == nil {
		t.Fatalf("the administrator = %d %v", status, raw)
	}

	// The refusals and the read are events too.
	if err := l.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Each admin route names its operation before adminAuth, so refused
	// reads carry the name too.
	_, page, _ := getAudit(t, e, url.Values{"kind": {audit.KindAdmin}, "operation": {"ListAuditEvents"}})
	var denied, allowed int
	for _, ev := range page.Events {
		switch {
		case ev.Result.Status == http.StatusOK && ev.Decision == (audit.Decision{Outcome: audit.OutcomeAllowed, By: audit.ByAdministrator}):
			allowed++
		case ev.Decision.Outcome == audit.OutcomeDenied && ev.Decision.By == audit.ByAuthentication:
			denied++
		}
	}
	if allowed != 1 || denied != 2 {
		t.Fatalf("reads of the log recorded: %d allowed, %d denied, want 1 and 2: %+v", allowed, denied, page.Events)
	}
}

func TestAuditEndpointWithoutALog(t *testing.T) {
	t.Parallel()
	// A sink that cannot be read: the route is not served.
	e := newEnforceEnv(t, config.IAMAccept, func(o *Options) { o.Audit = &capture{} })
	if status, _, _ := getAudit(t, e, nil); status != http.StatusNotFound {
		t.Fatalf("GET /_weistack/audit with an unreadable sink = %d, want 404", status)
	}
}

func TestAuditEndpointFilters(t *testing.T) {
	t.Parallel()
	l := openTestLog(t)
	e := newEnforceEnv(t, config.IAMEnforce, func(o *Options) { o.Audit = l })
	base := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	const n = 6
	seedAudit(t, l, base, n)

	only := func(q url.Values) []audit.Event {
		t.Helper()
		q.Set("operation", seeded)
		status, page, raw := getAudit(t, e, q)
		if status != http.StatusOK {
			t.Fatalf("GET %v = %d %v", q, status, raw)
		}
		return page.Events
	}
	for name, tc := range map[string]struct {
		q    url.Values
		want []string // request IDs, newest first
	}{
		"request id":  {url.Values{"request_id": {"req-2"}}, []string{"req-2"}},
		"trace id":    {url.Values{"trace_id": {"trace-3"}}, []string{"req-3"}},
		"principal":   {url.Values{"principal": {"iam::acct:user:u4"}}, []string{"req-4"}},
		"resource id": {url.Values{"resource_id": {"res-1"}}, []string{"req-1"}},
		"outcome":     {url.Values{"outcome": {audit.OutcomeDenied}}, []string{"req-5", "req-3", "req-1"}},
		"since and until": {url.Values{
			"since": {base.Add(2 * time.Second).Format(time.RFC3339)},
			"until": {base.Add(4 * time.Second).Format(time.RFC3339)},
		}, []string{"req-3", "req-2"}},
		"kind":            {url.Values{"kind": {audit.KindAPI}}, []string{"req-5", "req-4", "req-3", "req-2", "req-1", "req-0"}},
		"no match":        {url.Values{"request_id": {"none"}}, nil},
		"every operation": {url.Values{}, []string{"req-5", "req-4", "req-3", "req-2", "req-1", "req-0"}},
	} {
		got := only(tc.q)
		var ids []string
		for _, ev := range got {
			ids = append(ids, ev.Links.RequestID)
		}
		if fmt.Sprint(ids) != fmt.Sprint(tc.want) {
			t.Errorf("%s: request IDs %v, want %v", name, ids, tc.want)
		}
	}

	// Paging: newest first, a marker until the last page.
	const limit = 4
	q := url.Values{"operation": {seeded}, "limit": {strconv.Itoa(limit)}}
	_, first, _ := getAudit(t, e, q)
	if len(first.Events) != limit || first.NextMarker == "" {
		t.Fatalf("first page: %d events, marker %q", len(first.Events), first.NextMarker)
	}
	q.Set("marker", first.NextMarker)
	_, second, _ := getAudit(t, e, q)
	if len(second.Events) != n-limit || second.NextMarker != "" {
		t.Fatalf("second page: %d events, marker %q", len(second.Events), second.NextMarker)
	}
	if first.Events[limit-1].Seq <= second.Events[0].Seq {
		t.Fatalf("pages overlap: %d then %d", first.Events[limit-1].Seq, second.Events[0].Seq)
	}
}

func TestAuditEndpointBadParameters(t *testing.T) {
	t.Parallel()
	l := openTestLog(t)
	e := newEnforceEnv(t, config.IAMAccept, func(o *Options) { o.Audit = l })
	for _, q := range []url.Values{
		{"limit": {"0"}},
		{"limit": {"many"}},
		{"limit": {strconv.Itoa(audit.MaxQueryLimit + 1)}},
		{"marker": {"x"}},
		{"marker": {"0"}},
		{"since": {"yesterday"}},
		{"until": {"1732870000"}},
		{"since": {"2026-11-29T10:00:00Z"}, "until": {"2026-11-29T09:00:00Z"}},
		{"outcome": {"maybe"}},
		{"kind": {"secret"}},
	} {
		status, _, raw := getAudit(t, e, q)
		if status != http.StatusBadRequest || raw["error_code"] != "WeiStack.0400" {
			t.Errorf("GET %v = %d %v, want 400 WeiStack.0400", q, status, raw)
		}
	}
}

func TestResetIsAudited(t *testing.T) {
	t.Parallel()
	l := openTestLog(t)
	e := newEnforceEnv(t, config.IAMAccept, func(o *Options) {
		o.Audit = l
		o.Backups = fakeBackups{}
	})
	w := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(w, request(http.MethodPost, "http://localhost/_weistack/reset", ""))
	if w.Code != http.StatusOK {
		t.Fatalf("reset = %d %s", w.Code, w.Body)
	}
	if err := l.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	evs, _, err := l.Query(context.Background(), audit.Filter{Kinds: []string{audit.KindSystem}, Operation: "admin.reset"})
	if err != nil || len(evs) != 1 {
		t.Fatalf("admin.reset = %+v, %v", evs, err)
	}
	if got := evs[0].Decision.Detail; got != "backup=r cancelled_tasks=0" {
		t.Fatalf("admin.reset detail = %q", got)
	}
	if evs[0].Links.Origin == "" {
		t.Fatal("admin.reset does not name the request it came from")
	}
	// The log outlives the reset: audit.started is still there.
	if started, _, _ := l.Query(context.Background(), audit.Filter{Operation: "audit.started"}); len(started) != 1 {
		t.Fatalf("audit.started after a reset: %+v", started)
	}
}
