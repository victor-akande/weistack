package cts

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/quota"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/core/vault"
	"github.com/victor-akande/weistack/internal/server"
	"github.com/victor-akande/weistack/internal/testutil/golden"
)

const (
	testProject = "0123456789abcdef0123456789abcdef"
	testRegion  = CentralRegion
	otherRegion = "eu-west-101"
	testDelay   = 2 * time.Second
	// testAccessKey signs every request the tests send.
	testAccessKey = "AKCTSTEST0000000000"
)

var testEpoch = time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)

// env is CTS behind the real server, with a real audit log that the
// server and the lifecycle engine record to, on a fake clock.
type env struct {
	svc     *Service
	log     *audit.Log
	engine  *lifecycle.Engine
	clock   *lifecycle.FakeClock
	dir     *identity.Directory
	vault   *vault.Vault
	acct    identity.Account
	buckets *fakeBuckets
	handler http.Handler
}

// envOptions change newEnv's defaults.
type envOptions struct {
	quotas quota.Limits
	// store is the store to use; a fresh in-memory one by default. The
	// caller closes it.
	store store.Store
	// key is the vault key; a fresh one by default.
	key []byte
}

func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvWith(t, envOptions{})
}

func newEnvWith(t *testing.T, o envOptions) *env {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := lifecycle.NewFakeClock(testEpoch)
	key := o.key
	if key == nil {
		var err error
		if key, err = vault.NewKey(); err != nil {
			t.Fatal(err)
		}
	}
	vlt, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}
	trail, err := audit.Open(audit.Options{Dir: filepath.Join(t.TempDir(), "audit"), Now: clock.Now, Logger: logger,
		CheckpointKey: vlt.Derive("weistack:audit:checkpoint")})
	if err != nil {
		t.Fatal(err)
	}
	engine := lifecycle.New(lifecycle.Options{Delay: testDelay, Clock: clock, Logger: logger, Audit: trail})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); engine.Run(ctx) }()
	st := o.store
	if st == nil {
		mem := store.NewMemory()
		t.Cleanup(func() { _ = mem.Close() })
		st = mem
	}
	t.Cleanup(func() {
		cancel()
		<-done
		_ = trail.Close()
	})

	acct, err := identity.NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	adm, err := identity.NewCredentials()
	if err != nil {
		t.Fatal(err)
	}
	dir := identity.NewDirectory(acct, adm)
	buckets := &fakeBuckets{account: acct.ID, buckets: map[string]string{}}
	svc, err := New(Deps{
		Store: st, Logger: logger, Log: trail, Vault: vlt, Accounts: dir, Now: clock.Now,
		IDs: ids.NewSeeded(11), Quotas: o.quotas, Buckets: buckets,
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(nil, func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(server.Options{
		Config: cfg, ProjectID: testProject, Logger: logger, Store: st, Engine: engine, IDs: ids.NewSeeded(7),
		Directory: dir, Sealer: vlt, Services: []server.Service{svc}, Audit: trail, Now: clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &env{svc: svc, log: trail, engine: engine, clock: clock, dir: dir, vault: vlt, acct: acct, buckets: buckets, handler: srv.Handler()}
}

// fakeBuckets is OBS: bucket names and the account that owns each.
type fakeBuckets struct {
	mu      sync.Mutex
	account string // the account buckets made through CTS belong to
	buckets map[string]string
	created map[string]time.Time
	fail    bool // CreateBucket fails
	full    bool // the bucket quota is reached
	entries int  // how often BucketEntry was called
}

func (f *fakeBuckets) add(name, account string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.buckets[name] = account
}

func (f *fakeBuckets) remove(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.buckets, name)
}

func (f *fakeBuckets) has(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.buckets[name]
	return ok
}

func (f *fakeBuckets) BucketAccount(_ context.Context, name string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.buckets[name]
	return a, ok, nil
}

func (f *fakeBuckets) BucketEntry(_ context.Context, name, of string) (approval.Target, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries++
	_, ok := f.buckets[name]
	return approval.Target{Of: of, Effect: approval.EffectUses, ID: name, Name: "bucket " + name, Created: f.created[name]}, ok, nil
}

func (f *fakeBuckets) CanCreateBucket(_ context.Context, _, name string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch _, ok := f.buckets[name]; {
	case f.full:
		return true, errors.New("too many buckets")
	case ok, strings.Contains(name, ".."):
		return false, errors.New("no such name")
	}
	return false, nil
}

func (f *fakeBuckets) CreateBucket(_ context.Context, _, _, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return errors.New("OBS refused")
	}
	f.buckets[name] = f.account
	return nil
}

// call sends a request to CTS in region; path's {project} is the test
// project.
func (e *env) callIn(t *testing.T, region, method, path, body string) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, strings.ReplaceAll(path, "{project}", testProject), rd)
	r.Host = "cts." + region + ".myhuaweicloud.com"
	// A key WeiStack does not know, as -iam=accept takes it: the owner of
	// the buckets CTS makes.
	r.Header.Set("Authorization", "SDK-HMAC-SHA256 Access="+testAccessKey+", SignedHeaders=host, Signature=00")
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, r)
	// The server records the event after answering; make it readable.
	if err := e.log.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	return w.Code, w.Body.Bytes()
}

func (e *env) call(t *testing.T, method, path, body string) (int, []byte) {
	t.Helper()
	return e.callIn(t, testRegion, method, path, body)
}

func (e *env) expect(t *testing.T, name, method, path, body string) []byte {
	t.Helper()
	status, out := e.call(t, method, path, body)
	golden.Assert(t, filepath.Join("testdata", "golden", name+".json"), status, out)
	return out
}

// record writes an event to the log as the server would, at the fake
// clock's time, and makes it readable.
func (e *env) record(t *testing.T, ev audit.Event) {
	t.Helper()
	if ev.Time.IsZero() {
		ev.Time = e.clock.Now()
	}
	if ev.Kind == "" {
		ev.Kind = audit.KindAPI
	}
	if ev.Result.Status == 0 && ev.Kind == audit.KindAPI {
		ev.Result.Status = http.StatusOK
	}
	if ev.Result.Rating == "" {
		ev.Result.Rating = audit.RatingFor(ev.Result.Status)
	}
	if err := e.log.Record(t.Context(), ev); err != nil {
		t.Fatal(err)
	}
	if err := e.log.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// vpcEvent is a traced VPC create by user alice in the test tenant.
func (e *env) vpcEvent(name string) audit.Event {
	return audit.Event{
		Region: testRegion, ProjectID: testProject, AccountID: e.acct.ID,
		Actor: audit.Actor{Type: audit.ActorUser, UserID: "u-alice", UserName: "alice", AccountName: e.acct.Name,
			PrincipalURN: e.acct.UserURN("alice"), PrincipalID: "u-alice", AccessKeyID: "AKALICE", SourceIP: "192.0.2.7"},
		Op: audit.Op{Service: "VPC", Operation: "CreateVpc", TraceName: "createVpc", ResourceType: "vpc",
			ResourceID: "vpc-" + name, ResourceName: name, Method: http.MethodPost, Route: "/v1/{project_id}/vpcs"},
		Links: audit.Links{RequestID: "0123456789abcdef0123456789abcdef"},
	}
}

// tracesPage is a ListTraces response.
type tracesPage struct {
	Traces   []map[string]any `json:"traces"`
	MetaData struct {
		Count  int    `json:"count"`
		Marker string `json:"marker"`
	} `json:"meta_data"`
}

// traces lists traces with query q (url.Values encoded), failing unless 200.
func (e *env) traces(t *testing.T, q url.Values) tracesPage {
	t.Helper()
	return e.tracesIn(t, testRegion, q)
}

func (e *env) tracesIn(t *testing.T, region string, q url.Values) tracesPage {
	t.Helper()
	status, out := e.callIn(t, region, http.MethodGet, "/v3/{project}/traces?"+q.Encode(), "")
	if status != http.StatusOK {
		t.Fatalf("ListTraces?%s = %d %s", q.Encode(), status, out)
	}
	var p tracesPage
	if err := json.Unmarshal(out, &p); err != nil {
		t.Fatal(err)
	}
	if p.MetaData.Count != len(p.Traces) {
		t.Fatalf("count %d for %d traces", p.MetaData.Count, len(p.Traces))
	}
	return p
}

// names returns the trace names of a page, in order.
func (p tracesPage) names() []string {
	out := make([]string, 0, len(p.Traces))
	for _, tr := range p.Traces {
		s, _ := tr["trace_name"].(string)
		out = append(out, s)
	}
	return out
}
