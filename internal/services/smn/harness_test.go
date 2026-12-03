package smn

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/hostpattern"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/quota"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/core/vault"
	"github.com/victor-akande/weistack/internal/server"
	"github.com/victor-akande/weistack/internal/services/iam"
	"github.com/victor-akande/weistack/internal/services/sts"
	"github.com/victor-akande/weistack/internal/testutil/golden"
)

const (
	testProject = "0123456789abcdef0123456789abcdef"
	testRegion  = "ap-southeast-1"
	testHost    = "smn." + testRegion + ".myhuaweicloud.com"
)

var (
	testTenant = Tenant{Region: testRegion, ProjectID: testProject}
	testEpoch  = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// env is an SMN service behind the real server router, driven by a fake clock.
type env struct {
	svc     *Service
	iam     *iam.Service
	store   store.Store
	clock   *lifecycle.FakeClock
	dir     *identity.Directory
	admin   identity.Credentials
	vault   *vault.Vault
	logs    *syncBuffer
	handler http.Handler
}

type envOptions struct {
	store  store.Store
	quotas quota.Limits
	iam    string
	allow  []*hostpattern.Pattern
	audit  audit.Sink
}

func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvWith(t, envOptions{})
}

func newEnvQuotas(t *testing.T, q quota.Limits) *env {
	t.Helper()
	return newEnvWith(t, envOptions{quotas: q})
}

func newEnvWith(t *testing.T, opts envOptions) *env {
	t.Helper()
	st := opts.store
	ownStore := st == nil
	if st == nil {
		st = store.NewMemory()
	}
	logs := &syncBuffer{}
	log := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	clock := lifecycle.NewFakeClock(testEpoch)
	engine := lifecycle.New(lifecycle.Options{Clock: clock, Logger: log})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); engine.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		if ownStore {
			_ = st.Close()
		}
	})

	gen := ids.NewSeeded(42)
	acct, err := identity.NewAccount()
	if err != nil {
		t.Fatalf("NewAccount: %v", err)
	}
	adm, err := identity.NewCredentials()
	if err != nil {
		t.Fatalf("NewCredentials: %v", err)
	}
	dir := identity.NewDirectory(acct, adm)
	vkey, err := vault.NewKey()
	if err != nil {
		t.Fatalf("vault.NewKey: %v", err)
	}
	vlt, err := vault.New(vkey)
	if err != nil {
		t.Fatalf("vault.New: %v", err)
	}

	svc, err := New(Deps{
		Store: st, IDs: gen, Logger: log, Vault: vlt,
		Quotas: opts.quotas, Directory: dir, Allow: opts.allow, Clock: clock,
	})
	if err != nil {
		t.Fatalf("smn.New: %v", err)
	}

	iamSvc, err := iam.New(iam.Deps{
		Quotas: opts.quotas, IDs: gen, Vault: vlt, Store: st, Logger: log,
		Directory: dir, DefaultRegion: testRegion, DefaultProjectID: testProject,
	})
	if err != nil {
		t.Fatalf("iam.New: %v", err)
	}
	if err := iamSvc.Resume(ctx); err != nil {
		t.Fatalf("iam.Resume: %v", err)
	}
	stsSvc, err := sts.New(log, dir, vlt, iamSvc)
	if err != nil {
		t.Fatalf("sts.New: %v", err)
	}

	cfg, err := config.Load(nil, func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	cfg.Quotas = opts.quotas
	if opts.iam != "" {
		cfg.IAM = opts.iam
	}

	srv, err := server.New(server.Options{
		Config: cfg, ProjectID: testProject, Logger: log, Store: st, Engine: engine, IDs: gen,
		Directory: dir, Tokens: iamSvc, Permissions: iamSvc, Accounts: iamSvc, Temporary: iamSvc,
		Sealer:   vlt,
		Audit:    opts.audit,
		Services: []server.Service{svc, iamSvc, stsSvc},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return &env{
		svc: svc, iam: iamSvc, store: st, clock: clock,
		dir: dir, admin: adm, vault: vlt, logs: logs, handler: srv.Handler(),
	}
}

func (e *env) call(t *testing.T, method, path, body string) (int, []byte) {
	t.Helper()
	return e.callHeaders(t, method, path, body, nil)
}

func (e *env) callHeaders(t *testing.T, method, path, body string, headers map[string]string) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, strings.ReplaceAll(path, "{project}", testProject), rd)
	r.Host = testHost
	r.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, r)
	res := w.Result()
	defer res.Body.Close()
	out, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("reading response: %v", err)
	}
	return res.StatusCode, out
}

func (e *env) expect(t *testing.T, goldenName, method, path, body string) []byte {
	t.Helper()
	status, out := e.call(t, method, path, body)
	golden.Assert(t, filepath.Join("testdata", "golden", goldenName+".json"), status, out)
	return out
}

func (e *env) expectHeaders(t *testing.T, goldenName, method, path, body string, headers map[string]string) []byte {
	t.Helper()
	status, out := e.callHeaders(t, method, path, body, headers)
	golden.Assert(t, filepath.Join("testdata", "golden", goldenName+".json"), status, out)
	return out
}

func decodeInto[T any](t *testing.T, raw []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decoding %s: %v", raw, err)
	}
	return v
}

func TestRoutingPrecedence(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// Confirm /v2/{project}/notifications/... does not collide with
	// /v2/{project}/{resource_type}/... and each PR 1 route is mounted.
	for _, tc := range []struct {
		method, path string
	}{
		{http.MethodPost, "/v2/{project}/notifications/topics"},
		{http.MethodGet, "/v2/{project}/notifications/topics"},
		{http.MethodGet, "/v2/{project}/notifications/topics/urn:smn:ap-southeast-1:" + testProject + ":t1"},
		{http.MethodPut, "/v2/{project}/notifications/topics/urn:smn:ap-southeast-1:" + testProject + ":t1"},
		{http.MethodDelete, "/v2/{project}/notifications/topics/urn:smn:ap-southeast-1:" + testProject + ":t1"},
		{http.MethodGet, "/v2/{project}/notifications/topics/urn:smn:ap-southeast-1:" + testProject + ":t1/attributes"},
		{http.MethodPut, "/v2/{project}/notifications/topics/urn:smn:ap-southeast-1:" + testProject + ":t1/attributes/introduction"},
		{http.MethodDelete, "/v2/{project}/notifications/topics/urn:smn:ap-southeast-1:" + testProject + ":t1/attributes/introduction"},
		{http.MethodDelete, "/v2/{project}/notifications/topics/urn:smn:ap-southeast-1:" + testProject + ":t1/attributes"},
		{http.MethodPost, "/v2/{project}/notifications/topics/urn:smn:ap-southeast-1:" + testProject + ":t1/subscriptions"},
		{http.MethodGet, "/v2/{project}/notifications/subscriptions"},
		{http.MethodGet, "/v2/{project}/notifications/topics/urn:smn:ap-southeast-1:" + testProject + ":t1/subscriptions"},
		{http.MethodPut, "/v2/{project}/notifications/topics/urn:smn:ap-southeast-1:" + testProject + ":t1/subscriptions/urn:smn:ap-southeast-1:" + testProject + ":t1:0123456789abcdef0123456789abcdef"},
		{http.MethodDelete, "/v2/{project}/notifications/subscriptions/urn:smn:ap-southeast-1:" + testProject + ":t1:0123456789abcdef0123456789abcdef"},
		{http.MethodDelete, "/v2/{project}/notifications/topics/urn:smn:ap-southeast-1:" + testProject + ":t1/subscriptions/urn:smn:ap-southeast-1:" + testProject + ":t1:0123456789abcdef0123456789abcdef"},
		{http.MethodGet, "/rest/v2/notifications/subscription/confirm"},
		{http.MethodGet, "/rest/v2/notifications/subscription/unsubscribe"},
		{http.MethodPost, "/v2/{project}/notifications/message_template"},
		{http.MethodGet, "/v2/{project}/notifications/message_template"},
		{http.MethodGet, "/v2/{project}/notifications/message_template/0123456789abcdef0123456789abcdef"},
		{http.MethodPut, "/v2/{project}/notifications/message_template/0123456789abcdef0123456789abcdef"},
		{http.MethodDelete, "/v2/{project}/notifications/message_template/0123456789abcdef0123456789abcdef"},
		{http.MethodGet, "/v2/{project}/smn_topic/tags"},
		{http.MethodPost, "/v2/{project}/smn_topic/t1/tags"},
		{http.MethodGet, "/v2/{project}/smn_topic/t1/tags"},
		{http.MethodDelete, "/v2/{project}/smn_topic/t1/tags/k1"},
		{http.MethodPost, "/v2/{project}/smn_topic/t1/tags/action"},
	} {
		status, body := e.call(t, tc.method, tc.path, "{}")
		if status == http.StatusNotFound && strings.Contains(string(body), "404 page not found") {
			t.Errorf("%s %s was not routed", tc.method, tc.path)
		}
	}
}
