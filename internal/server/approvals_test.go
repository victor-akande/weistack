package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/authority"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
)

type fakeAuthority struct {
	mu      sync.Mutex
	rules   *approval.Rules
	epoch   string
	problem error
}

func (f *fakeAuthority) Current() (*approval.Rules, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rules, f.epoch, f.problem
}

type allowAll struct{}

func (allowAll) Grants(context.Context, identity.Principal, authz.Scope) (authz.Grants, error) {
	return authz.Grants{All: true}, nil
}

// rdsStub serves one gated route over two databases, and counts what
// reaches it.
type rdsStub struct{ runs int }

func (*rdsStub) Name() string    { return "rds" }
func (*rdsStub) Version() string { return "v3" }
func (s *rdsStub) Routes(r chi.Router) {
	r.Use(authz.Service(authz.ServiceOptions{Name: "rds"}))
	r.With(authz.Action("rds:instance:deleteInstance", authz.Param("instance", "id"))).
		Delete("/v3/{project_id}/instances/{id}", func(w http.ResponseWriter, _ *http.Request) { s.runs++; w.WriteHeader(http.StatusAccepted) })
}

func (*rdsStub) ReportResources(_ context.Context, emit func(inventory.Resource) error) error {
	for _, id := range []string{"db1", "db2"} {
		if err := emit(inventory.Resource{Type: inventory.RDSInstances, ID: id, Name: id, RegionID: "ap-southeast-1", AccountID: enforceAccount.ID, ProjectID: testProject}); err != nil {
			return err
		}
	}
	return nil
}

func TestApprovalLetsOneCallThrough(t *testing.T) {
	t.Parallel()
	rules, err := approval.ParseRules([]byte(`{"version":1,"rules":[{"id":"databases","actions":["rds:instance:deleteInstance"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	src, stub := &fakeAuthority{rules: rules, epoch: "1"}, &rdsStub{}
	e := newEnforceEnv(t, "enforce", func(o *Options) {
		o.Services, o.Approvals, o.Permissions, o.Audit = append(o.Services, stub), src, allowAll{}, audit.Discard
	})
	do := func(key, secret, method, path, body string) (int, string) {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = "localhost"
		signAs(r, key, secret, body)
		w := httptest.NewRecorder()
		e.srv.Handler().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	del := func(id string) (int, string) {
		return do(userKey, userSecret, http.MethodDelete, "/rds/v3/"+testProject+"/instances/"+id, "")
	}
	status, body := del("db1")
	if status != http.StatusForbidden || !strings.Contains(body, approval.CodeNeeded) || stub.runs != 0 {
		t.Fatalf("first: %d %s", status, body)
	}
	if _, body = del("db1"); !strings.Contains(body, approval.CodeWaiting) {
		t.Fatalf("second: %s", body)
	}
	id := e.srv.approvals.List()[0].ID
	base := "/_weistack/approvals/" + id
	if status, body = do(userKey, userSecret, http.MethodGet, base, ""); status != http.StatusOK || !strings.Contains(body, "pending") {
		t.Fatalf("state for the caller: %d %s", status, body)
	}
	if status, _ = do(enforceAdmin.AccessKey, enforceAdmin.SecretKey, http.MethodGet, base, ""); status != http.StatusNotFound {
		t.Fatalf("state for another identity: %d", status)
	}
	if status, _ = do(userKey, userSecret, http.MethodGet, base+"/details", ""); status != http.StatusForbidden {
		t.Fatalf("details for the caller: %d", status)
	}
	_, body = do(enforceAdmin.AccessKey, enforceAdmin.SecretKey, http.MethodGet, base+"/details", "")
	var d approvalDetails
	if err := json.Unmarshal([]byte(body), &d); err != nil {
		t.Fatal(err)
	}
	answer := `{"set":"` + d.Set + `"}`
	if status, _ = do(userKey, userSecret, http.MethodPost, base+"/approve", answer); status != http.StatusForbidden {
		t.Fatalf("the caller approves: %d", status)
	}
	if status, _ = do(enforceAdmin.AccessKey, enforceAdmin.SecretKey, http.MethodPost, base+"/approve", `{"set":"`+strings.Repeat("0", 64)+`"}`); status != http.StatusConflict {
		t.Fatalf("another set: %d", status)
	}
	if status, body = do(enforceAdmin.AccessKey, enforceAdmin.SecretKey, http.MethodPost, base+"/approve", answer); status != http.StatusOK {
		t.Fatalf("approve: %d %s", status, body)
	}
	if status, body = del("db2"); status != http.StatusForbidden || !strings.Contains(body, approval.CodeNeeded) {
		t.Fatalf("another database: %d %s", status, body)
	}
	if status, body = del("db3"); !strings.Contains(body, approval.ReasonMissing) {
		t.Fatalf("no database: %d %s", status, body)
	}
	if status, body = del("db1"); status != http.StatusAccepted || stub.runs != 1 {
		t.Fatalf("approved: %d %s", status, body)
	}
	if status, _ = del("db1"); status != http.StatusForbidden || stub.runs != 1 {
		t.Fatalf("used twice: %d", status)
	}
	src.mu.Lock()
	src.problem = errors.New("authority.json is damaged")
	src.mu.Unlock()
	if _, body = del("db1"); !strings.Contains(body, approval.CodeUnavailable) || strings.Contains(body, "damaged") {
		t.Fatalf("a damaged authority: %s", body)
	}
}

func signAs(r *http.Request, key, secret, body string) {
	sigcheck.SignSDKHMAC(r, key, secret, r.URL.Path, []byte(body), enforceNow)
}

// A fault of an authority that surely has no rules is nobody's concern.
func TestProblemWithoutRulesIsSilent(t *testing.T) {
	t.Parallel()
	src := &fakeAuthority{problem: &authority.NoRulesError{RefusedError: &authority.RefusedError{Why: "mode 0755"}}}
	e := newEnforceEnv(t, "enforce", func(o *Options) { o.Approvals, o.Audit = src, audit.Discard })
	r := httptest.NewRequest(http.MethodGet, "/_weistack/health", nil)
	r.Host, r.RemoteAddr = "localhost", "127.0.0.1:1"
	w := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "approvals") {
		t.Errorf("health: %d %s", w.Code, w.Body)
	}
	if rules, _, blocked := e.srv.approvalRules(context.Background()); rules != nil || blocked != "" {
		t.Errorf("rules %v, blocked: %s", rules, blocked)
	}
}

// When rules may exist that the server never could read, every call that
// a rule could name is refused, until the authority is good again.
func TestDamagedAuthorityWithoutRulesRefuses(t *testing.T) {
	t.Parallel()
	e := newHookEnv(t, deleteRule)
	e.src.use(nil, "")
	if code, body := e.do(alice, http.MethodPost, dbPath+"db1/restart", `{}`); code != http.StatusAccepted {
		t.Fatalf("before: %d %s", code, body)
	}
	health := func() string {
		r := httptest.NewRequest(http.MethodGet, "/_weistack/health", nil)
		r.Host, r.RemoteAddr = "localhost", "127.0.0.1:1"
		w := httptest.NewRecorder()
		e.srv.Handler().ServeHTTP(w, r)
		return w.Body.String()
	}

	e.src.set("", errors.New("rules.json is missing or changed"))
	for range 2 {
		code, body := e.do(alice, http.MethodPost, dbPath+"db1/restart", `{}`)
		if code != http.StatusForbidden || !strings.Contains(body, approval.CodeUnavailable) || strings.Contains(body, "rules.json") {
			t.Errorf("damaged: %d %s, want %s without the cause", code, body, approval.CodeUnavailable)
		}
	}
	if code, body := e.del(rootCaller, "db2"); code != http.StatusAccepted {
		t.Errorf("the administrator, whom no rule holds: %d %s", code, body)
	}
	if h := health(); !strings.Contains(h, `"ready":false,"rules":0`) {
		t.Errorf("health: %s", h)
	}
	code, list := e.do(rootCaller, http.MethodGet, "/_weistack/approvals", "")
	if code != http.StatusOK || !strings.Contains(list, `"available":false`) || !strings.Contains(list, "rules.json is missing or changed") || !strings.Contains(list, `"rules":0`) {
		t.Errorf("the list: %d %s", code, list)
	}
	if n := len(e.sink.named(approval.EventUnavailable)); n != 1 {
		t.Errorf("%s is recorded %d times, want once", approval.EventUnavailable, n)
	}

	e.src.use(nil, "")
	if code, body := e.do(alice, http.MethodPost, dbPath+"db1/restart", `{}`); code != http.StatusAccepted || strings.Contains(health(), "approvals") {
		t.Errorf("repaired: %d %s, health %s", code, body, health())
	}
}
