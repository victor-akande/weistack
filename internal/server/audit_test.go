package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/faults"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
	"github.com/victor-akande/weistack/internal/core/store"
)

// capture is an audit sink that keeps the events, for tests.
type capture struct {
	mu     sync.Mutex
	events []audit.Event
	err    error
}

func (c *capture) Record(_ context.Context, e audit.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, e)
	return c.err
}

// Failed reports the sink as unwritable while its err is set, so a test
// can exercise the server's fail-closed gate.
func (c *capture) Failed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err != nil
}

// last returns the last event, failing the test without one.
func (c *capture) last(t *testing.T) audit.Event {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.events) == 0 {
		t.Fatal("no audit event recorded")
	}
	return c.events[len(c.events)-1]
}

// authzService is a fake service whose routes declare their actions as
// real services do.
type authzService struct{ name string }

func (a authzService) Name() string    { return a.name }
func (a authzService) Version() string { return "v1" }

func (a authzService) Routes(r chi.Router) {
	r.Group(func(r chi.Router) {
		r.Use(authz.Service(authz.ServiceOptions{Name: "vpc", Style: apierr.StyleFlat}))
		r.With(reqctx.Op("ListThings"), authz.Action("vpc:vpcs:list")).Get("/v1/{project_id}/things", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"things":[]}`))
		})
		r.With(reqctx.Op("CreateThing"), authz.Action("vpc:vpcs:create")).Post("/v1/{project_id}/things", func(w http.ResponseWriter, req *http.Request) {
			reqctx.From(req.Context()).SetResource("thing-1", "first")
			w.WriteHeader(http.StatusCreated)
		})
		r.With(reqctx.Op("ShowThing"), authz.Action("vpc:vpcs:get", authz.Param("vpc", "id"))).Get("/v1/{project_id}/things/{id}", func(w http.ResponseWriter, req *http.Request) {
			apierr.Write(w, req, apierr.StyleFlat, apierr.New(http.StatusNotFound, "VPC.0202", "no such thing").WithHint("secret internals"))
		})
		r.With(authz.Public()).Get("/v1/long", func(w http.ResponseWriter, req *http.Request) {
			long := "a" + strings.Repeat("\u00e9", audit.MaxResource)
			reqctx.From(req.Context()).SetResource(long, long)
			w.WriteHeader(http.StatusOK)
		})
		r.With(authz.Action("vpc:vpcs:list")).Get("/v1/panic", func(http.ResponseWriter, *http.Request) { panic("kaboom") })
		r.With(authz.Public()).Get("/v1/full", func(w http.ResponseWriter, req *http.Request) {
			apierr.Write(w, req, apierr.StyleFlat, apierr.ErrDataFull)
		})
	})
	r.Group(func(r chi.Router) {
		r.Use(authz.Service(authz.ServiceOptions{Name: "vpc", Style: apierr.StyleFlat}))
		r.With(authz.Action("eip:publicIps:list")).Get("/v1/{project_id}/publicips", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
	})
}

// policyProvider gives alice one identity policy.
type policyProvider struct{ sources []policy.Source }

func (p policyProvider) Grants(context.Context, identity.Principal, authz.Scope) (authz.Grants, error) {
	return authz.Grants{Sources: p.sources}, nil
}

type auditEnv struct {
	srv  *Server
	sink *capture
}

func newAuditEnv(t testing.TB, mode string, mutate func(*Options)) *auditEnv {
	t.Helper()
	cfg, err := config.Load([]string{"-iam", mode}, func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	dir := identity.NewDirectory(enforceAccount, enforceAdmin)
	if err := dir.Register(userKey, identity.Principal{AccountID: enforceAccount.ID, UserID: "u1", UserName: "alice"}, userSecret); err != nil {
		t.Fatal(err)
	}
	p, err := policy.Parse([]byte(`{"Version":"5.0","Statement":[{"Sid":"listOnly","Effect":"Allow","Action":["vpc:vpcs:list"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	st := store.NewMemory()
	t.Cleanup(func() { _ = st.Close() })
	sink := &capture{}
	opts := Options{
		Config: cfg, ProjectID: testProject, Logger: slog.New(slog.DiscardHandler),
		Store: st, Engine: lifecycle.New(lifecycle.Options{}), IDs: ids.NewSeeded(1),
		Services:  []Service{authzService{name: "vpc"}, &fakeService{name: "ecs"}},
		Directory: dir, Tokens: fakeTokens{}, Now: func() time.Time { return enforceNow },
		Permissions: policyProvider{sources: []policy.Source{{Name: "alice-list", Policy: p}}},
		Audit:       sink,
	}
	if mutate != nil {
		mutate(&opts)
	}
	srv, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return &auditEnv{srv: srv, sink: sink}
}

// send serves a request, signed by ak if set, and returns the event it left.
func (e *auditEnv) send(t *testing.T, method, target, ak, sk string, mutate ...func(*http.Request)) (int, audit.Event) {
	t.Helper()
	r := request(method, target, "")
	r.RemoteAddr = "192.0.2.7:51234"
	r.Header.Set("User-Agent", "audit-test/1.0")
	for _, m := range mutate {
		m(r)
	}
	if ak != "" {
		sigcheck.SignSDKHMAC(r, ak, sk, r.URL.Path, nil, enforceNow)
	}
	w := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(w, r)
	return w.Code, e.sink.last(t)
}

const auditThings = "http://vpc.localhost/v1/" + testProject + "/things"

// TestAuditGateFailsClosed is the GHSA-jqhr fix: once the audit log can
// no longer be written, the server fails closed. A mutating request is
// refused with 503 WeiStack.0503 before it can commit; reads still serve;
// the admin API still works so an operator can recover; and health
// reports unhealthy. Before the fix the server kept serving unaudited
// 2xx mutations while health stayed 200.
func TestAuditGateFailsClosed(t *testing.T) {
	t.Parallel()
	reg := faults.New(nil)
	e := newAuditEnv(t, config.IAMAccept, func(o *Options) { o.Faults = reg })
	// The log can no longer be written (a full disk, a write error).
	e.sink.err = errors.New("write /audit: no space left on device")

	// A mutating request is refused, as the audit-unavailable refusal.
	code, ev := e.send(t, http.MethodDelete, auditThings+"/t1", userKey, userSecret)
	if code != http.StatusServiceUnavailable || ev.Result.Code != apierr.CodeAuditUnavailable {
		t.Errorf("DELETE under a failed log = %d code %q, want 503 %q", code, ev.Result.Code, apierr.CodeAuditUnavailable)
	}
	if ev.Decision.Outcome != audit.OutcomeRefused || ev.Decision.By != audit.ByAuditUnavailable {
		t.Errorf("decision = %+v, want refused by %q", ev.Decision, audit.ByAuditUnavailable)
	}
	// A read still serves.
	if code, _ := e.send(t, http.MethodGet, auditThings, userKey, userSecret); code != http.StatusOK {
		t.Errorf("GET under a failed log = %d, want 200", code)
	}
	// The admin API still works, so the operator can act (free space, etc.).
	code, _ = e.send(t, http.MethodPost, "http://localhost/_weistack/faults", "", "", func(r *http.Request) {
		r.Body = io.NopCloser(strings.NewReader(`{"type":"request","service":"vpc","status":429,"times":1}`))
	})
	if code == http.StatusServiceUnavailable {
		t.Error("admin POST was gated 503; the admin API must stay available under a failed log")
	}
	// Health reports unhealthy.
	if code, _ := e.send(t, http.MethodGet, "http://localhost/_weistack/health", "", ""); code != http.StatusServiceUnavailable {
		t.Errorf("health under a failed log = %d, want 503", code)
	}
}

func TestAuditAcceptModeRecordsTheClaimedActor(t *testing.T) {
	t.Parallel()
	e := newAuditEnv(t, config.IAMAccept, nil)

	// Signed with a wrong secret: accept mode does not check it.
	code, ev := e.send(t, http.MethodGet, auditThings+"?limit=5", userKey, "wrong-secret-wrong-secret-wrong-secret!")
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	want := audit.Actor{
		Type: audit.ActorUser, UserID: "u1", UserName: "alice", AccountName: enforceAccount.Name,
		PrincipalURN: "iam::" + enforceAccount.ID + ":user:alice", PrincipalID: "u1",
		AccessKeyID: userKey, SourceIP: "192.0.2.7", UserAgent: "audit-test/1.0",
	}
	if ev.Actor != want {
		t.Errorf("actor = %+v\nwant    %+v", ev.Actor, want)
	}
	if ev.Kind != audit.KindAPI || ev.AccountID != enforceAccount.ID || ev.ProjectID != testProject || ev.Region != "ap-southeast-1" {
		t.Errorf("kind, account, project, region = %q %q %q %q", ev.Kind, ev.AccountID, ev.ProjectID, ev.Region)
	}
	if ev.Decision != (audit.Decision{Outcome: audit.OutcomeNotChecked}) {
		t.Errorf("decision = %+v", ev.Decision)
	}
	op := ev.Op
	if op.Service != "VPC" || op.Operation != "ListThings" || strings.Join(op.Actions, ",") != "vpc:vpcs:list" ||
		op.Method != http.MethodGet || op.Path != "/v1/"+testProject+"/things" || op.Route != "/v1/{project_id}/things" {
		t.Errorf("op = %+v", op)
	}
	if ev.Result.Status != 200 || ev.Result.Rating != audit.RatingNormal || ev.Result.Code != "" || ev.Result.Bytes != int64(len(`{"things":[]}`)) {
		t.Errorf("result = %+v", ev.Result)
	}
	if ev.Links.RequestID == "" || ev.Links.TraceID == "" || ev.Links.SpanID == "" || !ev.Time.Equal(enforceNow) {
		t.Errorf("links, time = %+v %v", ev.Links, ev.Time)
	}

	// Anonymous, and a resource reported by the handler.
	_, ev = e.send(t, http.MethodPost, auditThings, "", "")
	if ev.Actor.Type != audit.ActorAnonymous || ev.Actor.AccessKeyID != "" || ev.AccountID != "" {
		t.Errorf("anonymous actor = %+v, account %q", ev.Actor, ev.AccountID)
	}
	if ev.Op.ResourceID != "thing-1" || ev.Op.ResourceName != "first" || ev.Op.Operation != "CreateThing" {
		t.Errorf("create op = %+v", ev.Op)
	}
}

func TestAuditEnforceRecordsTheDecision(t *testing.T) {
	t.Parallel()
	e := newAuditEnv(t, config.IAMEnforce, nil)

	code, ev := e.send(t, http.MethodGet, auditThings, userKey, userSecret)
	if code != http.StatusOK {
		t.Fatalf("list = %d", code)
	}
	if !ev.Actor.Verified || ev.Actor.UserName != "alice" {
		t.Errorf("actor = %+v", ev.Actor)
	}
	want := audit.Decision{Outcome: audit.OutcomeAllowed, By: audit.ByPolicy, Policy: "alice-list", Statement: "listOnly"}
	if ev.Decision != want {
		t.Errorf("allowed decision = %+v, want %+v", ev.Decision, want)
	}

	// Denied: the operation is known though the handler never ran.
	code, ev = e.send(t, http.MethodPost, auditThings, userKey, userSecret)
	if code != http.StatusForbidden {
		t.Fatalf("create = %d", code)
	}
	if ev.Decision.Outcome != audit.OutcomeDenied || ev.Decision.By != audit.ByPolicy || ev.Decision.Detail == "" {
		t.Errorf("denied decision = %+v", ev.Decision)
	}
	if ev.Op.Operation != "CreateThing" || strings.Join(ev.Op.Actions, ",") != "vpc:vpcs:create" || ev.Op.ResourceID != "" {
		t.Errorf("denied op = %+v", ev.Op)
	}
	if ev.Result.Code != "WeiStack.0403" || ev.Result.Rating != audit.RatingWarning {
		t.Errorf("denied result = %+v", ev.Result)
	}

	// The administrator.
	_, ev = e.send(t, http.MethodPost, auditThings, enforceAdmin.AccessKey, enforceAdmin.SecretKey)
	if ev.Actor.Type != audit.ActorAdministrator || ev.Actor.PrincipalURN != "weistack::"+enforceAccount.ID+":administrator" || !ev.Actor.Verified {
		t.Errorf("administrator = %+v", ev.Actor)
	}
	// Its keys are the root user's, so it carries that user's ID (#141).
	if root := enforceAccount.RootUserID(); ev.Actor.UserID != root || ev.Actor.PrincipalID != root {
		t.Errorf("administrator's IDs = %q, %q, want the root user's %q", ev.Actor.UserID, ev.Actor.PrincipalID, root)
	}
	if ev.Decision != (audit.Decision{Outcome: audit.OutcomeAllowed, By: audit.ByAdministrator}) {
		t.Errorf("administrator's decision = %+v", ev.Decision)
	}

	// A token is verified too.
	_, ev = e.send(t, http.MethodGet, auditThings, "", "", func(r *http.Request) { r.Header.Set("X-Auth-Token", goodToken) })
	if !ev.Actor.Verified || ev.Actor.UserName != "alice" || ev.Actor.AccessKeyID != "" {
		t.Errorf("token actor = %+v", ev.Actor)
	}
}

func TestAuditRecordsAuthenticationFailures(t *testing.T) {
	t.Parallel()
	e := newAuditEnv(t, config.IAMEnforce, nil)

	code, ev := e.send(t, http.MethodGet, auditThings, userKey, strings.Repeat("x", 40))
	if code != http.StatusUnauthorized {
		t.Fatalf("status = %d", code)
	}
	if ev.Decision != (audit.Decision{Outcome: audit.OutcomeDenied, By: audit.ByAuthentication}) {
		t.Errorf("decision = %+v", ev.Decision)
	}
	if ev.Actor.Verified || ev.Actor.UserName != "alice" || ev.Result.Code != "APIGW.0301" {
		t.Errorf("claimed actor, result = %+v %+v", ev.Actor, ev.Result)
	}
	// Refused before the service's routes, it still names the operation
	// its route runs (#142), but no action: none was checked.
	if ev.Op.Service != "VPC" || len(ev.Op.Actions) != 0 || ev.Op.Operation != "ListThings" ||
		ev.Op.Route != "/v1/{project_id}/things" || ev.ProjectID != testProject {
		t.Errorf("op = %+v, project %q", ev.Op, ev.ProjectID)
	}
	// A path no route serves names none.
	_, ev = e.send(t, http.MethodGet, "http://vpc.localhost/v1/"+testProject+"/nothing", userKey, strings.Repeat("x", 40))
	if ev.Op.Operation != "" || ev.Op.Route != "" {
		t.Errorf("unrouted op = %+v", ev.Op)
	}
}

func TestRouteOpsNeverRunAHandler(t *testing.T) {
	t.Parallel()
	ran := false
	r := chi.NewRouter()
	r.With(reqctx.Op("CreateThing")).Post("/things", func(http.ResponseWriter, *http.Request) { ran = true })
	r.Get("/unnamed", func(http.ResponseWriter, *http.Request) { ran = true })
	ops := mapRouteOps(r)
	if ran {
		t.Error("mapping the routes ran a handler")
	}
	if len(ops) != 1 || ops["POST /things"].operation != "CreateThing" {
		t.Errorf("ops = %+v", ops)
	}
}

func TestAuditRecordsRefusalsAndErrors(t *testing.T) {
	t.Parallel()
	e := newAuditEnv(t, config.IAMAccept, nil)

	// The host guard.
	code, ev := e.send(t, http.MethodGet, "http://evil.example.com/vpc/v1/x/things", "", "")
	if code != http.StatusForbidden || ev.Decision.Outcome != audit.OutcomeRefused || ev.Decision.By != audit.ByHostGuard {
		t.Errorf("guard = %d %+v", code, ev.Decision)
	}

	// An error from apierr.Write: its code, never its hint.
	code, ev = e.send(t, http.MethodGet, auditThings+"/abc", "", "")
	if code != http.StatusNotFound || ev.Result.Code != "VPC.0202" || ev.Op.Route != "/v1/{project_id}/things/{id}" || ev.Op.Operation != "ShowThing" {
		t.Errorf("error = %d %+v %+v", code, ev.Result, ev.Op)
	}

	// The data budget.
	_, ev = e.send(t, http.MethodGet, "http://vpc.localhost/v1/full", "", "")
	if ev.Decision.Outcome != audit.OutcomeRefused || ev.Decision.By != audit.ByDataBudget || ev.Result.Code != apierr.CodeDataFull {
		t.Errorf("data budget = %+v %+v", ev.Decision, ev.Result)
	}

	// A panic is a recorded 500.
	code, ev = e.send(t, http.MethodGet, "http://vpc.localhost/v1/panic", "", "")
	if code != http.StatusInternalServerError || ev.Result.Status != 500 || ev.Result.Rating != audit.RatingIncident || ev.Result.Code != apierr.CodeInternal {
		t.Errorf("panic = %d %+v", code, ev.Result)
	}

	// EIP's routes are VPC's, their actions EIP's.
	_, ev = e.send(t, http.MethodGet, "http://vpc.localhost/v1/"+testProject+"/publicips", "", "")
	if ev.Op.Service != "EIP" {
		t.Errorf("EIP service = %q", ev.Op.Service)
	}

	// The admin API.
	_, ev = e.send(t, http.MethodGet, "http://localhost/_weistack/health", "", "")
	if ev.Kind != audit.KindAdmin || ev.Op.Service != "" || ev.Op.Path != "/_weistack/health" {
		t.Errorf("admin = %q %+v", ev.Kind, ev.Op)
	}
}

func TestAuditRecordsRequestFaults(t *testing.T) {
	t.Parallel()
	reg := faults.New(nil)
	e := newAuditEnv(t, config.IAMAccept, func(o *Options) { o.Faults = reg })

	code, _ := e.send(t, http.MethodPost, "http://localhost/_weistack/faults", "", "", func(r *http.Request) {
		r.Body = io.NopCloser(strings.NewReader(`{"type":"request","service":"vpc","status":429,"times":1}`))
	})
	if code != http.StatusCreated {
		t.Fatalf("adding the fault = %d", code)
	}
	code, ev := e.send(t, http.MethodGet, auditThings, "", "")
	if code != http.StatusTooManyRequests {
		t.Fatalf("faulted = %d", code)
	}
	if ev.Decision != (audit.Decision{Outcome: audit.OutcomeRefused, By: audit.ByFault, Detail: "1"}) || ev.Result.Code != "APIGW.0308" {
		t.Errorf("fault = %+v %+v", ev.Decision, ev.Result)
	}
	if ev.Op.Operation != "ListThings" {
		t.Errorf("faulted operation = %q", ev.Op.Operation)
	}
}

func TestAuditSinkFailureStillAnswers(t *testing.T) {
	t.Parallel()
	e := newAuditEnv(t, config.IAMAccept, nil)
	e.sink.err = errors.New("disk full")
	if code, _ := e.send(t, http.MethodGet, auditThings, "", ""); code != http.StatusOK {
		t.Errorf("status = %d", code)
	}
}

func TestAuditNeverRecordsSecrets(t *testing.T) {
	t.Parallel()
	e := newAuditEnv(t, config.IAMEnforce, nil)
	_, ev := e.send(t, http.MethodGet, auditThings+"?X-Security-Token=canary-query", userKey, userSecret, func(r *http.Request) {
		r.Header.Set("X-Auth-Token", "canary-token")
	})
	_, ev2 := e.send(t, http.MethodGet, auditThings, "", "", func(r *http.Request) { r.Header.Set("X-Auth-Token", "canary-token") })
	for _, x := range []audit.Event{ev, ev2} {
		s := strings.ToLower(fmtEvent(x))
		for _, canary := range []string{"canary", strings.ToLower(userSecret), "signature="} {
			if strings.Contains(s, canary) {
				t.Errorf("event holds %q: %s", canary, s)
			}
		}
	}
}

func fmtEvent(e audit.Event) string {
	b, err := json.Marshal(e)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// TestAuditRecordsUncheckedRequests: a request that no authorization
// ran for (no route in the service, no service at all, an open admin
// endpoint) is recorded as not_checked, never with an empty decision
// (#139). Both IAM modes: under enforce the service's request is signed,
// so it passes authentication and still meets no authorization.
func TestAuditRecordsUncheckedRequests(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{config.IAMAccept, config.IAMEnforce} {
		e := newAuditEnv(t, mode, nil)
		for _, c := range []struct{ name, url, ak, sk string }{
			{"no route in the service", "http://vpc.localhost/v1/" + testProject + "/not-emulated", userKey, userSecret},
			{"no service", "http://localhost/v9/nothing-here", "", ""},
			{"open admin endpoint", "http://localhost/_weistack/health", "", ""},
		} {
			_, ev := e.send(t, http.MethodGet, c.url, c.ak, c.sk)
			if ev.Decision.Outcome != audit.OutcomeNotChecked {
				t.Errorf("%s, %s: decision %+v, want %s", mode, c.name, ev.Decision, audit.OutcomeNotChecked)
			}
		}
	}
}

// A handler can take the resource from the request, before it is checked: the
// event keeps the start of one that is too long to be a name.
func TestAuditCutsALongResource(t *testing.T) {
	t.Parallel()
	e := newAuditEnv(t, config.IAMAccept, nil)
	code, ev := e.send(t, http.MethodGet, "http://vpc.localhost/v1/long", "", "")
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	for _, got := range []string{ev.Op.ResourceID, ev.Op.ResourceName} {
		// Each character has two bytes, and the first begins at 1.
		if len(got) != audit.MaxResource-1 || !utf8.ValidString(got) || !strings.HasPrefix(got, "a\u00e9") {
			t.Errorf("the event keeps %d bytes, valid %v, want %d", len(got), utf8.ValidString(got), audit.MaxResource-1)
		}
	}
}

func TestAuditNamesTheResourceADeniedCreateAskedFor(t *testing.T) {
	t.Parallel()
	e := newAuditEnv(t, config.IAMEnforce, nil)
	e.srv.lookupTrace = func(service, op string) (actions.Trace, bool) {
		if service != "vpc" || op != "CreateThing" {
			return actions.Trace{}, false
		}
		return actions.Trace{Service: service, Operation: op, Name: "createThing", Resource: "thing", RequestName: "thing.name"}, true
	}
	body := `{"thing":{"name":"wanted","size":3}}`
	withBody := func(r *http.Request) {
		r.Body = io.NopCloser(strings.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Set("Content-Type", "application/json")
	}

	// Signed: verification reads the body first.
	code, ev := e.send(t, http.MethodPost, auditThings, "", "", withBody, func(r *http.Request) {
		sigcheck.SignSDKHMAC(r, userKey, userSecret, r.URL.Path, []byte(body), enforceNow)
	})
	if code != http.StatusForbidden || ev.Op.ResourceName != "wanted" || ev.Op.ResourceID != "" {
		t.Errorf("signed denied create = %d, resource %q %q", code, ev.Op.ResourceID, ev.Op.ResourceName)
	}

	// A token: nothing read the body before the denial. The name is
	// taken from it, but the event keeps no body the handler did not read.
	code, ev = e.send(t, http.MethodPost, auditThings, "", "", withBody, func(r *http.Request) { r.Header.Set("X-Auth-Token", goodToken) })
	if code != http.StatusForbidden || ev.Op.ResourceName != "wanted" || ev.Request != "" {
		t.Errorf("token denied create = %d, resource %q, request body %q", code, ev.Op.ResourceName, ev.Request)
	}

	// A create that named its resource keeps the handler's name.
	code, ev = e.send(t, http.MethodPost, auditThings, "", "", withBody, func(r *http.Request) {
		sigcheck.SignSDKHMAC(r, enforceAdmin.AccessKey, enforceAdmin.SecretKey, r.URL.Path, []byte(body), enforceNow)
	})
	if code != http.StatusCreated || ev.Op.ResourceID != "thing-1" || ev.Op.ResourceName != "first" {
		t.Errorf("allowed create = %d, resource %q %q", code, ev.Op.ResourceID, ev.Op.ResourceName)
	}
}

// An event keeps the start of a very long path, whoever sends it.
func TestAuditClipsThePath(t *testing.T) {
	t.Parallel()
	e := newAuditEnv(t, config.IAMAccept, nil)
	path := "/vpc/v1/" + strings.Repeat("x", 100_000)
	_, ev := e.send(t, http.MethodGet, path, "", "")
	if len(ev.Op.Path) != audit.MaxPath || !strings.HasPrefix(ev.Op.Path, "/v1/xxx") && !strings.HasPrefix(ev.Op.Path, "/vpc/v1/xxx") {
		t.Errorf("the event keeps %d bytes of the path: %.20q", len(ev.Op.Path), ev.Op.Path)
	}
}
