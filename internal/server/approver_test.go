package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// approver is that of a request of alice's, as dispatch makes it.
func (e *hookEnv) approver(t *testing.T, r *http.Request, service string) (*http.Request, *approver) {
	t.Helper()
	ctx := reqctx.With(r.Context(), &reqctx.Info{Service: service, Region: "ap-southeast-1", RequestID: "req-1"})
	p := identity.Principal{AccountID: enforceAccount.ID, UserID: "u-1", UserName: "alice", RootKey: userKey, RootUser: "alice", RootUserID: "u-1"}
	return e.srv.beginApproval(r.WithContext(auth.WithIdentity(ctx, auth.Identity{Principal: p, AccessKey: userKey, Verified: true})))
}

func checkOf(action, urn string) approval.Check {
	return approval.Check{Action: actions.MustLookup(action), URNs: []string{urn}}
}

var db1 = "rds:ap-southeast-1:" + enforceAccount.ID + ":instance:db1"

// Rules that arrive between two checks decide both. The body was not read
// ahead, so the call cannot be shown; and a handler that confirms what it
// acts on meets the new rules too.
func TestRulesArriveBetweenChecks(t *testing.T) {
	t.Parallel()
	restart, del := checkOf("rds:instance:restart", db1), checkOf("rds:instance:deleteInstance", db1)
	begin := func(body string) (*hookEnv, *http.Request, *approver) {
		e := newHookEnv(t, deleteRule)
		e.src.use(nil, "")
		r, a := e.approver(t, httptest.NewRequest(http.MethodPost, dbPath+"db1/x", strings.NewReader(body)), "rds")
		if id, err := a.Allow(r.Context(), del); id != "" || err != nil {
			t.Fatalf("without rules: %q %v", id, err)
		}
		if err := approval.Confirm(r.Context(), "rds:instance:restart", []string{db1}, []approval.Target{{Action: del.Action.Name, Of: db1}}); err != nil {
			t.Fatalf("confirming without rules: %v", err)
		}
		return e, r, a
	}

	e, r, a := begin(`{}`)
	e.src.use(rulesOf(t, deleteRule), "2")
	_, err := a.Allow(r.Context(), restart)
	if err == nil || !strings.Contains(err.Error(), approval.ReasonUnavailable) {
		t.Errorf("a rule on the first check, a body that was not read ahead: %v", err)
	}
	e.src.use(nil, "3")
	if _, again := a.Allow(r.Context(), restart); !errors.Is(again, err) {
		t.Errorf("a refusal did not stay: %v", again)
	}

	e, r, a = begin("")
	e.src.use(rulesOf(t, deleteRule), "2")
	if id, err := a.Allow(r.Context(), restart); id == "" || err == nil {
		t.Errorf("without a body it can be shown: %q %v", id, err)
	} else if got, _ := e.srv.approvals.Get(id); len(got.Targets) != 2 {
		t.Errorf("a person sees %+v, want both checks", got.Targets)
	}

	e, r, a = begin("")
	e.src.use(rulesOf(t, `{"id":"other","actions":["evs:volumes:delete"]}`), "2")
	if id, err := a.Allow(r.Context(), restart); id != "" || err != nil {
		t.Fatalf("no rule names it: %q %v", id, err)
	}
	refused := approval.Confirm(r.Context(), "rds:instance:restart", []string{db1}, []approval.Target{{Action: "evs:volumes:delete", Of: db1}})
	if refused == nil {
		t.Fatal("Confirm did not meet the rules that arrived")
	}
	e.src.use(nil, "3")
	if _, err := a.Allow(r.Context(), del); !errors.Is(err, refused) {
		t.Errorf("newer rules lifted what Confirm refused: %v", err)
	}
}

// What Confirm refused stays refused: for the body, which looks at the
// rules only now and then, and when other rules replaced the Call that a
// handler holds before it answered.
func TestWhatConfirmRefusedStays(t *testing.T) {
	t.Parallel()
	restart := checkOf("rds:instance:restart", db1)
	other := []approval.Target{{Action: "evs:volumes:delete", Of: db1}}
	begin := func() (*hookEnv, context.Context, *http.Request, *approver) {
		e := newHookEnv(t, `{"id":"other","actions":["evs:volumes:delete"]}`)
		r, a := e.approver(t, httptest.NewRequest(http.MethodPost, dbPath+"db1/x", strings.NewReader("{}")), "rds")
		if _, err := a.Allow(r.Context(), restart); err != nil {
			t.Fatal(err)
		}
		// The Call as a handler has it, whatever comes after.
		return e, approval.With(context.Background(), a.call), r, a
	}

	_, held, r, _ := begin()
	refused := approval.Confirm(held, "rds:instance:restart", []string{db1}, other)
	if refused == nil {
		t.Fatal("Confirm let a rule's target pass")
	}
	if b, err := io.ReadAll(r.Body); !errors.Is(err, refused) {
		t.Errorf("the body came through: %q, %v", b, err)
	}

	for name, rules := range map[string]*approval.Rules{
		"no rules": nil, "other rules": rulesOf(t, `{"id":"new","actions":["rds:instance:delete"]}`),
	} {
		for next, ask := range map[string]func(context.Context, *approver) error{
			"check": func(ctx context.Context, a *approver) error { _, err := a.Allow(ctx, restart); return err },
			"Confirm": func(ctx context.Context, _ *approver) error {
				return approval.Confirm(ctx, "rds:instance:restart", []string{db1}, nil)
			},
		} {
			e, held, r, a := begin()
			e.src.use(rules, "2")
			if _, err := a.Allow(r.Context(), restart); err != nil {
				t.Fatal(err)
			}
			refused := approval.Confirm(held, "rds:instance:restart", []string{db1}, other)
			if err := ask(r.Context(), a); refused == nil || !errors.Is(err, refused) {
				t.Errorf("%s: the replaced Call refused with %v, and the next %s answers %v", name, refused, next, err)
			}
		}
	}
}

// Two buckets' requests can have the same path, when the bucket is in the
// host name.
func TestBucketInTheHostIsBound(t *testing.T) {
	t.Parallel()
	e := newHookEnv(t, `{"id":"buckets","actions":["obs:bucket:putEncryptionConfiguration"]}`)
	r := httptest.NewRequest(http.MethodPut, "/?encryption", nil)
	r.Host = "orders.obs.ap-southeast-1.myhuaweicloud.com"
	r, a := e.approver(t, r, "obs")
	id, err := a.Allow(r.Context(), checkOf("obs:bucket:putEncryptionConfiguration", "obs:::bucket:orders"))
	got, ok := e.srv.approvals.Get(id)
	if err == nil || !ok || got.Request.Bucket != "orders" || detailsOf(got).Bucket != "orders" {
		t.Errorf("%v %+v, want the bucket orders", err, got.Request)
	}
}

// While the audit log cannot be written nothing can be approved: neither a
// call that asks, nor one that waits already.
func TestNoApprovalWithoutTheAuditLog(t *testing.T) {
	t.Parallel()
	e := newHookEnv(t, deleteRule)
	r, a := e.approver(t, httptest.NewRequest(http.MethodDelete, dbPath+"db1", nil), "rds")
	e.sink.mu.Lock()
	e.sink.err = errDiskFull
	e.sink.mu.Unlock()
	if _, _, blocked := e.srv.approvalRules(t.Context()); blocked != approval.ReasonUnavailable {
		t.Errorf("blocked: %q", blocked)
	}
	if _, err := a.Allow(r.Context(), checkOf("rds:instance:deleteInstance", db1)); err == nil || !strings.Contains(err.Error(), approval.ReasonUnavailable) {
		t.Errorf("a new call: %v", err)
	}
	health := httptest.NewRequest(http.MethodGet, "/_weistack/health", nil)
	health.RemoteAddr = "127.0.0.1:1"
	if h := e.srv.approvalHealth(health); h == nil || h.Ready {
		t.Errorf("health: %+v, want not ready", h)
	}
}

// Whoever approves while approvals are unavailable is told so.
func TestApprovingWhileUnavailableSaysWhy(t *testing.T) {
	t.Parallel()
	e := newHookEnv(t, deleteRule)
	id := e.ask(t, alice, "db1")
	e.src.set("1", errors.New("authority.json is damaged"))
	if code, body := e.answer(t, rootCaller, id, "approve"); code != http.StatusConflict || !strings.Contains(body, approval.ReasonUnavailable) {
		t.Errorf("%d %s, want 409 with the reason", code, body)
	}
}

// Asking what one may do is not doing it: the answer is policy's, and
// nothing begins to wait.
func TestPermissionsAskNoPerson(t *testing.T) {
	t.Parallel()
	e := newHookEnv(t, `{"id":"all","actions":["*:*:*"]}`)
	code, body := e.do(alice, http.MethodPost, "/_weistack/permissions", `{"actions":["rds:instance:deleteInstance"],"project_id":"`+testProject+`"}`)
	if code != http.StatusOK || !strings.Contains(body, `"permission":"allowed"`) || len(e.srv.approvals.List()) != 0 {
		t.Errorf("%d %s, and %d approvals", code, body, len(e.srv.approvals.List()))
	}
}
