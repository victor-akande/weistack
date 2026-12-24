package server

import (
	"errors"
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
		if err := approval.Confirm(r.Context(), "rds:instance:restart", []approval.Target{{Action: del.Action.Name, Of: db1}}); err != nil {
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
	if err := approval.Confirm(r.Context(), "rds:instance:restart", []approval.Target{{Action: "evs:volumes:delete", Of: db1}}); err == nil {
		t.Error("Confirm did not meet the rules that arrived")
	}
}
