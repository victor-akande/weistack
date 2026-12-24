package authz

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// asked notes what it is asked, and answers err or id.
type asked struct {
	checks []approval.Check
	id     string
	err    error
}

func (a *asked) Allow(_ context.Context, checks ...approval.Check) (string, error) {
	a.checks = append(a.checks, checks...)
	return a.id, a.err
}

// Whatever lets a caller through, a person is asked next; and nobody is
// asked about a call that is refused already.
func TestGateAsksAfterPolicy(t *testing.T) {
	t.Parallel()
	const doc = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:vpcs:get","vpc:vpcs:list"]}]}`
	const other = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["ecs:*:*"]}]}`
	session := &identity.Session{Policy: "x"}
	h := router(ServiceOptions{Name: "vpc", Style: apierr.StyleFlat})
	for name, tt := range map[string]struct {
		principal identity.Principal
		grants    Grants
		owner     func(string, string) (string, bool)
		allowed   bool
		asks      bool
	}{
		"all permissions":             {grants: Grants{All: true}, allowed: true, asks: true},
		"an identity policy":          {grants: Grants{Sources: mustPolicy(t, doc)}, allowed: true, asks: true},
		"a session policy":            {principal: identity.Principal{Session: session}, grants: Grants{All: true, Session: mustPolicy(t, doc)}, allowed: true, asks: true},
		"both":                        {principal: identity.Principal{Session: session}, grants: Grants{Sources: mustPolicy(t, doc), Session: mustPolicy(t, doc)}, allowed: true, asks: true},
		"the administrator":           {principal: identity.Principal{Admin: true}, allowed: true},
		"the administrator, narrowed": {principal: identity.Principal{Admin: true, Session: session}, grants: Grants{All: true, Session: mustPolicy(t, doc)}, allowed: true, asks: true},
		"no policy":                   {},
		"a policy on something else":  {grants: Grants{Sources: mustPolicy(t, other)}},
		"refused by a session policy": {principal: identity.Principal{Session: session}, grants: Grants{All: true, Session: mustPolicy(t, other)}},
		"another account's project":   {grants: Grants{All: true}, owner: func(string, string) (string, bool) { return "other", true }},
	} {
		tt.principal.AccountID, tt.principal.UserID = "acct", "u"
		for path, urn := range map[string]string{
			"/v1/p/vpcs/v1": "vpc:ap-southeast-1:acct:vpc:v1",
			"/v1/p/vpcs":    "vpc:ap-southeast-1:acct:vpc:*",
		} {
			ask := &asked{}
			g := NewGate(GateOptions{
				Principal: tt.principal, Account: "acct", Provider: &fakeProvider{grants: tt.grants},
				ProjectOwner: tt.owner, Sealer: testVault(t), Approver: ask,
			})
			w := serve(h, g, http.MethodGet, path)
			if (w.Code == http.StatusOK) != tt.allowed {
				t.Errorf("%s: %s = %d %s", name, path, w.Code, w.Body)
			}
			if (len(ask.checks) == 1) != tt.asks || len(ask.checks) > 1 {
				t.Errorf("%s: %s: asked %+v", name, path, ask.checks)
			}
			for _, c := range ask.checks {
				if !slices.Equal(c.URNs, []string{urn}) || !strings.HasPrefix(c.Action.Name, "vpc:vpcs:") || c.Refused {
					t.Errorf("%s: %s: asked about %+v, want %s", name, path, c, urn)
				}
			}
		}
	}
}

// The answer is the response, and the audit event's decision.
func TestGateGivesTheApproversAnswer(t *testing.T) {
	t.Parallel()
	h := router(ServiceOptions{Name: "vpc", Style: apierr.StyleFlat})
	call := func(ask *asked, method, path string) (*httptest.ResponseRecorder, audit.Decision) {
		g := NewGate(GateOptions{Principal: identity.Principal{UserID: "u"}, Provider: &fakeProvider{grants: Grants{All: true}}, Approver: ask})
		info := &reqctx.Info{Service: "vpc", Region: "r"}
		req := httptest.NewRequest(method, path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req.WithContext(WithGate(reqctx.With(req.Context(), info), g)))
		return w, info.Draft().Decision
	}
	for _, route := range [][2]string{{http.MethodGet, "/v1/p/vpcs/v1"}, {http.MethodPost, "/v1/p/vpcs/action"}} { // in the route, and in the handler
		w, d := call(&asked{id: "ap-1", err: apierr.New(http.StatusForbidden, approval.CodeNeeded, "wait")}, route[0], route[1])
		want := audit.Decision{Outcome: audit.OutcomeRefused, By: audit.ByApproval, Detail: approval.CodeNeeded, Approval: "ap-1"}
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), approval.CodeNeeded) || d != want {
			t.Errorf("%s: %d %s, %+v", route[1], w.Code, w.Body, d)
		}
		w, d = call(&asked{id: "ap-1"}, route[0], route[1])
		if want := (audit.Decision{Outcome: audit.OutcomeAllowed, By: audit.ByAllPermissions, Approval: "ap-1"}); w.Code != http.StatusOK || d != want {
			t.Errorf("%s, approved: %d, %+v", route[1], w.Code, d)
		}
		if _, d = call(&asked{}, route[0], route[1]); d.Approval != "" {
			t.Errorf("%s, no rule: %+v", route[1], d)
		}
	}
}
