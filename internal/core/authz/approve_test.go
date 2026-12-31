package authz

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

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

func TestSelfOrAsksApprover(t *testing.T) {
	t.Parallel()
	r := chi.NewRouter()
	r.Use(Service(ServiceOptions{Name: "iam", Global: true, Style: apierr.StyleFlat}))
	r.With(SelfOr("user_id", "iam:users:get")).Get("/users/{user_id}", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Caller acting on itself with an approval refusal must be held back.
	ask := &asked{id: "ap-self", err: apierr.New(http.StatusForbidden, approval.CodeNeeded, "wait")}
	g := NewGate(GateOptions{Principal: identity.Principal{UserID: "me"}, Provider: &fakeProvider{}, Approver: ask})
	w := serve(r, g, http.MethodGet, "/users/me")
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), approval.CodeNeeded) {
		t.Fatalf("SelfOr on self with approval refusal = %d %s, want 403 %s", w.Code, w.Body, approval.CodeNeeded)
	}
	if len(ask.checks) != 1 || ask.checks[0].Action.Name != "iam:users:get" || ask.checks[0].Refused {
		t.Fatalf("asked = %+v, want iam:users:get", ask.checks)
	}

	// Approved self call succeeds and records the approval ID alongside BySelf.
	info := &reqctx.Info{Service: "iam", Region: "ap-southeast-1"}
	req := httptest.NewRequest(http.MethodGet, "/users/me", nil)
	w = httptest.NewRecorder()
	g = NewGate(GateOptions{Principal: identity.Principal{UserID: "me"}, Provider: &fakeProvider{}, Approver: &asked{id: "ap-ok"}})
	r.ServeHTTP(w, req.WithContext(WithGate(reqctx.With(req.Context(), info), g)))
	if want := (audit.Decision{Outcome: audit.OutcomeAllowed, By: audit.BySelf, Approval: "ap-ok"}); w.Code != http.StatusOK || info.Draft().Decision != want {
		t.Errorf("approved SelfOr = %d, decision %+v, want 200 %+v", w.Code, info.Draft().Decision, want)
	}

	// The administrator without session policies is exempt.
	adminAsk := &asked{id: "ap-no", err: apierr.New(http.StatusForbidden, approval.CodeNeeded, "wait")}
	g = NewGate(GateOptions{Principal: identity.Principal{UserID: "admin", Admin: true}, Provider: &fakeProvider{}, Approver: adminAsk})
	if w := serve(r, g, http.MethodGet, "/users/admin"); w.Code != http.StatusOK || len(adminAsk.checks) != 0 {
		t.Errorf("admin SelfOr = %d, asked %+v", w.Code, adminAsk.checks)
	}

	// Acting on another user without policy is denied without asking the approver.
	otherAsk := &asked{id: "ap-other", err: apierr.New(http.StatusForbidden, approval.CodeNeeded, "wait")}
	g = NewGate(GateOptions{Principal: identity.Principal{UserID: "me"}, Provider: &fakeProvider{}, Approver: otherAsk})
	if w := serve(r, g, http.MethodGet, "/users/other"); w.Code != http.StatusForbidden || len(otherAsk.checks) != 0 {
		t.Errorf("SelfOr on other = %d, asked %+v", w.Code, otherAsk.checks)
	}
}

func TestCheckSelfOrAsksApprover(t *testing.T) {
	t.Parallel()
	r := chi.NewRouter()
	r.Use(Service(ServiceOptions{Name: "iam", Global: true, Style: apierr.StyleFlat}))
	r.With(DeferActions("iam::deleteAccessKey")).Delete("/keys/{owner}", func(w http.ResponseWriter, r *http.Request) {
		if err := CheckSelfOr(r, chi.URLParam(r, "owner"), "iam::deleteAccessKey"); err != nil {
			apierr.Write(w, r, apierr.StyleFlat, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})

	ask := &asked{id: "ap-key", err: apierr.New(http.StatusForbidden, approval.CodeNeeded, "wait")}
	g := NewGate(GateOptions{Principal: identity.Principal{UserID: "me"}, Provider: &fakeProvider{}, Approver: ask})
	w := serve(r, g, http.MethodDelete, "/keys/me")
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), approval.CodeNeeded) {
		t.Fatalf("CheckSelfOr on self = %d %s, want 403 %s", w.Code, w.Body, approval.CodeNeeded)
	}
	if len(ask.checks) != 1 || ask.checks[0].Action.Name != "iam::deleteAccessKey" {
		t.Fatalf("asked = %+v", ask.checks)
	}

	// Without a gate, CheckSelfOr allows everything.
	if w := serve(r, nil, http.MethodDelete, "/keys/me"); w.Code != http.StatusNoContent {
		t.Errorf("CheckSelfOr without gate = %d", w.Code)
	}
}

func TestGrantedAsksApprover(t *testing.T) {
	t.Parallel()
	r := chi.NewRouter()
	r.Use(Service(ServiceOptions{Name: "kms", Style: apierr.StyleNestedFlat}))
	r.With(DeferActions("kms:cmk:encryptData")).Post("/v1.0/{project_id}/kms/encrypt", func(w http.ResponseWriter, r *http.Request) {
		if err := Granted(r, "kms:cmk:encryptData", Resource{Type: "KeyId", Path: "k1"}, Given{}); err != nil {
			apierr.Write(w, r, apierr.StyleNestedFlat, err)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	ask := &asked{id: "ap-grant", err: apierr.New(http.StatusForbidden, approval.CodeNeeded, "wait")}
	g := NewGate(GateOptions{Principal: identity.Principal{UserID: "grantee"}, Account: "acct", Provider: &fakeProvider{}, Approver: ask})
	w := serve(r, g, http.MethodPost, "/v1.0/p/kms/encrypt")
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), approval.CodeNeeded) {
		t.Fatalf("Granted with approval refusal = %d %s, want 403 %s", w.Code, w.Body, approval.CodeNeeded)
	}
	wantURN := "kms:ap-southeast-1:acct:KeyId:k1"
	if len(ask.checks) != 1 || ask.checks[0].Action.Name != "kms:cmk:encryptData" || !slices.Equal(ask.checks[0].URNs, []string{wantURN}) {
		t.Fatalf("asked = %+v, want %s", ask.checks, wantURN)
	}

	// Approved grant call succeeds and records ByGrant + approval ID.
	info := &reqctx.Info{Service: "kms", Region: "ap-southeast-1"}
	req := httptest.NewRequest(http.MethodPost, "/v1.0/p/kms/encrypt", nil)
	w = httptest.NewRecorder()
	g = NewGate(GateOptions{Principal: identity.Principal{UserID: "grantee"}, Account: "acct", Provider: &fakeProvider{}, Approver: &asked{id: "ap-g"}})
	r.ServeHTTP(w, req.WithContext(WithGate(reqctx.With(req.Context(), info), g)))
	if want := (audit.Decision{Outcome: audit.OutcomeAllowed, By: audit.ByGrant, Approval: "ap-g"}); w.Code != http.StatusOK || info.Draft().Decision != want {
		t.Errorf("approved Granted = %d, decision %+v, want 200 %+v", w.Code, info.Draft().Decision, want)
	}

	// Without a gate, Granted allows everything.
	if w := serve(r, nil, http.MethodPost, "/v1.0/p/kms/encrypt"); w.Code != http.StatusOK {
		t.Errorf("Granted without gate = %d", w.Code)
	}
}

// What is refused in spite of a grant asks nobody, and the decision names
// what refused it.
func TestGrantedWithinPolicies(t *testing.T) {
	t.Parallel()
	const allow = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["kms:cmk:encryptData"]}]}`
	const deny = `{"Version":"5.0","Statement":[{"Effect":"Deny","Action":["kms:cmk:encryptData"]}]}`
	const other = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["obs:*:*"]}]}`
	const denyDecrypt = `{"Version":"5.0","Statement":[{"Effect":"Deny","Action":["kms:cmk:decryptData"]}]}`
	gives := []string{"kms:cmk:decryptData"}
	session := &identity.Session{Policy: "s"}
	for name, tt := range map[string]struct {
		session *identity.Session
		grants  Grants
		account string
		gives   []string
		beyond  string
		by      string
		allowed bool
	}{
		"no policy":                   {by: audit.ByGrant, allowed: true},
		"a policy on something else":  {grants: Grants{Sources: mustPolicy(t, other)}, by: audit.ByGrant, allowed: true},
		"a Deny":                      {grants: Grants{Sources: mustPolicy(t, deny)}, by: audit.ByPolicy},
		"a session policy":            {session: session, grants: Grants{Session: mustPolicy(t, allow)}, by: audit.ByGrant, allowed: true},
		"refused by a session policy": {session: session, grants: Grants{All: true, Session: mustPolicy(t, other)}, by: audit.BySessionPolicy},

		"beyond the grant":                       {beyond: "more", by: audit.ByGrant},
		"beyond the grant, by policy":            {grants: Grants{Sources: mustPolicy(t, allow)}, beyond: "more", by: audit.ByPolicy, allowed: true},
		"beyond the grant, all permissions":      {grants: Grants{All: true}, beyond: "more", by: audit.ByAllPermissions, allowed: true},
		"beyond another account's grant":         {grants: Grants{All: true}, account: "other", beyond: "more", by: audit.ByGrant},
		"beyond the grant, by a session's Allow": {session: session, grants: Grants{Session: mustPolicy(t, allow)}, beyond: "more", by: audit.ByGrant},

		"giving what a Deny refuses":             {grants: Grants{Sources: mustPolicy(t, denyDecrypt)}, gives: gives, by: audit.ByPolicy},
		"giving what a Deny refuses, by policy":  {grants: Grants{Sources: append(mustPolicy(t, allow), mustPolicy(t, denyDecrypt)...)}, gives: gives, by: audit.ByPolicy, allowed: true},
		"giving what the session does not allow": {session: session, grants: Grants{Session: mustPolicy(t, allow)}, gives: gives, by: audit.BySessionPolicy},
		"giving what it holds":                   {grants: Grants{Sources: mustPolicy(t, other)}, gives: gives, by: audit.ByGrant, allowed: true},
	} {
		if tt.account == "" {
			tt.account = "acct"
		}
		ask := &asked{}
		g := NewGate(GateOptions{Principal: identity.Principal{UserID: "u", Session: tt.session}, Account: "acct", Provider: &fakeProvider{grants: tt.grants}, Approver: ask})
		info := &reqctx.Info{Service: "kms", Region: "ap-southeast-1"}
		var err error
		h := Service(ServiceOptions{Name: "kms", Style: apierr.StyleNestedFlat})(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			err = Granted(r, "kms:cmk:encryptData", Resource{URN: "kms:ap-southeast-1:" + tt.account + ":KeyId:k1"}, Given{Actions: tt.gives, Beyond: tt.beyond})
		}))
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		h.ServeHTTP(httptest.NewRecorder(), req.WithContext(WithGate(reqctx.With(req.Context(), info), g)))
		if (err == nil) != tt.allowed || (len(ask.checks) == 1) != tt.allowed || !g.Consulted() {
			t.Errorf("%s: %v, asked %+v, consulted %v", name, err, ask.checks, g.Consulted())
		}
		if d := info.Draft(); d.Decision.By != tt.by || (d.Decision.Outcome == audit.OutcomeAllowed) != tt.allowed || !slices.Equal(d.Actions, []string{"kms:cmk:encryptData"}) {
			t.Errorf("%s: %+v on %v, want by %s", name, d.Decision, d.Actions, tt.by)
		}
	}
}

type countAsked struct {
	calls [][]approval.Check
	id    string
	err   error
}

func (a *countAsked) Allow(_ context.Context, checks ...approval.Check) (string, error) {
	a.calls = append(a.calls, slices.Clone(checks))
	return a.id, a.err
}

func TestCheckEach(t *testing.T) {
	t.Parallel()
	// Policy allows deleting a and c, denies b.
	prov := &fakeProvider{grants: Grants{
		Sources: mustPolicy(t, `{"Version":"5.0","Statement":[
			{"Effect":"Allow","Action":["obs:object:deleteObject"],"Resource":["obs:::object:b/a","obs:::object:b/c"]}
		]}`),
	}}
	items := []Item{
		{Action: "obs:object:deleteObject", Resources: []Resource{{Type: "object", Path: "b/a"}}},
		{Action: "obs:object:deleteObject", Resources: []Resource{{Type: "object", Path: "b/b"}}},
		{Action: "obs:object:deleteObject", Resources: []Resource{{Type: "object", Path: "b/c"}}},
	}
	run := func(g *Gate) ([]error, *reqctx.Info, error) {
		var perItem []error
		var whole error
		r := chi.NewRouter()
		r.Use(Service(ServiceOptions{Name: "obs", Global: true, NoAccount: true, Style: apierr.StyleXML}))
		r.Post("/b", func(w http.ResponseWriter, r *http.Request) {
			perItem, whole = CheckEach(r, items...)
			w.WriteHeader(http.StatusOK)
		})
		info := &reqctx.Info{Service: "obs", Region: "ap-southeast-1"}
		req := httptest.NewRequest(http.MethodPost, "/b", nil)
		w := httptest.NewRecorder()
		ctx := reqctx.With(req.Context(), info)
		if g != nil {
			ctx = WithGate(ctx, g)
		}
		r.ServeHTTP(w, req.WithContext(ctx))
		return perItem, info, whole
	}

	// Three items: one allowed without rule, one refused by policy, one protected.
	// Approver must be called once with all three, the policy-denied one marked Refused,
	// and the approval ID must be recorded even though item 1 already set OutcomeDenied.
	ask := &countAsked{id: "ap-batch", err: apierr.New(http.StatusForbidden, approval.CodeNeeded, "wait")}
	g := NewGate(GateOptions{Principal: identity.Principal{UserID: "u"}, Account: "acct", Provider: prov, Approver: ask})
	perItem, info, whole := run(g)
	if whole == nil || !strings.Contains(whole.Error(), "wait") {
		t.Fatalf("whole = %v, want approval refusal", whole)
	}
	if len(perItem) != 3 || perItem[0] != nil || perItem[1] == nil || perItem[2] != nil {
		t.Fatalf("perItem = %v, want [nil, err, nil]", perItem)
	}
	if gotID := info.Draft().Decision.Approval; gotID != "ap-batch" {
		t.Errorf("audit Decision.Approval = %q, want ap-batch", gotID)
	}
	if len(ask.calls) != 1 || len(ask.calls[0]) != 3 {
		t.Fatalf("approver calls = %+v, want 1 call with 3 checks", ask.calls)
	}
	got := ask.calls[0]
	if got[0].Refused || !got[1].Refused || got[2].Refused {
		t.Errorf("Refused flags = [%v %v %v], want [false true false]", got[0].Refused, got[1].Refused, got[2].Refused)
	}
	if !slices.Equal(got[0].URNs, []string{"obs:::object:b/a"}) || !slices.Equal(got[1].URNs, []string{"obs:::object:b/b"}) || !slices.Equal(got[2].URNs, []string{"obs:::object:b/c"}) {
		t.Errorf("URNs = %+v", got)
	}

	// A session-policy refusal on one item must also mark that check Refused.
	sessProv := &fakeProvider{grants: Grants{
		All: true,
		Session: mustPolicy(t, `{"Version":"5.0","Statement":[
			{"Effect":"Allow","Action":["obs:object:deleteObject"],"Resource":["obs:::object:b/a","obs:::object:b/c"]}
		]}`),
	}}
	sessAsk := &countAsked{id: "ap-sess", err: apierr.New(http.StatusForbidden, approval.CodeNeeded, "wait")}
	g = NewGate(GateOptions{
		Principal: identity.Principal{UserID: "u", Session: &identity.Session{Policy: "s"}},
		Account:   "acct", Provider: sessProv, Approver: sessAsk,
	})
	perItem, sessInfo, whole := run(g)
	if whole == nil || len(perItem) != 3 || perItem[0] != nil || perItem[1] == nil || perItem[2] != nil {
		t.Fatalf("session CheckEach: perItem=%v whole=%v", perItem, whole)
	}
	if gotID := sessInfo.Draft().Decision.Approval; gotID != "ap-sess" {
		t.Errorf("session audit Decision.Approval = %q, want ap-sess", gotID)
	}
	if len(sessAsk.calls) != 1 || len(sessAsk.calls[0]) != 3 {
		t.Fatalf("session approver calls = %+v, want 1 call with 3 checks", sessAsk.calls)
	}
	if sessAsk.calls[0][0].Refused || !sessAsk.calls[0][1].Refused || sessAsk.calls[0][2].Refused {
		t.Errorf("session Refused flags = [%v %v %v], want [false true false]",
			sessAsk.calls[0][0].Refused, sessAsk.calls[0][1].Refused, sessAsk.calls[0][2].Refused)
	}

	// When every item is refused by policy, approver is not called at all.
	noneAsk := &countAsked{id: "ap-none", err: apierr.New(http.StatusForbidden, approval.CodeNeeded, "wait")}
	g = NewGate(GateOptions{Principal: identity.Principal{UserID: "u"}, Account: "acct", Provider: &fakeProvider{}, Approver: noneAsk})
	perItem, _, whole = run(g)
	if whole != nil || len(noneAsk.calls) != 0 {
		t.Fatalf("all refused: whole=%v calls=%+v", whole, noneAsk.calls)
	}
	if perItem[0] == nil || perItem[1] == nil || perItem[2] == nil {
		t.Errorf("all refused: perItem=%v", perItem)
	}

	// Without a gate, all items pass with no errors.
	perItem, _, whole = run(nil)
	if whole != nil || len(perItem) != 3 || perItem[0] != nil || perItem[1] != nil || perItem[2] != nil {
		t.Errorf("no gate: perItem=%v whole=%v", perItem, whole)
	}
}

type scopedProvider struct {
	byService map[string]Grants
	seen      []Scope
}

func (p *scopedProvider) Grants(_ context.Context, _ identity.Principal, s Scope) (Grants, error) {
	p.seen = append(p.seen, s)
	return p.byService[s.Service], nil
}

func TestCheckAllEvaluatesDependencyInItsOwnServiceScope(t *testing.T) {
	t.Parallel()
	// Classic regional grants: CSMS permissions live in scope "csms", while
	// kms:cmk:createDataKey is granted only in scope "kms".
	prov := &scopedProvider{byService: map[string]Grants{
		"csms": {Sources: mustPolicy(t, `{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["csms:secret:create"]}]}`)},
		"kms":  {Sources: mustPolicy(t, `{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["kms:cmk:createDataKey"]}]}`)},
	}}
	items := []Item{
		{Action: "csms:secret:create", Resources: []Resource{{Type: "secretName", Path: "s1"}}},
		{Action: "kms:cmk:createDataKey", Service: "kms", Resources: []Resource{{URN: "kms:ap-southeast-1:acct:KeyId:k1"}}},
	}

	var checkErr error
	r := chi.NewRouter()
	r.Use(Service(ServiceOptions{Name: "csms", Style: apierr.StyleFlat}))
	r.Post("/v1/{project_id}/secrets", func(w http.ResponseWriter, r *http.Request) {
		checkErr = CheckAll(r, items...)
		w.WriteHeader(http.StatusOK)
	})
	ask := &countAsked{}
	g := NewGate(GateOptions{Principal: identity.Principal{UserID: "u"}, Account: "acct", Provider: prov, Approver: ask})
	serve(r, g, http.MethodPost, "/v1/p1/secrets")
	if checkErr != nil {
		t.Fatalf("CheckAll with regional KMS dependency = %v, want nil", checkErr)
	}
	wantScopes := []Scope{
		{Service: "csms", Region: "ap-southeast-1", ProjectID: "p1"},
		{Service: "kms", Region: "ap-southeast-1"},
	}
	if !slices.Equal(prov.seen, wantScopes) {
		t.Fatalf("provider scopes = %+v, want %+v", prov.seen, wantScopes)
	}
	if len(ask.calls) != 1 || len(ask.calls[0]) != 2 {
		t.Fatalf("approver calls = %+v, want 1 call with 2 checks", ask.calls)
	}
}

func TestCheckAll(t *testing.T) {
	t.Parallel()
	items := []Item{
		{Action: "obs:object:putObject", Resources: []Resource{{Type: "object", Path: "b/dst"}}},
		{Action: "obs:object:getObject", Resources: []Resource{{Type: "object", Path: "b/src"}}},
	}
	run := func(g *Gate) error {
		var err error
		r := chi.NewRouter()
		r.Use(Service(ServiceOptions{Name: "obs", Global: true, NoAccount: true, Style: apierr.StyleXML}))
		r.Put("/b/dst", func(w http.ResponseWriter, r *http.Request) {
			err = CheckAll(r, items...)
			w.WriteHeader(http.StatusOK)
		})
		serve(r, g, http.MethodPut, "/b/dst")
		return err
	}

	// Both allowed: approver asked once with both.
	ask := &countAsked{id: "ap-copy", err: apierr.New(http.StatusForbidden, approval.CodeNeeded, "wait")}
	g := NewGate(GateOptions{Principal: identity.Principal{UserID: "u"}, Provider: &fakeProvider{grants: Grants{All: true}}, Approver: ask})
	if err := run(g); err == nil || len(ask.calls) != 1 || len(ask.calls[0]) != 2 {
		t.Fatalf("both allowed: err=%v calls=%+v", err, ask.calls)
	}

	// Second item denied by policy: returns policy denial and does NOT ask approver.
	onlyPut := &fakeProvider{grants: Grants{
		Sources: mustPolicy(t, `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["obs:object:putObject"]}]}`),
	}}
	denyAsk := &countAsked{id: "ap-nope", err: apierr.New(http.StatusForbidden, approval.CodeNeeded, "wait")}
	g = NewGate(GateOptions{Principal: identity.Principal{UserID: "u"}, Provider: onlyPut, Approver: denyAsk})
	err := run(g)
	if err == nil || strings.Contains(err.Error(), "wait") || len(denyAsk.calls) != 0 {
		t.Fatalf("second denied: err=%v calls=%+v", err, denyAsk.calls)
	}
}
