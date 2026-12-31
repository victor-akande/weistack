package ecs

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

type ecsApprover struct {
	calls    [][]approval.Check
	protect  string
	approved bool
}

func (a *ecsApprover) Allow(_ context.Context, checks ...approval.Check) (string, error) {
	cp := make([]approval.Check, len(checks))
	copy(cp, checks)
	a.calls = append(a.calls, cp)
	if a.approved {
		return "ap-ok", nil
	}
	for _, c := range checks {
		if c.Refused {
			continue
		}
		for _, u := range c.URNs {
			if u == a.protect {
				return "ap-wait", apierr.New(http.StatusForbidden, approval.CodeNeeded, "needs approval")
			}
		}
	}
	return "", nil
}

func TestBatchDeleteIsAllOrNothing(t *testing.T) {
	t.Parallel()
	g := newTagRig(t, store.NewMemory())
	n := g.e.mustNetwork(t, testTenant, "192.168.1.0/24")
	s1 := g.e.mustServer(t, n, "srv-1", "[]")
	s2 := g.e.mustServer(t, n, "srv-2", "[]")
	s3 := g.e.mustServer(t, n, "srv-3", "[]")

	callWith := func(doc string, ap authz.Approver, body string) (int, string) {
		t.Helper()
		gate := authz.NewGate(authz.GateOptions{
			Principal:    identity.Principal{AccountID: tagTestAccount, UserID: "u1", UserName: "tester"},
			Account:      tagTestAccount,
			Provider:     staticTagGrants{doc: doc},
			ResourceTags: g.e.svc.TagLookups(),
			ProjectOf:    func(string, string) string { return testProject },
			Approver:     ap,
		})
		req := httptest.NewRequest(http.MethodPost, strings.ReplaceAll(serversPath+"/delete", "{project}", testProject), strings.NewReader(body))
		req.Host = testHost
		req.Header.Set("Content-Type", "application/json")
		info := &reqctx.Info{RequestID: "req-batch", Service: "ecs", Region: testRegion}
		ctx := authz.WithGate(reqctx.With(req.Context(), info), gate)
		w := httptest.NewRecorder()
		g.r.ServeHTTP(w, req.WithContext(ctx))
		return w.Code, w.Body.String()
	}

	body := fmt.Sprintf(`{"servers":[{"id":%q},{"id":%q},{"id":%q}]}`, s1, s2, s3)
	urn := func(id string) string { return "ecs:" + testRegion + ":" + tagTestAccount + ":instance:" + id }

	// Policy denying one server refuses the whole batch without asking the approver.
	denyOne := fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["ecs:cloudServers:deleteServers"],"Resource":[%q,%q]}]}`, urn(s1), urn(s3))
	apDenied := &ecsApprover{protect: urn(s1)}
	if code, out := callWith(denyOne, apDenied, body); code != http.StatusForbidden {
		t.Fatalf("policy-denied batch delete = %d %s, want 403", code, out)
	}
	if len(apDenied.calls) != 0 {
		t.Fatalf("policy-denied batch delete asked approver: %+v", apDenied.calls)
	}

	// Protecting one server of three holds the whole batch back, passes all three URNs once,
	// and deletes none of them.
	ap := &ecsApprover{protect: urn(s2)}
	if code, out := callWith(allowAllECS, ap, body); code != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
		t.Fatalf("protected batch delete = %d %s, want 403 %s", code, out, approval.CodeNeeded)
	}
	if len(ap.calls) != 1 || len(ap.calls[0]) != 1 || len(ap.calls[0][0].URNs) != 3 {
		t.Fatalf("approver calls = %+v, want 1 call with 3 URNs", ap.calls)
	}
	for _, id := range []string{s1, s2, s3} {
		srv, err := g.e.svc.GetServer(t.Context(), testTenant, id)
		if err != nil || srv.Status != "ACTIVE" {
			t.Errorf("server %s after refusal = %q, %v; want ACTIVE", id, srv.Status, err)
		}
	}

	// Once approved, the batch proceeds and deletes all three servers.
	ap.approved = true
	if code, out := callWith(allowAllECS, ap, body); code != http.StatusOK {
		t.Fatalf("approved batch delete = %d %s, want 200", code, out)
	}
	g.e.clock.Advance(testDelay)
	if err := g.e.engine.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{s1, s2, s3} {
		if _, err := g.e.svc.GetServer(t.Context(), testTenant, id); err == nil {
			t.Errorf("server %s still exists after approved batch delete", id)
		}
	}
}
