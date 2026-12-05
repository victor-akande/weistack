package sts

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

type managedSTSGrants struct{ policy *policy.Policy }

func (g managedSTSGrants) Grants(context.Context, identity.Principal, authz.Scope) (authz.Grants, error) {
	return authz.Grants{Sources: []policy.Source{{Name: "managed-tags", Policy: g.policy}}}, nil
}

func TestManagedSTSSessionTagConditions(t *testing.T) {
	t.Parallel()
	acct := identity.Account{ID: "fedcba9876543210fedcba9876543210", Name: identity.AccountName}
	dir := identity.NewDirectory(acct, identity.Credentials{AccessKey: "ADMINKEY000000000000", SecretKey: "s"})
	agencies := &fakeAgencies{trusted: acct.ID}
	vlt := testVault(t)
	svc, err := New(nilLogger(), dir, vlt, agencies)
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	svc.Routes(r)
	call := func(t *testing.T, key, value string) int {
		t.Helper()
		doc := fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["sts:agencies:assume","sts::tagSession"],"Resource":["*"],"Condition":{"StringEquals":{"%s":%q}}}]}`, key, value)
		p, err := policy.Parse([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		body := `{"agency_urn":"iam::` + acct.ID + `:agency:ops","agency_session_name":"managed","tags":[{"key":"team","value":"prod"}]}`
		req := httptest.NewRequest(http.MethodPost, "/v5/agencies/assume", strings.NewReader(body))
		ctx := reqctx.With(req.Context(), &reqctx.Info{RequestID: "managed-sts", Service: "sts", Region: "ap-southeast-1"})
		principal := identity.Principal{AccountID: acct.ID, UserID: "u", UserName: "tester"}
		ctx = auth.WithIdentity(ctx, auth.Identity{Known: true, Principal: principal})
		gate := authz.NewGate(authz.GateOptions{Principal: principal, Account: acct.ID, Provider: managedSTSGrants{p}, Sealer: vlt})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req.WithContext(authz.WithGate(ctx, gate)))
		return w.Code
	}
	if got := call(t, "g:RequestTag/team", "prod"); got != http.StatusOK {
		t.Fatalf("matching session tags = %d", got)
	}
	if got := call(t, "g:RequestTag/team", "staging"); got != http.StatusForbidden {
		t.Fatalf("nonmatching session tags = %d", got)
	}

	// No IAM agency tag lookup exists in WeiStack. A ResourceTag Allow must
	// therefore fail closed even when the request has otherwise valid tags.
	if got := call(t, "g:ResourceTag/team", "ops"); got != http.StatusForbidden {
		t.Fatalf("missing agency resource tags = %d", got)
	}
}

func nilLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

// sts::setSourceIdentity supplies g:ResourceTag on the agency only. IAM
// keeps no agency tags, so a tag-conditioned Allow on it refuses an
// assume that sets a source identity, and a plain Allow grants it.
func TestSTSSetSourceIdentityHasNoAgencyTags(t *testing.T) {
	t.Parallel()
	acct := identity.Account{ID: "fedcba9876543210fedcba9876543210", Name: identity.AccountName}
	dir := identity.NewDirectory(acct, identity.Credentials{AccessKey: "ADMINKEY000000000000", SecretKey: "s"})
	vlt := testVault(t)
	svc, err := New(nilLogger(), dir, vlt, &fakeAgencies{trusted: acct.ID})
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	svc.Routes(r)
	call := func(cond string) int {
		doc := `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["sts:agencies:assume"],"Resource":["*"]},` +
			`{"Effect":"Allow","Action":["sts::setSourceIdentity"],"Resource":["*"]` + cond + `}]}`
		p, err := policy.Parse([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		body := `{"agency_urn":"iam::` + acct.ID + `:agency:ops","agency_session_name":"src","source_identity":"alice"}`
		req := httptest.NewRequest(http.MethodPost, "/v5/agencies/assume", strings.NewReader(body))
		ctx := reqctx.With(req.Context(), &reqctx.Info{RequestID: "sts-src", Service: "sts", Region: "ap-southeast-1"})
		principal := identity.Principal{AccountID: acct.ID, UserID: "u", UserName: "tester"}
		ctx = auth.WithIdentity(ctx, auth.Identity{Known: true, Principal: principal})
		gate := authz.NewGate(authz.GateOptions{Principal: principal, Account: acct.ID, Provider: managedSTSGrants{p}, Sealer: vlt})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req.WithContext(authz.WithGate(ctx, gate)))
		return w.Code
	}
	if got := call(`,"Condition":{"StringEquals":{"g:ResourceTag/team":["ops"]}}`); got != http.StatusForbidden {
		t.Errorf("tag-conditioned setSourceIdentity = %d, want 403", got)
	}
	if got := call(""); got != http.StatusOK {
		t.Errorf("plain setSourceIdentity = %d, want 200", got)
	}
}
