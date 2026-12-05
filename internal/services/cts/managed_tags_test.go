package cts

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

type managedCTSGrants struct{ policy *policy.Policy }

func (g managedCTSGrants) Grants(context.Context, identity.Principal, authz.Scope) (authz.Grants, error) {
	return authz.Grants{Sources: []policy.Source{{Name: "managed-tags", Policy: g.policy}}}, nil
}

func managedCTSPolicy(t *testing.T, action, value string) *policy.Policy {
	t.Helper()
	doc := fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":[%q],"Resource":["*"],"Condition":{"StringEquals":{"g:ResourceTag/env":%q}}}]}`, action, value)
	p, err := policy.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestManagedCTSTagConditions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.buckets.add(trackedBucket, e.acct.ID)
	out := e.mustCall(t, http.MethodPost, "/v3/{project}/tracker", dataTrackerBody("managed-tags", trackedBucket, "READ"), http.StatusCreated)
	var tracker map[string]any
	if err := json.Unmarshal(out, &tracker); err != nil {
		t.Fatal(err)
	}
	id, _ := tracker["id"].(string)
	if id == "" {
		t.Fatal("created tracker has no id")
	}
	base := "/v3/{project}/cts-tracker/" + id
	e.mustCall(t, http.MethodPost, base+"/tags", `{"tag":{"key":"env","value":"prod"}}`, http.StatusNoContent)
	r := chi.NewRouter()
	e.svc.Routes(r)
	send := func(t *testing.T, action, value, method, path, body string) int {
		t.Helper()
		req := httptest.NewRequest(method, strings.ReplaceAll(path, "{project}", testProject), strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		info := &reqctx.Info{RequestID: "managed-cts", Service: "cts", Region: testRegion}
		gate := authz.NewGate(authz.GateOptions{Principal: identity.Principal{AccountID: e.acct.ID, UserID: "u"}, Account: e.acct.ID, Provider: managedCTSGrants{managedCTSPolicy(t, action, value)}, ResourceTags: e.svc.TagLookups(), Sealer: e.vault})
		ctx := authz.WithGate(reqctx.With(req.Context(), info), gate)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req.WithContext(ctx))
		return w.Code
	}
	create := base + "/tags"
	if got := send(t, "cts:resourceTag:create", "prod", http.MethodPost, create, `{"tag":{"key":"tier","value":"gold"}}`); got != http.StatusNoContent {
		t.Fatalf("matching create = %d", got)
	}
	if got := send(t, "cts:resourceTag:create", "staging", http.MethodPost, create, `{"tag":{"key":"x","value":"y"}}`); got != http.StatusForbidden {
		t.Fatalf("nonmatching create = %d", got)
	}
	if got := send(t, "cts:resourceTag:delete", "staging", http.MethodDelete, base+"/tags/env", ""); got != http.StatusForbidden {
		t.Fatalf("delete after stored value change = %d", got)
	}
}
