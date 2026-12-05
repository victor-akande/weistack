package smn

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

type managedSMNGrants struct{ policy *policy.Policy }

func (g managedSMNGrants) Grants(context.Context, identity.Principal, authz.Scope) (authz.Grants, error) {
	return authz.Grants{Sources: []policy.Source{{Name: "managed-tags", Policy: g.policy}}}, nil
}

func managedSMNPolicy(t *testing.T, action, value string) *policy.Policy {
	t.Helper()
	doc := fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":[%q],"Resource":["*"],"Condition":{"StringEquals":{"g:ResourceTag/env":%q}}}]}`, action, value)
	p, err := policy.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestManagedSMNTagConditions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tp := seedTagTopic(t, e, "managed-tags")
	if _, err := e.svc.topics(testTenant).Update(t.Context(), tp.Name, func(cur *Topic) error {
		cur.Tags = []Tag{{Key: "env", Value: "prod"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	e.svc.Routes(r)
	send := func(t *testing.T, action, value, method, path, body string) int {
		t.Helper()
		req := httptest.NewRequest(method, strings.ReplaceAll(path, "{project}", testProject), strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		info := &reqctx.Info{RequestID: "managed-smn", Service: "smn", Region: testRegion}
		gate := authz.NewGate(authz.GateOptions{Principal: identity.Principal{AccountID: "acct", UserID: "u"}, Account: "acct", Provider: managedSMNGrants{managedSMNPolicy(t, action, value)}, ResourceTags: e.svc.TagLookups(), Sealer: e.vault})
		ctx := authz.WithGate(reqctx.With(req.Context(), info), gate)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req.WithContext(ctx))
		return w.Code
	}

	create := `{"tag":{"key":"tier","value":"gold"}}`
	if got := send(t, "smn:tag:create", "prod", http.MethodPost, "/v2/{project}/smn_topic/"+tp.ID+"/tags", create); got != http.StatusNoContent {
		t.Fatalf("matching create = %d", got)
	}
	if got := send(t, "smn:tag:create", "staging", http.MethodPost, "/v2/{project}/smn_topic/"+tp.ID+"/tags", create); got != http.StatusForbidden {
		t.Fatalf("nonmatching create = %d", got)
	}
	if got := send(t, "smn:tag:create", "prod", http.MethodPost, "/v2/{project}/smn_topic/"+tp.ID+"/tags", `{"tag":{"key":"env","value":"staging"}}`); got != http.StatusNoContent {
		t.Fatalf("overwrite = %d", got)
	}
	if got := send(t, "smn:tag:delete", "prod", http.MethodDelete, "/v2/{project}/smn_topic/"+tp.ID+"/tags/env", ""); got != http.StatusForbidden {
		t.Fatalf("delete after overwrite = %d", got)
	}

	var got struct {
		Tags []resourceTagView `json:"tags"`
	}
	status, raw := e.call(t, http.MethodGet, "/v2/{project}/smn_topic/"+tp.ID+"/tags", "")
	if status != http.StatusOK || json.Unmarshal(raw, &got) != nil || len(got.Tags) != 2 {
		t.Fatalf("stored tags = %d %s", status, raw)
	}
}
