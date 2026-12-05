package rds

import (
	"context"
	"errors"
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

func rdsTagDo(t *testing.T, e *env, lookups map[authz.TagSource]authz.TagLookup, doc, method, path, body string) (int, string) {
	t.Helper()
	p, err := policy.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if lookups == nil {
		lookups = e.svc.TagLookups()
	}
	gate := authz.NewGate(authz.GateOptions{Principal: identity.Principal{AccountID: "acct", UserID: "u"}, Account: "acct",
		Provider: staticGrants{grants: authz.Grants{Sources: []policy.Source{{Name: "t", Policy: p}}}}, ResourceTags: lookups})
	req := httptest.NewRequest(method, "/v3/"+testProject+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	ctx := authz.WithGate(reqctx.With(req.Context(), &reqctx.Info{RequestID: "rds-tags", Service: "rds", Region: testRegion}), gate)
	w := httptest.NewRecorder()
	r := chi.NewRouter()
	e.svc.Routes(r)
	r.ServeHTTP(w, req.WithContext(ctx))
	return w.Code, w.Body.String()
}

func rdsCond(key, value, action string) string {
	return fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":[%q],"Resource":["*"],"Condition":{"StringEquals":{"g:ResourceTag/%s":[%q]}}}]}`, action, key, value)
}

func taggedInstance(t *testing.T, e *env) string {
	t.Helper()
	id := e.active(t, "name", `"db-tagged"`)
	if _, err := e.svc.instances(testTenant).Update(t.Context(), id, func(inst *Instance) error {
		inst.Tags = []Tag{{Key: "team", Value: "x"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

// Every rds action in TagKeysCovered meets a g:ResourceTag condition on
// its instance through its own route (#178).
func TestRDSResourceTagConditionsOnEveryInstanceAction(t *testing.T) {
	t.Parallel()
	rows := []struct{ action, method, suffix, body string }{
		{"rds:instance:get", http.MethodGet, "/tags", ""},
		{"rds:instance:deleteInstance", http.MethodDelete, "", ""},
		{"rds:instance:restart", http.MethodPost, "/action", `{"restart":{}}`},
		{"rds:instance:extendSpace", http.MethodPost, "/action", `{"enlarge_volume":{"size":200}}`},
		{"rds:instance:createTag", http.MethodPost, "/tags/action", `{"action":"create","tags":[{"key":"env","value":"prod"}]}`},
		{"rds:instance:deleteTag", http.MethodPost, "/tags/action", `{"action":"delete","tags":[{"key":"team"}]}`},
	}
	seen := map[string]bool{}
	for _, r := range rows {
		seen[r.action] = true
		t.Run(r.action, func(t *testing.T) {
			t.Parallel()
			for _, c := range []struct {
				value string
				ok    bool
			}{{"x", true}, {"y", false}} {
				e := newEnv(t)
				id := taggedInstance(t, e)
				code, out := rdsTagDo(t, e, nil, rdsCond("team", c.value, r.action), r.method, "/instances/"+id+r.suffix, r.body)
				if c.ok && (code == http.StatusForbidden || code >= 500) || !c.ok && code != http.StatusForbidden {
					t.Errorf("team=%s: %s = %d %s", c.value, r.method, code, out)
				}
			}
		})
	}
	for _, a := range TagKeysCovered {
		if !seen[a] {
			t.Errorf("%s is in TagKeysCovered but has no row here", a)
		}
	}
}

// A lookup error refuses with 500; it never reads as untagged.
func TestRDSLookupErrorRefuses(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := taggedInstance(t, e)
	lookups := map[authz.TagSource]authz.TagLookup{{Service: "rds", Type: "instance"}: func(context.Context, authz.URN) ([]authz.Tag, bool, error) {
		return nil, false, errors.New("store down")
	}}
	if code, out := rdsTagDo(t, e, lookups, rdsCond("team", "x", "rds:instance:get"), http.MethodGet, "/instances/"+id+"/tags", ""); code != http.StatusInternalServerError {
		t.Errorf("lookup error = %d %s, want 500", code, out)
	}
}
