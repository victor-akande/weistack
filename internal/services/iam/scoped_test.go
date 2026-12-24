package iam

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	policydoc "github.com/victor-akande/weistack/internal/core/policy"
)

// between is what a caller holds, with a step that runs while the first
// check of its request is under way: after IAM found the resource, before
// it acts on it.
type between struct {
	doc  string
	step func()
}

func (b *between) Grants(context.Context, identity.Principal, authz.Scope) (authz.Grants, error) {
	if step := b.step; step != nil {
		b.step = nil
		step()
	}
	p, err := policydoc.Parse([]byte(b.doc))
	return authz.Grants{Sources: []policydoc.Source{{Name: "test", Policy: p}}}, err
}

// doAs sends a request from a user who holds g.
func (e *env) doAs(t *testing.T, g *between, method, path, body string) (int, string) {
	t.Helper()
	router := chi.NewRouter()
	e.svc.Routes(router)
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	gate := authz.NewGate(authz.GateOptions{Principal: identity.Principal{UserID: "caller", AccountID: testAccount.ID}, Account: testAccount.ID, Provider: g})
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r.WithContext(authz.WithGate(r.Context(), gate)))
	return w.Code, w.Body.String()
}

// TestAttachChecksTheNameItActsOn: when a user is renamed while attaching
// or detaching a policy is being checked, the check is on the new name.
func TestAttachChecksTheNameItActsOn(t *testing.T) {
	t.Parallel()
	const doc = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["*:*:*"]},
		{"Effect":"Deny","Action":["iam:users:*PolicyV5"],"Resource":["iam::*:user:prod-*"]}]}`
	for _, op := range []string{"attach", "detach"} {
		for renamed, want := range map[string]int{"prod-alice": http.StatusForbidden, "dev-bob": http.StatusOK} {
			e := newEnv(t)
			uid := e.newUser(t, "dev-alice")
			out := e.want(t, http.StatusCreated, http.MethodPost, "/v5/policies",
				`{"policy_name":"p","policy_document":"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"vpc:vpcs:list\"]}]}"}`)
			path := "/v5/policies/" + obj(out["policy"])["policy_id"].(string)
			body := `{"user_id":"` + uid + `"}`
			held := 0
			if op == "detach" {
				held = 1
				if code, out := e.doAs(t, &between{doc: doc}, http.MethodPost, path+"/attach-user", body); code != http.StatusOK {
					t.Fatalf("attaching first = %d %s", code, out)
				}
			}
			g := &between{doc: doc, step: func() {
				e.want(t, http.StatusOK, http.MethodPut, "/v5/users/"+uid, `{"new_user_name":"`+renamed+`"}`)
			}}
			code, res := e.doAs(t, g, http.MethodPost, path+"/"+op+"-user", body)
			if code != want {
				t.Errorf("%s, renamed to %s = %d %s, want %d", op, renamed, code, res, want)
			}
			if want == http.StatusOK {
				held = 1 - held
			}
			if got := list(e.want(t, http.StatusOK, http.MethodGet, "/v5/users/"+uid+"/attached-policies", "")["attached_policies"]); len(got) != held {
				t.Errorf("%s, renamed to %s: %d policies attached, want %d", op, renamed, len(got), held)
			}
		}
	}
}

// TestRenameChecksTheNameItActsOn: the same holds for a rename: a user who
// was meanwhile given a name the caller may not touch keeps it.
func TestRenameChecksTheNameItActsOn(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	uid := e.newUser(t, "dev-alice")
	rename := func(name string) string { return `{"new_user_name":"` + name + `"}` }
	g := &between{
		doc: `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["*:*:*"]},
			{"Effect":"Deny","Action":["iam:users:updateUserV5"],"Resource":["iam::*:user:prod-*"]}]}`,
		step: func() { e.want(t, http.StatusOK, http.MethodPut, "/v5/users/"+uid, rename("prod-alice")) },
	}
	if code, out := e.doAs(t, g, http.MethodPut, "/v5/users/"+uid, rename("dev-bob")); code != http.StatusForbidden {
		t.Errorf("renaming = %d %s, want 403", code, out)
	}
	if u := obj(e.want(t, http.StatusOK, http.MethodGet, "/v5/users/"+uid, "")["user"]); u["user_name"] != "prod-alice" {
		t.Errorf("the user is now %v", u["user_name"])
	}
}
