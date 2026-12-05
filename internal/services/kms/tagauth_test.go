package kms

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	policydoc "github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

type tagPolicyProvider struct{ doc string }

func (p tagPolicyProvider) Grants(context.Context, identity.Principal, authz.Scope) (authz.Grants, error) {
	doc, err := policydoc.Parse([]byte(p.doc))
	if err != nil {
		return authz.Grants{}, err
	}
	return authz.Grants{Sources: []policydoc.Source{{Name: "tag-test", Policy: doc}}}, nil
}

func kmsTagPolicy(action, condition, key, value string) string {
	return fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":[%q],"Resource":["*"],"Condition":{"StringEquals":{"%s":[%q]}}}]}`, action, condition+key, value)
}

func doKMSTagRequest(t *testing.T, e *env, doc, method, path, body string) (int, *authz.Gate) {
	t.Helper()
	return doKMSTagRequestLookups(t, e, e.svc.TagLookups(), doc, method, path, body)
}

func doKMSTagRequestWith(t *testing.T, e *env, lookups map[authz.TagSource]authz.TagLookup, doc, method, path, body string) int {
	t.Helper()
	code, _ := doKMSTagRequestLookups(t, e, lookups, doc, method, path, body)
	return code
}

func doKMSTagRequestLookups(t *testing.T, e *env, lookups map[authz.TagSource]authz.TagLookup, doc, method, path, body string) (int, *authz.Gate) {
	t.Helper()
	r := chi.NewRouter()
	e.svc.Routes(r)
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rd)
	req.Host = "kms." + testRegion + ".myhuaweicloud.com"
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	acct := e.dir.Account()
	gate := authz.NewGate(authz.GateOptions{
		Principal: identity.Principal{AccountID: acct.ID, UserID: "tag-user", UserName: "tag-user"},
		Account:   acct.ID, Provider: tagPolicyProvider{doc: doc}, ResourceTags: lookups,
	})
	ctx := reqctx.With(req.Context(), &reqctx.Info{RequestID: "tag-test", Service: "kms", Region: testRegion})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req.WithContext(authz.WithGate(ctx, gate)))
	return w.Code, gate
}

func TestTagLookupFromURNIsPure(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.newKey(t, `{"key_alias":"lookup-key"}`)
	if code, _ := e.call(t, http.MethodPost, id+"/tags", `{"tag":{"key":"env","value":"prod"}}`); code != http.StatusNoContent {
		t.Fatalf("create tag status = %d", code)
	}
	f := e.svc.TagLookups()[authz.TagSource{Service: "kms", Type: "keyid"}]
	tags, found, err := f(context.Background(), authz.URN{Service: "kms", Region: testRegion, Account: testAccount.ID, Type: "KeyId", Path: id, ProjectID: testProject})
	if err != nil || !found || len(tags) != 1 || tags[0] != (authz.Tag{Key: "env", Value: "prod"}) {
		t.Fatalf("lookup = %v, %v, %v", tags, found, err)
	}
	if _, err := e.svc.Resolve(context.Background(), testRegion, id, "obs"); err != nil {
		t.Fatalf("Resolve = %v", err)
	}
}

func TestKMS5TagConditionsOnTagWrites(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.newKey(t, `{"key_alias":"tagged-key"}`)
	if code, _ := e.call(t, http.MethodPost, id+"/tags", `{"tag":{"key":"team","value":"x"}}`); code != http.StatusNoContent {
		t.Fatalf("seed tag status = %d", code)
	}
	path := "/v1.0/" + testProject + "/kms/" + id + "/tags"
	allow := kmsTagPolicy("kms:cmk:createTag", "g:ResourceTag/", "team", "x")
	if code, _ := doKMSTagRequest(t, e, allow, http.MethodPost, path, `{"tag":{"key":"env","value":"prod"}}`); code != http.StatusNoContent {
		t.Fatalf("matching createTag = %d", code)
	}
	deny := kmsTagPolicy("kms:cmk:createTag", "g:ResourceTag/", "team", "y")
	code, gate := doKMSTagRequest(t, e, deny, http.MethodPost, path, `{"tag":{"key":"blocked","value":"yes"}}`)
	if code != http.StatusForbidden {
		t.Fatalf("nonmatching createTag = %d", code)
	}
	if len(gate.Checked()) == 0 {
		t.Fatal("tag condition did not consult authorization")
	}

	batch := "/v1.0/" + testProject + "/kms/" + id + "/tags/action"
	batchAllow := `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["kms:cmk:createTags","kms:cmk:deleteTag"],"Resource":["*"],"Condition":{"StringEquals":{"g:ResourceTag/team":["x"]}}}]}`
	if code, _ := doKMSTagRequest(t, e, batchAllow, http.MethodPost, batch, `{"action":"create","tags":[{"key":"owner","value":"security"}]}`); code != http.StatusNoContent {
		t.Fatalf("matching createTags = %d", code)
	}
	if code, _ := doKMSTagRequest(t, e, batchAllow, http.MethodPost, batch, `{"action":"delete","tags":[{"key":"owner"}]}`); code != http.StatusNoContent {
		t.Fatalf("matching deleteTags = %d", code)
	}
}

func TestKMSClassicPolicyIgnoresTagConditions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.newKey(t, `{"key_alias":"classic-tag-key"}`)
	if code, _ := doKMSTagRequest(t, e, `{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["kms:cmk:createTag"],"Resource":["*"]}]}`, http.MethodPost,
		"/v1.0/"+testProject+"/kms/"+id+"/tags", `{"tag":{"key":"env","value":"prod"}}`); code != http.StatusNoContent {
		t.Fatalf("classic createTag = %d", code)
	}
}

func TestKMSLookupErrorDoesNotMutateAuthorization(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	lookup := e.svc.TagLookups()[authz.TagSource{Service: "kms", Type: "keyid"}]
	_, found, err := lookup(context.Background(), authz.URN{Service: "kms", Region: testRegion, Account: testAccount.ID, Type: "KeyId", Path: "bad", ProjectID: testProject})
	if err != nil || found {
		t.Fatalf("invalid lookup = found %v, err %v", found, err)
	}
}
