package kms

import (
	"context"
	"net/http"
	"testing"

	"github.com/victor-akande/weistack/internal/core/authz"
)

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
	if _, err := e.svc.Resolve(context.Background(), testRegion, id); err != nil {
		t.Fatalf("Resolve = %v", err)
	}
}

func TestResolveDefaultDoesNotCreateKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if _, err := e.svc.Resolve(context.Background(), testRegion, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.ResolveAlias(context.Background(), testRegion, "kms/default"); err == nil {
		t.Fatal("Resolve created a default key")
	}
}
