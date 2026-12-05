package csms

import (
	"context"
	"net/http"
	"testing"

	"github.com/victor-akande/weistack/internal/core/authz"
)

func TestSecretTagLookupFromURN(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	sec := tagCreateSecret(t, e, "lookup-secret", "lookup")
	if status, _ := e.call(t, http.MethodPost, "/v1/{project}/csms/"+sec.ID+"/tags", `{"tag":{"key":"env","value":"prod"}}`); status != http.StatusNoContent {
		t.Fatalf("create tag status = %d", status)
	}
	f := e.svc.TagLookups()[authz.TagSource{Service: "csms", Type: "secretname"}]
	tags, found, err := f(context.Background(), authz.URN{Service: "csms", Region: testRegion, Account: e.dir.Account().ID, Type: "secretName", Path: sec.Name, ProjectID: testProject})
	if err != nil || !found || len(tags) != 1 || tags[0] != (authz.Tag{Key: "env", Value: "prod"}) {
		t.Fatalf("lookup = %v, %v, %v", tags, found, err)
	}
}
