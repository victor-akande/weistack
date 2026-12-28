package app

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/services/ecs"
)

// What the audit log hides in the body of one operation only, a person who
// is asked to approve it does not see either.
func TestSecretsOfOneOperationAreNotShown(t *testing.T) {
	t.Parallel()
	const secret = "what-nobody-may-see"
	e := newApprovalEnv(t, `{"id":"all","actions":["kps:SSHKeyPair:unbind","smn:topic:subscribe","kms:cmk:sign"]}`)
	vpc, subnet := e.network(t)
	server := e.server(t, vpc, subnet)
	e.must(t, http.StatusOK, http.MethodPost, "/kms/v3/"+approvalProject+"/keypairs", `{"keypair":{"name":"web","scope":"domain"}}`)
	e.setKey(t, server, "web")
	topic := jsonField(t, e.must(t, http.StatusCreated, http.MethodPost, "/smn/v2/"+approvalProject+"/notifications/topics", `{"name":"alerts"}`), "topic_urn")
	key := jsonField(t, e.must(t, http.StatusOK, http.MethodPost, "/kms/v1.0/"+approvalProject+"/kms/create-key",
		`{"key_alias":"sign","key_spec":"RSA_2048","key_usage":"SIGN_VERIFY"}`), "key_info", "key_id")

	for name, c := range map[string]struct{ path, body string }{
		"the password of a server": {"/kms/v3/" + approvalProject + "/keypairs/disassociate", `{"server":{"id":"` + server + `","auth":{"type":"password","key":"` + secret + `"}}}`},
		"the headers of a subscription": {"/smn/v2/" + approvalProject + "/notifications/topics/" + topic + "/subscriptions",
			`{"protocol":"https","endpoint":"https://example.com/x","extension":{"header":{"x-smn-key":"` + secret + `"}}}`},
		"a message to sign": {"/kms/v1.0/" + approvalProject + "/kms/sign", `{"key_id":"` + key + `","signing_algorithm":"RSASSA_PSS_SHA_256","message":"` + secret + `"}`},
	} {
		sum := fmt.Sprintf("%x", sha256.Sum256([]byte(c.body)))
		id := waitsAs(e.refused(t, approval.CodeNeeded, http.MethodPost, c.path, c.body))
		for _, path := range []string{"/_weistack/approvals", "/_weistack/approvals/" + id + "/details"} {
			if out := e.must(t, http.StatusOK, http.MethodGet, path, ""); strings.Contains(out, secret) || strings.Contains(out, sum) || !strings.Contains(out, id) {
				t.Errorf("%s: %s: %s", name, path, out)
			}
		}
	}
}

// setKey puts a key pair on a server at once.
func (e approvalEnv) setKey(t *testing.T, server, name string) {
	t.Helper()
	if err := hostedAs[*ecs.Service](t, e).SetKeyName(t.Context(), "ap-southeast-1", approvalProject, server, name); err != nil {
		t.Fatal(err)
	}
}
