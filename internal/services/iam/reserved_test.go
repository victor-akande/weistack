package iam

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
)

// testAdmin is the administrator newEnvIAM's directory knows.
var testAdmin = identity.Credentials{AccessKey: "ADMINKEY000000000000", SecretKey: "s"}

// signed sends a request signed with c, or unsigned when c is empty.
func (e *env) signed(t *testing.T, c identity.Credentials, method, path, body string) (int, map[string]any) {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = "iam.myhuaweicloud.com"
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if c.AccessKey != "" {
		sigcheck.SignSDKHMAC(r, c.AccessKey, c.SecretKey, r.URL.Path, []byte(body), time.Now())
	}
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, r)
	var out map[string]any
	if w.Body.Len() > 0 {
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s %s: %v: %s", method, path, err, w.Body)
		}
	}
	return w.Code, out
}

func (e *env) signedWant(t *testing.T, c identity.Credentials, status int, method, path, body string) map[string]any {
	t.Helper()
	got, out := e.signed(t, c, method, path, body)
	if got != status {
		t.Fatalf("%s %s %s = %d %v, want %d", method, path, body, got, out, status)
	}
	return out
}

// iamOperator is a user with every IAM permission, classic (Security
// Administrator, through a group) and 5.0 (an identity policy allowing
// iam:*), who is not the WeiStack administrator.
func (e *env) iamOperator(t *testing.T) identity.Credentials {
	t.Helper()
	uid := obj(e.signedWant(t, testAdmin, http.StatusCreated, http.MethodPost, "/v5/users", `{"name":"operator"}`)["user"])["user_id"].(string)
	gid := obj(e.signedWant(t, testAdmin, http.StatusCreated, http.MethodPost, "/v3/groups", `{"group":{"name":"operators"}}`)["group"])["id"].(string)
	roles := list(e.signedWant(t, testAdmin, http.StatusOK, http.MethodGet, "/v3/roles?display_name=Security%20Administrator", "")["roles"])
	rid := obj(roles[0])["id"].(string)
	e.signedWant(t, testAdmin, http.StatusNoContent, http.MethodPut, "/v3/domains/"+testAccount.ID+"/groups/"+gid+"/roles/"+rid, "")
	e.signedWant(t, testAdmin, http.StatusNoContent, http.MethodPut, "/v3/groups/"+gid+"/users/"+uid, "")
	doc, _ := json.Marshal(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["iam:*"],"Resource":["*"]}]}`)
	pid := obj(e.signedWant(t, testAdmin, http.StatusCreated, http.MethodPost, "/v5/policies",
		`{"policy_name":"all-iam","policy_document":`+string(doc)+`}`)["policy"])["policy_id"].(string)
	e.signedWant(t, testAdmin, http.StatusOK, http.MethodPost, "/v5/policies/"+pid+"/attach-user", `{"user_id":"`+uid+`"}`)
	c := obj(e.signedWant(t, testAdmin, http.StatusCreated, http.MethodPost, "/v5/users/"+uid+"/access-keys", "")["access_key"])
	return identity.Credentials{AccessKey: c["access_key_id"].(string), SecretKey: c["secret_access_key"].(string)}
}

// reservedCreate is one way of creating a user or an agency named name,
// with the error it gives a refused name.
type reservedCreate struct {
	op, method, path string
	body             func(name string) string
	code             string
}

func reservedCreates() []reservedCreate {
	trust := `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["sts:agencies:assume"],"Principal":{"IAM":["iam::` + testAccount.ID + `:root"]}}]}`
	trustJSON, _ := json.Marshal(trust)
	return []reservedCreate{
		{"CreateUser", http.MethodPost, "/v3.0/OS-USER/users", func(n string) string {
			return `{"user":{"name":"` + n + `","domain_id":"` + testAccount.ID + `"}}`
		}, "1101"},
		{"KeystoneCreateUser", http.MethodPost, "/v3/users", func(n string) string {
			return `{"user":{"name":"` + n + `"}}`
		}, "1101"},
		{"CreateUserV5", http.MethodPost, "/v5/users", func(n string) string {
			return `{"name":"` + n + `"}`
		}, "PAP5.0257"},
		{"CreateAgency", http.MethodPost, "/v3.0/OS-AGENCY/agencies", func(n string) string {
			return `{"agency":{"name":"` + n + `","domain_id":"` + testAccount.ID + `","trust_domain_id":"` + testAccount.ID + `"}}`
		}, "IAM.0073"},
		{"CreateAgencyV5", http.MethodPost, "/v5/agencies", func(n string) string {
			return `{"agency_name":"` + n + `","trust_policy":` + string(trustJSON) + `}`
		}, "PAP5.0029"},
	}
}

func TestReservedNamesOnCreate(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{config.IAMAccept, config.IAMEnforce} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			e := newEnvIAM(t, mode)
			callers := map[string]identity.Credentials{"operator": e.iamOperator(t)}
			if mode == config.IAMAccept {
				callers["unsigned"] = identity.Credentials{}
			}
			for _, c := range reservedCreates() {
				for who, creds := range callers {
					for _, name := range []string{agentPrefix + "x", "WeiStack-Agent-x"} {
						got, out := e.signed(t, creds, c.method, c.path, c.body(name))
						if got != http.StatusBadRequest || out["error_code"] != c.code ||
							!strings.Contains(out["error_msg"].(string), "reserved for weistack agent create") {
							t.Errorf("%s by %s of %s = %d %v, want 400 %s", c.op, who, name, got, out, c.code)
						}
					}
					// A name holding the prefix later is anyone's.
					e.signedWant(t, creds, http.StatusCreated, c.method, c.path, c.body("my-"+agentPrefix+who+"-"+c.op))
				}
				e.signedWant(t, testAdmin, http.StatusCreated, c.method, c.path, c.body(agentPrefix+c.op))
			}
		})
	}
}

func TestReservedNamesOnRename(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{config.IAMAccept, config.IAMEnforce} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			e := newEnvIAM(t, mode)
			op := e.iamOperator(t)
			uid := obj(e.signedWant(t, op, http.StatusCreated, http.MethodPost, "/v3/users", `{"user":{"name":"bob"}}`)["user"])["id"].(string)
			renames := []struct {
				op, method, path string
				body             func(name string) string
				code             string
			}{
				{"UpdateUser", http.MethodPut, "/v3.0/OS-USER/users/" + uid, func(n string) string { return `{"user":{"name":"` + n + `"}}` }, "1101"},
				{"KeystoneUpdateUser", http.MethodPatch, "/v3/users/" + uid, func(n string) string { return `{"user":{"name":"` + n + `"}}` }, "1101"},
				{"UpdateUserV5", http.MethodPut, "/v5/users/" + uid, func(n string) string { return `{"new_user_name":"` + n + `"}` }, "PAP5.0257"},
			}
			for _, c := range renames {
				for _, name := range []string{agentPrefix + "bob", "WeiStack-Agent-bob"} {
					got, out := e.signed(t, op, c.method, c.path, c.body(name))
					if got != http.StatusBadRequest || out["error_code"] != c.code {
						t.Errorf("%s to %s = %d %v, want 400 %s", c.op, name, got, out, c.code)
					}
				}
				e.signedWant(t, op, http.StatusOK, c.method, c.path, c.body("my-"+agentPrefix+c.op))
			}
			// The administrator may rename to the prefix, and the agent so
			// named keeps its name when others change the rest of it.
			e.signedWant(t, testAdmin, http.StatusOK, http.MethodPatch, "/v3/users/"+uid, `{"user":{"name":"`+agentPrefix+`bob"}}`)
			e.signedWant(t, op, http.StatusOK, http.MethodPut, "/v3.0/OS-USER/users/"+uid,
				`{"user":{"name":"`+agentPrefix+`bob","description":"agent"}}`)
		})
	}
}
