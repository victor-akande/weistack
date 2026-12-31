package csms

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

type onReadBody struct {
	hook func()
	done bool
	r    io.Reader
}

func (b *onReadBody) Read(p []byte) (int, error) {
	if !b.done {
		b.done = true
		if b.hook != nil {
			b.hook()
		}
	}
	return b.r.Read(p)
}

type hookApprover struct {
	hook func()
	done bool
}

func (a *hookApprover) Allow(_ context.Context, _ ...approval.Check) (string, error) {
	if !a.done {
		a.done = true
		if a.hook != nil {
			a.hook()
		}
	}
	return "", nil
}

func createTestKMSKey(t *testing.T, e *env, alias string) string {
	t.Helper()
	status, out := e.call(t, http.MethodPost, "/v1.0/{project}/kms/create-key", `{"key_alias":"`+alias+`"}`)
	if status != http.StatusOK {
		t.Fatalf("create-key %s = %d %s", alias, status, out)
	}
	var resp struct {
		KeyInfo struct {
			KeyID string `json:"key_id"`
		} `json:"key_info"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("decode create-key: %v (%s)", err, out)
	}
	return resp.KeyInfo.KeyID
}

// TestCreateSecretVersionRechecksSwitchedKMSKey verifies that a kms:cmk:createDataKey
// check performed on a secret's key does not authorize sealing a new version with a
// different key if the secret's kms_key_id changes before the data key is created.
func TestCreateSecretVersionRechecksSwitchedKMSKey(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		duringApr bool
	}{
		{name: "switch_during_body_read", duringApr: false},
		{name: "switch_during_checkall", duringApr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			k1 := createTestKMSKey(t, e, "k1")
			k2 := createTestKMSKey(t, e, "k2")

			status, out := e.call(t, http.MethodPost, "/v1/{project}/secrets",
				fmt.Sprintf(`{"name":"s1","secret_string":"v1","kms_key_id":%q}`, k1))
			if status != http.StatusOK {
				t.Fatalf("create secret = %d %s", status, out)
			}

			acct := e.dir.Account()
			k1URN := fmt.Sprintf("kms:%s:%s:KeyId:%s", testRegion, acct.ID, k1)
			doc := fmt.Sprintf(`{"Version":"5.0","Statement":[`+
				`{"Effect":"Allow","Action":["csms:*:*"],"Resource":["*"]},`+
				`{"Effect":"Allow","Action":["kms:cmk:createDataKey"],"Resource":[%q]}]}`, k1URN)

			switchKey := func() {
				st, resp := e.call(t, http.MethodPut, "/v1/{project}/secrets/s1",
					fmt.Sprintf(`{"kms_key_id":%q}`, k2))
				if st != http.StatusOK {
					t.Errorf("update secret key = %d %s", st, resp)
				}
			}

			r := chi.NewRouter()
			e.kms.Routes(r)

			var body io.Reader = strings.NewReader(`{"secret_string":"v2"}`)
			var ap authz.Approver
			if tc.duringApr {
				ap = &hookApprover{hook: switchKey}
			} else {
				body = &onReadBody{hook: switchKey, r: body}
			}

			req := httptest.NewRequest(http.MethodPost, "/v1/"+testProject+"/secrets/s1/versions", body)
			req.Host = testHost
			req.Header.Set("Content-Type", "application/json")
			gate := authz.NewGate(authz.GateOptions{
				Principal:    identity.Principal{AccountID: acct.ID, UserID: "u1", UserName: "u1"},
				Account:      acct.ID,
				Provider:     tagStaticGrants{doc: doc},
				Approver:     ap,
				Sealer:       e.vault,
				Log:          e.svc.log,
				ResourceTags: e.kms.TagLookups(),
			})
			ctx := reqctx.With(req.Context(), &reqctx.Info{RequestID: "req-p1", Service: "kms", Region: testRegion})
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req.WithContext(authz.WithGate(ctx, gate)))

			if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "CSMS.0302") {
				t.Fatalf("create version after key switch = %d %s, want 403 CSMS.0302", w.Code, w.Body.String())
			}
		})
	}
}

// TestCSMSValidationBeforeKMSCheck verifies that without approval rules a
// caller with CSMS permission but without kms:cmk:createDataKey receives the
// same validation and not-implemented errors as before KMS checks were folded
// into CheckAll, while a caller without CSMS permission is still refused first.
func TestCSMSValidationBeforeKMSCheck(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k1 := createTestKMSKey(t, e, "k1")
	if status, out := e.call(t, http.MethodPost, "/v1/{project}/secrets",
		fmt.Sprintf(`{"name":"existing","secret_string":"v1","kms_key_id":%q}`, k1)); status != http.StatusOK {
		t.Fatalf("seed secret = %d %s", status, out)
	}

	csmsOnlyPolicy := `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["csms:*:*"],"Resource":["*"]}]}`
	noWritePolicy := `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["csms:secret:list"],"Resource":["*"]}]}`

	type row struct {
		name       string
		policy     string
		method     string
		path       string
		body       string
		wantStatus int
		wantCode   string
	}
	rows := []row{
		// CreateSecret with CSMS permission and no KMS permission: validation errors precede KMS refusal.
		{"create_no_value", csmsOnlyPolicy, http.MethodPost, "/v1/{project}/secrets",
			fmt.Sprintf(`{"name":"s-noval","kms_key_id":%q}`, k1), http.StatusBadRequest, "CSMS.0002"},
		{"create_secret_type_rds", csmsOnlyPolicy, http.MethodPost, "/v1/{project}/secrets",
			fmt.Sprintf(`{"name":"s-rds","secret_string":"x","secret_type":"RDS","kms_key_id":%q}`, k1), http.StatusNotImplemented, "WeiStack.0501"},
		{"create_secret_type_unknown", csmsOnlyPolicy, http.MethodPost, "/v1/{project}/secrets",
			fmt.Sprintf(`{"name":"s-unk","secret_string":"x","secret_type":"OTHER","kms_key_id":%q}`, k1), http.StatusBadRequest, "CSMS.0002"},
		{"create_auto_rotation", csmsOnlyPolicy, http.MethodPost, "/v1/{project}/secrets",
			fmt.Sprintf(`{"name":"s-rot","secret_string":"x","auto_rotation":true,"kms_key_id":%q}`, k1), http.StatusNotImplemented, "WeiStack.0501"},
		{"create_bad_ep", csmsOnlyPolicy, http.MethodPost, "/v1/{project}/secrets",
			fmt.Sprintf(`{"name":"s-ep","secret_string":"x","enterprise_project_id":"not-a-uuid","kms_key_id":%q}`, k1), http.StatusBadRequest, "CSMS.0002"},
		{"create_valid_denied_kms", csmsOnlyPolicy, http.MethodPost, "/v1/{project}/secrets",
			fmt.Sprintf(`{"name":"s-ok","secret_string":"x","kms_key_id":%q}`, k1), http.StatusForbidden, "CSMS.0302"},
		// CreateSecret without CSMS permission: CSMS refusal still precedes body validation (except malformed JSON).
		{"create_no_csms_perm_invalid_fields", noWritePolicy, http.MethodPost, "/v1/{project}/secrets",
			fmt.Sprintf(`{"name":"s-noperm","kms_key_id":%q}`, k1), http.StatusForbidden, "CSMS.0302"},
		{"create_no_csms_perm_bad_json", noWritePolicy, http.MethodPost, "/v1/{project}/secrets",
			`{`, http.StatusBadRequest, "CSMS.0004"},

		// CreateSecretVersion with CSMS permission and no KMS permission: validation errors precede KMS refusal.
		{"version_empty_object", csmsOnlyPolicy, http.MethodPost, "/v1/{project}/secrets/existing/versions",
			`{}`, http.StatusBadRequest, "CSMS.0002"},
		{"version_empty_stages", csmsOnlyPolicy, http.MethodPost, "/v1/{project}/secrets/existing/versions",
			`{"secret_string":"v2","version_stages":[]}`, http.StatusBadRequest, "CSMS.0002"},
		{"version_negative_expire", csmsOnlyPolicy, http.MethodPost, "/v1/{project}/secrets/existing/versions",
			`{"secret_string":"v2","expire_time":-1}`, http.StatusBadRequest, "CSMS.0002"},
		{"version_malformed_json", csmsOnlyPolicy, http.MethodPost, "/v1/{project}/secrets/existing/versions",
			`{`, http.StatusBadRequest, "CSMS.0004"},
		{"version_valid_denied_kms", csmsOnlyPolicy, http.MethodPost, "/v1/{project}/secrets/existing/versions",
			`{"secret_string":"v2"}`, http.StatusForbidden, "CSMS.0302"},
		// CreateSecretVersion without CSMS permission: CSMS refusal precedes JSON decode and validation.
		{"version_no_csms_perm_bad_json", noWritePolicy, http.MethodPost, "/v1/{project}/secrets/existing/versions",
			`{`, http.StatusForbidden, "CSMS.0302"},
		{"version_no_csms_perm_empty_object", noWritePolicy, http.MethodPost, "/v1/{project}/secrets/existing/versions",
			`{}`, http.StatusForbidden, "CSMS.0302"},
	}

	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			status, out, _ := csmsTagDo(t, e, nil, tc.policy, tc.method, tc.path, tc.body)
			if status != tc.wantStatus || !strings.Contains(string(out), tc.wantCode) {
				t.Fatalf("%s %s = %d %s, want %d %s", tc.method, tc.path, status, out, tc.wantStatus, tc.wantCode)
			}
		})
	}
}
