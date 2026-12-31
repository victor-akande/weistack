package csms

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/cmk"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// tagCond is a 5.0 policy allowing actions when cond/key equals value,
// and the KMS actions secrets depend on without condition.
func tagCond(cond, key, value string, actions ...string) string {
	q := make([]string, len(actions))
	for i, a := range actions {
		q[i] = strconv.Quote(a)
	}
	return fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["kms:cmk:*"],"Resource":["*"]},`+
		`{"Effect":"Allow","Action":[%s],"Resource":["*"],"Condition":{"StringEquals":{"%s%s":[%q]}}}]}`,
		strings.Join(q, ","), cond, key, value)
}

// csmsTagDo sends a request under doc through a gate that has the
// services' tag lookups, so gate-named secrets meet g:ResourceTag.
func csmsTagDo(t *testing.T, e *env, lookups map[authz.TagSource]authz.TagLookup, doc, method, path, body string) (int, []byte, *authz.Gate) {
	t.Helper()
	r := chi.NewRouter()
	e.kms.Routes(r)
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, strings.ReplaceAll(path, "{project}", testProject), rd)
	req.Host = testHost
	req.Header.Set("Content-Type", "application/json")
	acct := e.dir.Account()
	if lookups == nil {
		lookups = e.kms.TagLookups()
	}
	gate := authz.NewGate(authz.GateOptions{
		Principal: identity.Principal{AccountID: acct.ID, UserID: "tag-user", UserName: "tag-user"},
		Account:   acct.ID, Provider: tagStaticGrants{doc: doc}, Sealer: e.vault, Log: e.svc.log,
		ResourceTags: lookups,
	})
	ctx := reqctx.With(req.Context(), &reqctx.Info{RequestID: "req-tag", Service: "kms", Region: testRegion})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req.WithContext(authz.WithGate(ctx, gate)))
	return w.Code, w.Body.Bytes(), gate
}

// taggedSecret makes a secret tagged team=x.
func taggedSecret(t *testing.T, e *env, name string) secretView {
	t.Helper()
	sec := tagCreateSecret(t, e, name, "tagged")
	if status, out := e.call(t, http.MethodPost, "/v1/{project}/csms/"+sec.ID+"/tags", `{"tag":{"key":"team","value":"x"}}`); status != http.StatusNoContent {
		t.Fatalf("tag %s = %d %s", name, status, out)
	}
	return sec
}

func (e *env) secretTags(t *testing.T, id string) map[string]string {
	t.Helper()
	status, out := e.call(t, http.MethodGet, "/v1/{project}/csms/"+id+"/tags", "")
	if status != http.StatusOK {
		t.Fatalf("tags of %s = %d %s", id, status, out)
	}
	got := map[string]string{}
	for _, tg := range decodeInto[listSecretTagsResponse](t, out).Tags {
		got[tg.Key] = tg.Value
	}
	return got
}

// Every csms:secret action in TagKeysCovered that names a secret meets a
// g:ResourceTag condition on it through its own route (#178).
func TestCSMSResourceTagConditionsOnEverySecretAction(t *testing.T) {
	t.Parallel()
	const n = "s"
	sp := "/v1/{project}/secrets/" + n
	schedule := fmt.Sprintf(`{"recovery_window_in_days":%d}`, minRecoveryDays)
	type row struct {
		action, method, path, body string
		setup                      func(e *env, t *testing.T)
	}
	rows := []row{
		{"csms:secret:get", http.MethodGet, sp, "", nil},
		{"csms:secret:update", http.MethodPut, sp, `{"description":"new"}`, nil},
		{"csms:secret:delete", http.MethodDelete, sp, "", nil},
		{"csms:secret:createVersion", http.MethodPost, sp + "/versions", `{"secret_string":"v2"}`, nil},
		{"csms:secret:listVersion", http.MethodGet, sp + "/versions", "", nil},
		{"csms:secret:getVersion", http.MethodGet, sp + "/versions/v1", "", nil},
		{"csms:secret:updateVersion", http.MethodPut, sp + "/versions/v1", `{}`, nil},
		{"csms:secret:getStage", http.MethodGet, sp + "/stages/SYSCURRENT", "", nil},
		{"csms:secret:updateStage", http.MethodPut, sp + "/stages/blue", `{"version_id":"v1"}`, nil},
		{"csms:secret:deleteStage", http.MethodDelete, sp + "/stages/blue", "", func(e *env, t *testing.T) {
			if status, out := e.call(t, http.MethodPut, sp+"/stages/blue", `{"version_id":"v1"}`); status != http.StatusOK {
				t.Fatalf("stage = %d %s", status, out)
			}
		}},
		{"csms:secret:scheduleDeletion", http.MethodPost, sp + "/scheduled-deleted-tasks/create", schedule, nil},
		{"csms:secret:restoreSecret", http.MethodPost, sp + "/scheduled-deleted-tasks/cancel", "", func(e *env, t *testing.T) {
			if status, out := e.call(t, http.MethodPost, sp+"/scheduled-deleted-tasks/create", schedule); status != http.StatusOK {
				t.Fatalf("schedule = %d %s", status, out)
			}
		}},
		{"csms:secret:listTags", http.MethodGet, "{id}/tags", "", nil},
		{"csms:secret:createTag", http.MethodPost, "{id}/tags", `{"tag":{"key":"env","value":"prod"}}`, nil},
		{"csms:secret:batchCreateOrDeleteTags", http.MethodPost, "{id}/tags/action", `{"action":"create","tags":[{"key":"env","value":"prod"}]}`, nil},
		{"csms:secret:deleteTag", http.MethodDelete, "{id}/tags/team", "", nil},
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
				sec := taggedSecret(t, e, n)
				if r.setup != nil {
					r.setup(e, t)
				}
				path := r.path
				if strings.HasPrefix(path, "{id}") {
					path = "/v1/{project}/csms/" + sec.ID + strings.TrimPrefix(path, "{id}")
				}
				code, out, gate := csmsTagDo(t, e, nil, tagCond("g:ResourceTag/", "team", c.value, r.action), r.method, path, r.body)
				if c.ok && (code == http.StatusForbidden || code >= 500) || !c.ok && code != http.StatusForbidden {
					t.Errorf("team=%s: %s %s = %d %s", c.value, r.method, r.path, code, out)
				}
				if len(gate.Checked()) == 0 {
					t.Errorf("team=%s: no authorization check recorded", c.value)
				}
			}
		})
	}
	for _, a := range TagKeysCovered {
		if a != "csms:secret:create" && !seen[a] {
			t.Errorf("%s is in TagKeysCovered but has no row here", a)
		}
	}
}

// csms:secret:create meets g:RequestTag: CreateSecret carries no tags, so
// a tag-conditioned Allow refuses it; UploadSecretBlob's tags are its
// request tags, and a refused restore creates nothing.
func TestCSMSCreateRequestTags(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if code, out, _ := csmsTagDo(t, e, nil, tagCond("g:RequestTag/", "team", "x", "csms:secret:create"), http.MethodPost,
		"/v1/{project}/secrets", `{"name":"plain","secret_string":"v"}`); code != http.StatusForbidden {
		t.Errorf("CreateSecret under a RequestTag Allow = %d %s, want 403", code, out)
	}
	taggedSecret(t, e, "blob")
	status, raw := e.call(t, http.MethodPost, "/v1/{project}/secrets/blob/backup", "")
	if status != http.StatusOK {
		t.Fatalf("backup = %d %s", status, raw)
	}
	blob := decodeInto[downloadSecretBlobResponse](t, raw).SecretBlob
	if status, out := e.call(t, http.MethodDelete, "/v1/{project}/secrets/blob", ""); status != http.StatusNoContent {
		t.Fatalf("delete = %d %s", status, out)
	}
	upload := `{"secret_blob":"` + blob + `"}`
	code, out, _ := csmsTagDo(t, e, nil, tagCond("g:RequestTag/", "team", "y", "csms:secret:create"), http.MethodPost, "/v1/{project}/secrets/restore", upload)
	if code != http.StatusForbidden {
		t.Fatalf("restore with team=x under team=y = %d %s", code, out)
	}
	if status, _ := e.call(t, http.MethodGet, "/v1/{project}/secrets/blob", ""); status != http.StatusNotFound {
		t.Fatalf("refused restore left a secret: %d", status)
	}
	if code, out, _ := csmsTagDo(t, e, nil, tagCond("g:RequestTag/", "team", "x", "csms:secret:create"), http.MethodPost, "/v1/{project}/secrets/restore", upload); code != http.StatusOK {
		t.Fatalf("restore with team=x under team=x = %d %s", code, out)
	}
}

// R3-2: a tag write that overwrites a stored value presents both values;
// a batch delete presents the stored value, not the body's decoy.
func TestCSMSTagWritesPresentStoredValues(t *testing.T) {
	t.Parallel()
	denyX := func(action string) string {
		return `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["` + action + `"],"Resource":["*"]},` +
			`{"Effect":"Deny","Action":["` + action + `"],"Resource":["*"],"Condition":{"StringEquals":{"g:RequestTag/team":["x"]}}}]}`
	}
	for _, c := range []struct{ name, action, op, body string }{
		{"overwrite", "csms:secret:createTag", "/tags", `{"tag":{"key":"team","value":"other"}}`},
		{"batch overwrite", "csms:secret:batchCreateOrDeleteTags", "/tags/action", `{"action":"create","tags":[{"key":"team","value":"other"}]}`},
		{"batch delete with decoy", "csms:secret:batchCreateOrDeleteTags", "/tags/action", `{"action":"delete","tags":[{"key":"team","value":"decoy"}]}`},
	} {
		e := newEnv(t)
		sec := taggedSecret(t, e, "s")
		code, out, _ := csmsTagDo(t, e, nil, denyX(c.action), http.MethodPost, "/v1/{project}/csms/"+sec.ID+c.op, c.body)
		if code != http.StatusForbidden {
			t.Errorf("%s = %d %s, want 403", c.name, code, out)
		}
		if got := e.secretTags(t, sec.ID); len(got) != 1 || got["team"] != "x" {
			t.Errorf("%s: tags after refusal = %v", c.name, got)
		}
	}
}

// A lookup error refuses with 500; it never reads as untagged.
func TestCSMSLookupErrorRefuses(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	taggedSecret(t, e, "s")
	lookups := e.kms.TagLookups()
	for src := range lookups {
		if src.Service == "csms" {
			lookups[src] = func(context.Context, authz.URN) ([]authz.Tag, bool, error) {
				return nil, false, errors.New("store down")
			}
		}
	}
	if code, out, _ := csmsTagDo(t, e, lookups, tagCond("g:ResourceTag/", "team", "x", "csms:secret:get"), http.MethodGet, "/v1/{project}/secrets/s", ""); code != http.StatusInternalServerError {
		t.Errorf("lookup error = %d %s, want 500", code, out)
	}
}

// C-1 (#178): CreateSecret checks kms:cmk:createDataKey on the resolved
// key before making a data key, so a refusal creates neither the secret
// nor CSMS's default key.
func TestCSMSRefusedCreateMakesNoDefaultKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	doc := `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["csms:secret:create"],"Resource":["*"]}]}`
	code, out, _ := csmsTagDo(t, e, nil, doc, http.MethodPost, "/v1/{project}/secrets", `{"name":"refused","secret_string":"v"}`)
	if code != http.StatusForbidden {
		t.Fatalf("create without kms:cmk:createDataKey = %d %s", code, out)
	}
	if _, err := e.kms.ResolveAlias(t.Context(), testRegion, "csms/default"); !errors.Is(err, cmk.ErrNotFound) {
		t.Errorf("refused create made the default key: %v", err)
	}
	if status, _ := e.call(t, http.MethodGet, "/v1/{project}/secrets/refused", ""); status != http.StatusNotFound {
		t.Errorf("refused create left a secret: %d", status)
	}
}

// Pointing a secret at a KMS key needs the permission to seal with that key,
// as creating a secret with it does; an update that keeps the key needs none.
func TestUpdateSecretChecksTheNewKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	const path = "/v1/{project}/secrets/s"
	first := tagCreateSecret(t, e, "s", "value").KMSKeyID
	newKey := func(alias string) string {
		status, out := e.call(t, http.MethodPost, "/v1.0/{project}/kms/create-key", `{"key_alias":"`+alias+`"}`)
		if status != http.StatusOK {
			t.Fatalf("create-key = %d %s", status, out)
		}
		return decodeInto[struct {
			KeyInfo struct {
				KeyID string `json:"key_id"`
			} `json:"key_info"`
		}](t, out).KeyInfo.KeyID
	}
	a, b := newKey("a"), newKey("b")
	statement := func(effect, action, resource string) string {
		return `{"Effect":"` + effect + `","Action":["` + action + `"],"Resource":["` + resource + `"]}`
	}
	urn := func(key string) string { return "kms:" + testRegion + ":" + e.dir.Account().ID + ":KeyId:" + key }
	const seal = "kms:cmk:createDataKey"
	expect := func(doc, body string, want int, key string) {
		t.Helper()
		status, out, _ := csmsTagDo(t, e, nil, doc, http.MethodPut, path, body)
		if status != want {
			t.Errorf("update %s = %d %s, want %d", body, status, out, want)
		}
		_, out = e.call(t, http.MethodGet, path, "")
		if got := decodeInto[secretResponse](t, out).Secret.KMSKeyID; got != key {
			t.Errorf("after update %s: key %s, want %s", body, got, key)
		}
	}
	stored := first
	for _, doc := range []string{statement("Allow", seal, urn(a)), statement("Allow", seal, "*") + "," + statement("Deny", seal, urn(b))} {
		doc = `{"Version":"5.0","Statement":[` + statement("Allow", "csms:secret:update", "*") + "," + doc + `]}`
		expect(doc, `{"kms_key_id":"`+b+`","description":"d"}`, http.StatusForbidden, stored)
		stored = a
		expect(doc, `{"kms_key_id":"`+a+`"}`, http.StatusOK, stored)
	}
	only := `{"Version":"5.0","Statement":[` + statement("Allow", "csms:secret:update", "*") + `]}`
	expect(only, `{"description":"d2"}`, http.StatusOK, stored)
	// Sending the key that the secret has changes nothing, so it needs no
	// permission; it still has to be a key that can be used.
	expect(only, `{"kms_key_id":"`+stored+`","description":"d3"}`, http.StatusOK, stored)
	if status, out := e.call(t, http.MethodPost, "/v1.0/{project}/kms/disable-key", `{"key_id":"`+stored+`"}`); status != http.StatusOK {
		t.Fatalf("disable-key = %d %s", status, out)
	}
	expect(only, `{"kms_key_id":"`+stored+`"}`, http.StatusBadRequest, stored)
}
