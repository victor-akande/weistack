package kms

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/cmk"
	"github.com/victor-akande/weistack/internal/core/policy"
)

// tagCond is a 5.0 policy allowing actions when cond/key equals value.
func tagCond(cond, key, value string, actions ...string) string {
	q := make([]string, len(actions))
	for i, a := range actions {
		q[i] = strconv.Quote(a)
	}
	return fmt.Sprintf(`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":[%s],"Resource":["*"],"Condition":{"StringEquals":{"%s%s":[%q]}}}]}`,
		strings.Join(q, ","), cond, key, value)
}

// tagged makes a key of spec tagged team=x and returns its ID.
func (e *env) tagged(t *testing.T, alias, spec string) string {
	t.Helper()
	body := `{"key_alias":"` + alias + `"`
	switch spec {
	case "EC_P256":
		body += `,"key_spec":"EC_P256","key_usage":"SIGN_VERIFY"`
	case "HMAC_256":
		body += `,"key_spec":"HMAC_256","key_usage":"GENERATE_VERIFY_MAC"`
	}
	id := e.newKey(t, body+`}`)
	if code, out := e.call(t, http.MethodPost, id+"/tags", `{"tag":{"key":"team","value":"x"}}`); code != http.StatusNoContent {
		t.Fatalf("tag %s = %d %v", id, code, out)
	}
	return id
}

// Every kms:cmk action in TagKeysCovered that names a key meets a
// g:ResourceTag condition on that key through its own route (#178): a
// matching Allow lets it past authorization, a non-matching one is 403.
func TestKMSResourceTagConditionsOnEveryKeyAction(t *testing.T) {
	t.Parallel()
	msg := b64([]byte("fdsa"))
	type row struct {
		action, method, op, spec string
		body                     func(e *env, t *testing.T, id string) string
	}
	keyOnly := func(_ *env, _ *testing.T, id string) string { return ref(id) }
	rows := []row{
		{"kms:cmk:get", http.MethodPost, "describe-key", "", keyOnly},
		{"kms:cmk:enable", http.MethodPost, "enable-key", "", keyOnly},
		{"kms:cmk:disable", http.MethodPost, "disable-key", "", keyOnly},
		{"kms:cmk:createDataKey", http.MethodPost, "create-datakey", "", keyOnly},
		{"kms:cmk:createDataKeyWithoutPlaintext", http.MethodPost, "create-datakey-without-plaintext", "", keyOnly},
		{"kms:cmk:encryptDataKey", http.MethodPost, "encrypt-datakey", "", func(_ *env, _ *testing.T, id string) string {
			return `{"key_id":"` + id + `","plain_text":"` + strings.Repeat("00", 64) + `","datakey_plain_length":"32"}`
		}},
		{"kms:cmk:decryptDataKey", http.MethodPost, "decrypt-datakey", "", func(e *env, t *testing.T, id string) string {
			ct := e.ok(t, "create-datakey", ref(id))["cipher_text"].(string)
			return `{"key_id":"` + id + `","cipher_text":"` + ct + `","datakey_cipher_length":"32"}`
		}},
		{"kms:cmk:encryptData", http.MethodPost, "encrypt-data", "", func(_ *env, _ *testing.T, id string) string {
			return `{"key_id":"` + id + `","plain_text":"hello"}`
		}},
		{"kms:cmk:decryptData", http.MethodPost, "decrypt-data", "", func(e *env, t *testing.T, id string) string {
			ct := e.ok(t, "encrypt-data", `{"key_id":"`+id+`","plain_text":"hello"}`)["cipher_text"].(string)
			return `{"cipher_text":"` + ct + `"}`
		}},
		{"kms:cmk:sign", http.MethodPost, "sign", "EC_P256", func(_ *env, _ *testing.T, id string) string {
			return `{"key_id":"` + id + `","signing_algorithm":"ECDSA_SHA_256","message":"` + msg + `"}`
		}},
		{"kms:cmk:verify", http.MethodPost, "verify", "EC_P256", func(e *env, t *testing.T, id string) string {
			body := `{"key_id":"` + id + `","signing_algorithm":"ECDSA_SHA_256","message_type":"RAW","message":"` + msg + `"`
			sig := e.ok(t, "sign", body+`}`)["signature"].(string)
			return body + `,"signature":"` + sig + `"}`
		}},
		{"kms:cmk:getPublicKey", http.MethodPost, "get-publickey", "EC_P256", keyOnly},
		{"kms:cmk:generateMac", http.MethodPost, "generate-mac", "HMAC_256", func(_ *env, _ *testing.T, id string) string {
			return `{"key_id":"` + id + `","mac_algorithm":"HMAC_SHA_256","message":"` + msg + `"}`
		}},
		{"kms:cmk:verifyMac", http.MethodPost, "verify-mac", "HMAC_256", func(e *env, t *testing.T, id string) string {
			body := `{"key_id":"` + id + `","mac_algorithm":"HMAC_SHA_256","message":"` + msg + `"`
			mac := e.ok(t, "generate-mac", body+`}`)["mac"].(string)
			return body + `,"mac":"` + mac + `"}`
		}},
		{"kms:cmk:scheduleKeyDeletion", http.MethodPost, "schedule-key-deletion", "", func(_ *env, _ *testing.T, id string) string {
			return fmt.Sprintf(`{"key_id":%q,"pending_days":%q}`, id, strconv.Itoa(minPendingDays))
		}},
		{"kms:cmk:cancelKeyDeletion", http.MethodPost, "cancel-key-deletion", "", func(e *env, t *testing.T, id string) string {
			e.ok(t, "schedule-key-deletion", fmt.Sprintf(`{"key_id":%q,"pending_days":%q}`, id, strconv.Itoa(minPendingDays)))
			return ref(id)
		}},
		{"kms:cmk:updateKeyAlias", http.MethodPost, "update-key-alias", "", func(_ *env, _ *testing.T, id string) string {
			return `{"key_id":"` + id + `","key_alias":"renamed"}`
		}},
		{"kms:cmk:updateKeyDescription", http.MethodPost, "update-key-description", "", func(_ *env, _ *testing.T, id string) string {
			return `{"key_id":"` + id + `","key_description":"new"}`
		}},
		{"kms:cmk:createGrant", http.MethodPost, "create-grant", "", func(_ *env, _ *testing.T, id string) string {
			return `{"key_id":"` + id + `","grantee_principal":"ureader","operations":["encrypt-data"]}`
		}},
		{"kms:cmk:listGrants", http.MethodPost, "list-grants", "", keyOnly},
		{"kms:cmk:revokeGrant", http.MethodPost, "revoke-grant", "", func(e *env, t *testing.T, id string) string {
			gid := e.ok(t, "create-grant", `{"key_id":"`+id+`","grantee_principal":"ureader","operations":["encrypt-data"]}`)["grant_id"].(string)
			return `{"key_id":"` + id + `","grant_id":"` + gid + `"}`
		}},
		{"kms:cmk:retireGrant", http.MethodPost, "retire-grant", "", func(e *env, t *testing.T, id string) string {
			gid := e.ok(t, "create-grant", `{"key_id":"`+id+`","grantee_principal":"ureader","operations":["encrypt-data"],"retiring_principal":"ureader"}`)["grant_id"].(string)
			return `{"key_id":"` + id + `","grant_id":"` + gid + `"}`
		}},
		{"kms:cmk:enableRotation", http.MethodPost, "enable-key-rotation", "", keyOnly},
		{"kms:cmk:updateRotation", http.MethodPost, "update-key-rotation-interval", "", func(e *env, t *testing.T, id string) string {
			e.ok(t, "enable-key-rotation", ref(id))
			return `{"key_id":"` + id + `","rotation_interval":365}`
		}},
		{"kms:cmk:disableRotation", http.MethodPost, "disable-key-rotation", "", func(e *env, t *testing.T, id string) string {
			e.ok(t, "enable-key-rotation", ref(id))
			return ref(id)
		}},
		{"kms:cmk:getRotation", http.MethodPost, "get-key-rotation-status", "", keyOnly},
		{"kms:cmk:getTags", http.MethodGet, "{id}/tags", "", func(*env, *testing.T, string) string { return "" }},
		{"kms:cmk:createTag", http.MethodPost, "{id}/tags", "", func(*env, *testing.T, string) string {
			return `{"tag":{"key":"env","value":"prod"}}`
		}},
		{"kms:cmk:createTags", http.MethodPost, "{id}/tags/action", "", func(*env, *testing.T, string) string {
			return `{"action":"create","tags":[{"key":"env","value":"prod"}]}`
		}},
		{"kms:cmk:deleteTag", http.MethodDelete, "{id}/tags/team", "", func(*env, *testing.T, string) string { return "" }},
	}
	seen := map[string]bool{}
	for _, r := range rows {
		seen[r.action] = true
		t.Run(r.action, func(t *testing.T) {
			t.Parallel()
			for _, c := range []struct {
				value string
				want  func(int) bool
			}{
				{"x", func(code int) bool { return code != http.StatusForbidden && code < 500 }},
				{"y", func(code int) bool { return code == http.StatusForbidden }},
			} {
				e := newEnv(t)
				id := e.tagged(t, "k", r.spec)
				body := r.body(e, t, id)
				path := "/v1.0/" + testProject + "/kms/" + strings.ReplaceAll(r.op, "{id}", id)
				code, gate := doKMSTagRequest(t, e, tagCond("g:ResourceTag/", "team", c.value, r.action), r.method, path, body)
				if !c.want(code) {
					t.Errorf("team=%s: %s %s = %d", c.value, r.method, r.op, code)
				}
				if len(gate.Checked()) == 0 {
					t.Errorf("team=%s: no authorization check recorded", c.value)
				}
			}
		})
	}
	for _, a := range TagKeysCovered {
		if strings.HasPrefix(a, "kms:cmk:") && a != "kms:cmk:create" && !seen[a] {
			t.Errorf("%s is in TagKeysCovered but has no row here", a)
		}
	}
}

// CreateKey takes no tags, so a g:RequestTag or g:TagKeys condition on
// kms:cmk:create never holds: a tag-conditioned Allow refuses (#178).
func TestKMSCreateKeyHasNoRequestTags(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	path := "/v1.0/" + testProject + "/kms/create-key"
	if code, _ := doKMSTagRequest(t, e, tagCond("g:RequestTag/", "team", "x", "kms:cmk:create"), http.MethodPost, path, `{"key_alias":"a"}`); code != http.StatusForbidden {
		t.Errorf("RequestTag-conditioned create = %d, want 403", code)
	}
	plain := `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["kms:cmk:create"],"Resource":["*"]}]}`
	if code, _ := doKMSTagRequest(t, e, plain, http.MethodPost, path, `{"key_alias":"b"}`); code != http.StatusOK {
		t.Errorf("plain create = %d, want 200", code)
	}
}

// R3-2: a tag write that overwrites a stored value presents both values,
// so a Deny on either refuses it; the tag is left as it was.
func TestKMSTagOverwritePresentsBothValues(t *testing.T) {
	t.Parallel()
	denyOld := func(action string) string {
		return `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["` + action + `"],"Resource":["*"]},` +
			`{"Effect":"Deny","Action":["` + action + `"],"Resource":["*"],"Condition":{"StringEquals":{"g:RequestTag/team":["x"]}}}]}`
	}
	for _, c := range []struct{ action, op, body string }{
		{"kms:cmk:createTag", "/tags", `{"tag":{"key":"team","value":"other"}}`},
		{"kms:cmk:createTags", "/tags/action", `{"action":"create","tags":[{"key":"team","value":"other"}]}`},
	} {
		e := newEnv(t)
		id := e.tagged(t, "k", "")
		code, _ := doKMSTagRequest(t, e, denyOld(c.action), http.MethodPost, "/v1.0/"+testProject+"/kms/"+id+c.op, c.body)
		if code != http.StatusForbidden {
			t.Errorf("%s overwriting team=x: %d, want 403", c.action, code)
		}
		if got := e.keyTags(t, id); got["team"] != "x" {
			t.Errorf("%s: tags after refusal = %v", c.action, got)
		}
	}
}

// kms:cmk:deleteTag supplies g:TagKeys: a Deny on the key being deleted
// refuses both delete routes, and the tag stays.
func TestKMSTagDeleteMeetsTagKeys(t *testing.T) {
	t.Parallel()
	doc := `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["kms:cmk:deleteTag"],"Resource":["*"]},` +
		`{"Effect":"Deny","Action":["kms:cmk:deleteTag"],"Resource":["*"],"Condition":{"ForAnyValue:StringEquals":{"g:TagKeys":["team"]}}}]}`
	for _, c := range []struct{ method, op, body string }{
		{http.MethodDelete, "/tags/team", ""},
		{http.MethodPost, "/tags/action", `{"action":"delete","tags":[{"key":"team","value":"decoy"}]}`},
	} {
		e := newEnv(t)
		id := e.tagged(t, "k", "")
		code, _ := doKMSTagRequest(t, e, doc, c.method, "/v1.0/"+testProject+"/kms/"+id+c.op, c.body)
		if code != http.StatusForbidden || e.keyTags(t, id)["team"] != "x" {
			t.Errorf("%s %s = %d, tags %v", c.method, c.op, code, e.keyTags(t, id))
		}
	}
}

// A refused tag write stores nothing; an allowed one stores exactly the
// tags it was authorized for.
func TestKMSStoredTagsAreTheAuthorizedOnes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.tagged(t, "k", "")
	path := "/v1.0/" + testProject + "/kms/" + id + "/tags/action"
	deny := tagCond("g:RequestTag/", "env", "dev", "kms:cmk:createTags")
	if code, _ := doKMSTagRequest(t, e, deny, http.MethodPost, path, `{"action":"create","tags":[{"key":"env","value":"prod"}]}`); code != http.StatusForbidden {
		t.Fatalf("env=prod under an env=dev Allow = %d", code)
	}
	if code, _ := doKMSTagRequest(t, e, deny, http.MethodPost, path, `{"action":"create","tags":[{"key":"env","value":"dev"}]}`); code != http.StatusNoContent {
		t.Fatalf("env=dev = %d", code)
	}
	if got := e.keyTags(t, id); len(got) != 2 || got["env"] != "dev" || got["team"] != "x" {
		t.Errorf("tags = %v", got)
	}
}

// A lookup error refuses the request with 500; it never reads as untagged.
func TestKMSLookupErrorRefuses(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.tagged(t, "k", "")
	lookups := e.svc.TagLookups()
	lookups[kmsTagSource] = func(context.Context, authz.URN) ([]authz.Tag, bool, error) {
		return nil, false, errors.New("store down")
	}
	code := doKMSTagRequestWith(t, e, lookups, tagCond("g:ResourceTag/", "team", "x", "kms:cmk:get"),
		http.MethodPost, "/v1.0/"+testProject+"/kms/describe-key", ref(id))
	if code != http.StatusInternalServerError {
		t.Errorf("lookup error = %d, want 500", code)
	}
}

// C-1: Resolve finds the key NewDataKey would use, by ID or OBS's long
// form and in the caller's project, but never creates a default key.
func TestResolveIsPure(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	urn := func(id string) string { return "kms:" + testRegion + ":" + testAccount.ID + ":KeyId:" + id }
	if got, err := e.svc.Resolve(ctx, testRegion, "", "obs"); err != nil || got != urn("*") {
		t.Fatalf("missing default = %s, %v", got, err)
	}
	if _, err := e.svc.ResolveAlias(ctx, testRegion, "obs/default"); err == nil {
		t.Fatal("Resolve created the default key")
	}
	dk, err := e.svc.NewDataKey(ctx, testRegion, "", "obs")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := e.svc.Resolve(ctx, testRegion, "", "obs"); err != nil || got != urn(dk.KeyID) {
		t.Errorf("existing default = %s, %v; want %s", got, err, urn(dk.KeyID))
	}
	if got, _ := e.svc.Resolve(ctx, testRegion, "", "csms"); got != urn("*") {
		t.Errorf("another service's default = %s", got)
	}
	id := e.newKey(t, `{"key_alias":"named"}`)
	for _, name := range []string{id, testRegion + ":" + testAccount.ID + ":key/" + id} {
		if got, err := e.svc.Resolve(ctx, testRegion, name, "obs"); err != nil || got != urn(id) {
			t.Errorf("Resolve(%s) = %s, %v", name, got, err)
		}
	}
	for _, name := range []string{"nope", "00000000-0000-0000-0000-000000000000"} {
		if _, err := e.svc.Resolve(ctx, testRegion, name, "obs"); !errors.Is(err, cmk.ErrNotFound) {
			t.Errorf("Resolve(%s) = %v, want ErrNotFound", name, err)
		}
	}
	// A key in another region is found in that region's project.
	const other = "eu-west-0"
	odk, err := e.svc.NewDataKey(ctx, other, "", "obs")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := e.svc.Resolve(ctx, other, odk.KeyID, "obs"); err != nil || got != "kms:"+other+":"+testAccount.ID+":KeyId:"+odk.KeyID {
		t.Errorf("other region = %s, %v", got, err)
	}
}

// ConditionID gives policy conditions the bare ID of the key a request
// uses, and never creates a default key (#195).
func TestConditionIDIsPure(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	id := func(project, name string) string {
		t.Helper()
		got, err := cmk.ConditionID(ctx, e.svc, testRegion, project, name, "evs")
		if err != nil {
			t.Fatalf("ConditionID(%q): %v", name, err)
		}
		return got
	}
	if got := id(testProject, ""); got != policy.UnknownValue {
		t.Errorf("missing default = %q, want the unknown value", got)
	}
	if _, err := e.svc.ResolveAlias(ctx, testRegion, "evs/default"); !errors.Is(err, cmk.ErrNotFound) {
		t.Fatalf("ConditionID created the default key: %v", err)
	}
	made, err := e.svc.Check(ctx, testRegion, testProject, "", "evs")
	if err != nil {
		t.Fatal(err)
	}
	if got := id(testProject, ""); got != made {
		t.Errorf("default = %s, want %s", got, made)
	}
	if got := id("another-project", ""); got != policy.UnknownValue {
		t.Errorf("another project's default = %q, want the unknown value", got)
	}
	for _, name := range []string{made, testRegion + ":" + testAccount.ID + ":key/" + made} {
		if got := id(testProject, name); got != made {
			t.Errorf("ConditionID(%s) = %s, want %s", name, got, made)
		}
	}
}

// keyTags reads a key's tags as the administrator.
func (e *env) keyTags(t *testing.T, id string) map[string]string {
	t.Helper()
	code, out := e.call(t, http.MethodGet, id+"/tags", "")
	if code != http.StatusOK {
		t.Fatalf("tags of %s = %d %v", id, code, out)
	}
	got := map[string]string{}
	for _, it := range out["tags"].([]any) {
		m := it.(map[string]any)
		got[m["key"].(string)], _ = m["value"].(string)
	}
	return got
}
