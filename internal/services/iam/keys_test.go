package iam

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/core/vault"
	"github.com/victor-akande/weistack/internal/server"
)

// newUser creates a user through classic IAM and returns its ID.
func (e *env) newUser(t *testing.T, name string) string {
	t.Helper()
	out := e.want(t, http.StatusCreated, http.MethodPost, "/v3.0/OS-USER/users",
		`{"user":{"name":"`+name+`","domain_id":"`+testAccount.ID+`"}}`)
	return obj(out["user"])["id"].(string)
}

// signedBy sends a GET signed (in form only) with ak, as a client would.
func (e *env) signedBy(t *testing.T, ak, path string) map[string]any {
	t.Helper()
	w, out := e.do(t, http.MethodGet, path, "",
		"Authorization", "SDK-HMAC-SHA256 Access="+ak+", SignedHeaders=host, Signature=abc")
	if w.Code != http.StatusOK {
		t.Fatalf("GET %s as %s = %d %v", path, ak, w.Code, out)
	}
	return out
}

func TestClassicAccessKeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	uid := e.newUser(t, "alice")

	out := e.want(t, http.StatusCreated, http.MethodPost, "/v3.0/OS-CREDENTIAL/credentials",
		`{"credential":{"user_id":"`+uid+`","description":"ci"}}`)
	c := obj(out["credential"])
	ak, sk := c["access"].(string), c["secret"].(string)
	if len(ak) != 20 || len(sk) != 40 || c["status"] != "active" || c["user_id"] != uid || c["description"] != "ci" {
		t.Fatalf("created = %v", c)
	}

	// The secret is sealed in the store, and opens with the AK.
	rec, err := e.svc.accessKeys(t.Context()).Get(t.Context(), ak)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rec.Secret, []byte(sk)) {
		t.Fatal("the secret key is stored in clear text")
	}
	if got, err := e.svc.vault.Open(rec.Secret, ak); err != nil || got != sk {
		t.Fatalf("Open = %q, %v", got, err)
	}

	// The key acts as alice, and its secret is there to check signatures.
	if p, ok := e.svc.dir.Lookup(ak); !ok || p.UserID != uid || p.UserName != "alice" || p.Admin || p.Disabled {
		t.Fatalf("directory = %+v, %v", p, ok)
	}
	if got, ok := e.svc.dir.Secret(ak); !ok || got != sk {
		t.Fatal("the directory does not hold the key's secret")
	}
	// Disabling alice marks her keys, and enabling her clears the mark.
	e.want(t, http.StatusOK, http.MethodPut, "/v3.0/OS-USER/users/"+uid, `{"user":{"enabled":false}}`)
	if p, _ := e.svc.dir.Lookup(ak); !p.Disabled {
		t.Fatal("a disabled user's key is not marked")
	}
	e.want(t, http.StatusOK, http.MethodPut, "/v3.0/OS-USER/users/"+uid, `{"user":{"enabled":true}}`)
	if p, _ := e.svc.dir.Lookup(ak); p.Disabled {
		t.Fatal("an enabled user's key is still marked")
	}

	// Never used: the last use is the creation time, as documented.
	c = obj(e.want(t, http.StatusOK, http.MethodGet, "/v3.0/OS-CREDENTIAL/credentials/"+ak, "")["credential"])
	if c["last_use_time"] != c["create_time"] || c["secret"] != nil {
		t.Fatalf("shown = %v", c)
	}

	// Listing a user's keys, and the caller's: signed with alice's key,
	// it is alice.
	if got := list(e.want(t, http.StatusOK, http.MethodGet, "/v3.0/OS-CREDENTIAL/credentials?user_id="+uid, "")["credentials"]); len(got) != 1 {
		t.Fatalf("listed = %v", got)
	}
	if got := list(e.signedBy(t, ak, "/v3.0/OS-CREDENTIAL/credentials")["credentials"]); len(got) != 1 || obj(got[0])["access"] != ak {
		t.Fatalf("own keys = %v", got)
	}
	if got := list(e.want(t, http.StatusOK, http.MethodGet, "/v3.0/OS-CREDENTIAL/credentials", "")["credentials"]); len(got) != 0 {
		t.Fatalf("the root user's keys = %v", got)
	}

	// Description alone keeps the status; deactivating forgets the key.
	c = obj(e.want(t, http.StatusOK, http.MethodPut, "/v3.0/OS-CREDENTIAL/credentials/"+ak,
		`{"credential":{"description":"renamed"}}`)["credential"])
	if c["status"] != "active" || c["description"] != "renamed" {
		t.Fatalf("updated = %v", c)
	}
	e.want(t, http.StatusOK, http.MethodPut, "/v3.0/OS-CREDENTIAL/credentials/"+ak, `{"credential":{"status":"inactive"}}`)
	if _, ok := e.svc.dir.Lookup(ak); ok {
		t.Fatal("an inactive key is still registered")
	}
	// It was used (by the listing above), and that survives deactivation.
	c = obj(e.want(t, http.StatusOK, http.MethodGet, "/v3.0/OS-CREDENTIAL/credentials/"+ak, "")["credential"])
	if c["status"] != "inactive" || c["last_use_time"] == c["create_time"] {
		t.Fatalf("after deactivation = %v", c)
	}
	e.want(t, http.StatusOK, http.MethodPut, "/v3.0/OS-CREDENTIAL/credentials/"+ak, `{"credential":{"status":"active"}}`)
	if _, ok := e.svc.dir.Lookup(ak); !ok {
		t.Fatal("a reactivated key is not registered")
	}

	// Quota: two keys per user, refused in the documented form.
	e.want(t, http.StatusCreated, http.MethodPost, "/v3.0/OS-CREDENTIAL/credentials", `{"credential":{"user_id":"`+uid+`"}}`)
	w, out := e.do(t, http.MethodPost, "/v3.0/OS-CREDENTIAL/credentials", `{"credential":{"user_id":"`+uid+`"}}`)
	if w.Code != http.StatusBadRequest || obj(out["error"])["message"] != "akSkNumExceed" || obj(out["error"])["code"] != float64(400) {
		t.Fatalf("third key = %d %v", w.Code, out)
	}

	e.wantErr(t, http.StatusBadRequest, "IAM.0073", http.MethodPut, "/v3.0/OS-CREDENTIAL/credentials/"+ak, `{"credential":{"status":"off"}}`)
	e.wantErr(t, http.StatusBadRequest, "IAM.0072", http.MethodPost, "/v3.0/OS-CREDENTIAL/credentials", `{}`)
	e.wantErr(t, http.StatusBadRequest, "IAM.0072", http.MethodPost, "/v3.0/OS-CREDENTIAL/credentials", `{"credential":{}}`)
	e.wantErr(t, http.StatusNotFound, "IAM.0004", http.MethodPost, "/v3.0/OS-CREDENTIAL/credentials", `{"credential":{"user_id":"nobody"}}`)

	e.want(t, http.StatusNoContent, http.MethodDelete, "/v3.0/OS-CREDENTIAL/credentials/"+ak, "")
	e.wantErr(t, http.StatusNotFound, "IAM.0004", http.MethodGet, "/v3.0/OS-CREDENTIAL/credentials/"+ak, "")
	e.wantErr(t, http.StatusNotFound, "IAM.0004", http.MethodDelete, "/v3.0/OS-CREDENTIAL/credentials/"+ak, "")
	if _, ok := e.svc.dir.Lookup(ak); ok {
		t.Fatal("a deleted key is still registered")
	}
}

func TestV5AccessKeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	uid := e.newUser(t, "bob")
	other := e.newUser(t, "carol")
	base := "/v5/users/" + uid + "/access-keys"

	k := obj(e.want(t, http.StatusCreated, http.MethodPost, base, "")["access_key"])
	ak := k["access_key_id"].(string)
	if len(ak) != 20 || len(k["secret_access_key"].(string)) != 40 || k["status"] != "active" || k["user_id"] != uid || k["created_at"] == "" {
		t.Fatalf("created = %v", k)
	}
	e.want(t, http.StatusCreated, http.MethodPost, base, "")
	e.wantErr(t, http.StatusBadRequest, "PAP5.0257", http.MethodPost, base, "")
	e.wantErr(t, http.StatusNotFound, "PAP5.0021", http.MethodPost, "/v5/users/nobody/access-keys", "")

	// Paging, without secrets.
	out := e.want(t, http.StatusOK, http.MethodGet, base+"?limit=1", "")
	page1 := list(out["access_keys"])
	next := obj(out["page_info"])["next_marker"].(string)
	page2 := list(e.want(t, http.StatusOK, http.MethodGet, base+"?marker="+next, "")["access_keys"])
	if len(page1) != 1 || len(page2) != 1 || obj(page1[0])["secret_access_key"] != nil {
		t.Fatalf("pages = %v, %v", page1, page2)
	}

	// The owner of a key.
	users := list(e.want(t, http.StatusOK, http.MethodGet, "/v5/users?access_key_id="+ak, "")["users"])
	if len(users) != 1 || obj(users[0])["user_id"] != uid {
		t.Fatalf("owner = %v", users)
	}
	if users := list(e.want(t, http.StatusOK, http.MethodGet, "/v5/users?access_key_id=NOSUCHKEY", "")["users"]); len(users) != 0 {
		t.Fatalf("owner of an unknown key = %v", users)
	}

	// Last used: absent until the key signs a request.
	used := obj(e.want(t, http.StatusOK, http.MethodGet, base+"/"+ak+"/last-used", "")["access_key_last_used"])
	if _, ok := used["last_used_at"]; ok {
		t.Fatalf("never used = %v", used)
	}
	e.signedBy(t, ak, "/v3/auth/domains")
	used = obj(e.want(t, http.StatusOK, http.MethodGet, base+"/"+ak+"/last-used", "")["access_key_last_used"])
	if used["last_used_at"] == nil {
		t.Fatalf("used = %v", used)
	}

	k = obj(e.want(t, http.StatusOK, http.MethodPut, base+"/"+ak, `{"status":"inactive"}`)["access_key"])
	if k["status"] != "inactive" || k["secret_access_key"] != nil {
		t.Fatalf("updated = %v", k)
	}
	e.wantErr(t, http.StatusBadRequest, "PAP5.0257", http.MethodPut, base+"/"+ak, `{}`)
	e.wantErr(t, http.StatusBadRequest, "PAP5.0257", http.MethodPut, base+"/"+ak, `{"status":"off"}`)

	// A key is reached only through its own user.
	e.wantErr(t, http.StatusNotFound, "IAM.0004", http.MethodGet, "/v5/users/"+other+"/access-keys/"+ak+"/last-used", "")
	e.wantErr(t, http.StatusNotFound, "IAM.0004", http.MethodDelete, "/v5/users/"+other+"/access-keys/"+ak, "")

	e.want(t, http.StatusNoContent, http.MethodDelete, base+"/"+ak, "")
	e.wantErr(t, http.StatusNotFound, "IAM.0004", http.MethodPut, base+"/"+ak, `{"status":"active"}`)
}

func TestAccessKeysFollowTheirUser(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	uid := e.newUser(t, "dave")
	ak := obj(e.want(t, http.StatusCreated, http.MethodPost, "/v5/users/"+uid+"/access-keys", "")["access_key"])["access_key_id"].(string)

	// A rename carries over to the directory.
	e.want(t, http.StatusOK, http.MethodPut, "/v5/users/"+uid, `{"new_user_name":"david"}`)
	if p, _ := e.svc.dir.Lookup(ak); p.UserName != "david" {
		t.Fatalf("after rename = %+v", p)
	}

	// A start registers stored keys again; a reset forgets them.
	e.svc.dir.Clear()
	if err := e.svc.Resume(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.svc.dir.Lookup(ak); !ok {
		t.Fatal("Resume did not register the stored key")
	}

	// Deleting the user deletes its keys.
	e.want(t, http.StatusNoContent, http.MethodDelete, "/v5/users/"+uid, "")
	if _, ok := e.svc.dir.Lookup(ak); ok {
		t.Fatal("the deleted user's key is still registered")
	}
	if _, err := e.svc.accessKeys(t.Context()).Get(t.Context(), ak); err == nil {
		t.Fatal("the deleted user's key is still stored")
	}
}

func TestResetForgetsAccessKeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	uid := e.newUser(t, "erin")
	ak := obj(e.want(t, http.StatusCreated, http.MethodPost, "/v5/users/"+uid+"/access-keys", "")["access_key"])["access_key_id"].(string)

	e.want(t, http.StatusOK, http.MethodPost, "/_weistack/reset", "")
	if _, ok := e.svc.dir.Lookup(ak); ok {
		t.Fatal("a reset kept a user's key")
	}
}

// TestNewKeyFollowsItsUserNow: a key made for a user that was disabled or
// deleted after the request read it is disabled, or not made.
func TestNewKeyFollowsItsUserNow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	uid := e.newUser(t, "alice")
	read, err := e.svc.users(t.Context()).Get(t.Context(), uid)
	if err != nil {
		t.Fatal(err)
	}

	e.want(t, http.StatusOK, http.MethodPut, "/v3.0/OS-USER/users/"+uid, `{"user":{"enabled":false}}`)
	k, _, err := e.svc.createKey(t.Context(), read, "")
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := e.svc.dir.Lookup(k.ID); !ok || !p.Disabled {
		t.Errorf("the new key of a disabled user works: %+v, %v", p, ok)
	}

	e.want(t, http.StatusNoContent, http.MethodDelete, "/v3/users/"+uid, "")
	if k, _, err := e.svc.createKey(t.Context(), read, ""); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a key for a deleted user = %q, %v", k.ID, err)
	}
}

type fixedApprovalRules struct{ rules *approval.Rules }

func (f fixedApprovalRules) Current() (*approval.Rules, string, error) { return f.rules, "1", nil }

func testApprovalListers(svc *Service) map[string]approval.Lister {
	listers := map[string]approval.Lister{}
	for _, row := range server.AlsoHolds() {
		listers[row.Action] = func(_ context.Context, _ approval.Where, _ approval.Request, x approval.Target) ([]approval.Target, error) {
			return approval.Nothing(x), nil
		}
	}
	maps.Copy(listers, svc.ApprovalListers())
	return listers
}

func TestOwnAccessKeyNeedsApproval(t *testing.T) {
	t.Parallel()
	rules, err := approval.ParseRules([]byte(`{"version":1,"rules":[{"id":"own-keys","actions":["iam::createAccessKey","iam::updateAccessKey","iam::deleteAccessKey","iam:users:get"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st := store.NewMemory()
	t.Cleanup(func() { _ = st.Close() })
	admin := identity.Credentials{AccessKey: "ADMINKEY000000000000", SecretKey: "AdminSecret000000000"}
	dir := identity.NewDirectory(testAccount, admin)
	key, err := vault.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	vlt, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := New(Deps{Store: st, Logger: log, Directory: dir, IDs: ids.NewSeeded(2), Vault: vlt, DefaultRegion: testRegion, DefaultProjectID: testProject})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Resume(t.Context()); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Region: testRegion, IAM: config.IAMEnforce}
	srv, err := server.New(server.Options{
		Config: cfg, ProjectID: testProject, Logger: log, Store: st, Engine: lifecycle.New(lifecycle.Options{}),
		IDs: ids.New(), Services: []server.Service{svc}, Directory: dir, Accounts: svc, Temporary: svc,
		Permissions: svc, Sealer: vlt, Audit: audit.Discard, Approvals: fixedApprovalRules{rules},
		Dependents: testApprovalListers(svc),
	})
	if err != nil {
		t.Fatal(err)
	}
	do := func(c identity.Credentials, method, path, body string) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = "localhost"
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		sigcheck.SignSDKHMAC(r, c.AccessKey, c.SecretKey, r.URL.Path, []byte(body), time.Now())
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	field := func(t *testing.T, body string, path ...string) string {
		t.Helper()
		var v any
		if err := json.Unmarshal([]byte(body), &v); err != nil {
			t.Fatalf("%v: %s", err, body)
		}
		for _, k := range path {
			v = v.(map[string]any)[k]
		}
		return v.(string)
	}
	approve := func(t *testing.T, out string) {
		t.Helper()
		_, id, _ := strings.Cut(out, "waiting as ")
		id, _, _ = strings.Cut(id, ":")
		code, details := do(admin, http.MethodGet, "/_weistack/approvals/"+id+"/details", "")
		if code != http.StatusOK {
			t.Fatalf("details %s = %d %s", id, code, details)
		}
		sum := sha256.Sum256([]byte(details))
		if code, resp := do(admin, http.MethodPost, "/_weistack/approvals/"+id+"/approve", `{"shown":"`+hex.EncodeToString(sum[:])+`"}`); code != http.StatusOK {
			t.Fatalf("approve %s = %d %s", id, code, resp)
		}
	}

	// Admin creates a user with no IAM policies and gives them one permanent key.
	code, out := do(admin, http.MethodPost, "/iam/v3/users", `{"user":{"name":"alice"}}`)
	if code != http.StatusCreated {
		t.Fatalf("create user = %d %s", code, out)
	}
	uid := field(t, out, "user", "id")
	code, out = do(admin, http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/credentials", `{"credential":{"user_id":"`+uid+`"}}`)
	if code != http.StatusCreated {
		t.Fatalf("create key = %d %s", code, out)
	}
	alice := identity.Credentials{AccessKey: field(t, out, "credential", "access"), SecretKey: field(t, out, "credential", "secret")}

	// Reading oneself (SelfOr) waits for approval.
	if code, out = do(alice, http.MethodGet, "/iam/v3/users/"+uid, ""); code != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
		t.Fatalf("show self = %d %s, want 403 %s", code, out, approval.CodeNeeded)
	}
	approve(t, out)
	if code, out = do(alice, http.MethodGet, "/iam/v3/users/"+uid, ""); code != http.StatusOK {
		t.Fatalf("show self after approval = %d %s", code, out)
	}

	// Creating one's own access key waits for approval.
	createBody := `{"credential":{"user_id":"` + uid + `","description":"second"}}`
	if code, out = do(alice, http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/credentials", createBody); code != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
		t.Fatalf("create own key = %d %s, want 403 %s", code, out, approval.CodeNeeded)
	}
	approve(t, out)
	if code, out = do(alice, http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/credentials", createBody); code != http.StatusCreated {
		t.Fatalf("create own key after approval = %d %s", code, out)
	}
	secondAK := field(t, out, "credential", "access")

	// Updating one's own access key waits for approval.
	updatePath := "/iam/v3.0/OS-CREDENTIAL/credentials/" + secondAK
	updateBody := `{"credential":{"description":"updated"}}`
	if code, out = do(alice, http.MethodPut, updatePath, updateBody); code != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
		t.Fatalf("update own key = %d %s, want 403 %s", code, out, approval.CodeNeeded)
	}
	approve(t, out)
	if code, out = do(alice, http.MethodPut, updatePath, updateBody); code != http.StatusOK {
		t.Fatalf("update own key after approval = %d %s", code, out)
	}

	// Deleting one's own access key waits for approval.
	if code, out = do(alice, http.MethodDelete, updatePath, ""); code != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
		t.Fatalf("delete own key = %d %s, want 403 %s", code, out, approval.CodeNeeded)
	}
	approve(t, out)
	if code, out = do(alice, http.MethodDelete, updatePath, ""); code != http.StatusNoContent {
		t.Fatalf("delete own key after approval = %d %s", code, out)
	}
}

func TestOwnUserInfoNeedsApproval(t *testing.T) {
	t.Parallel()
	newSrv := func(t *testing.T, rules *approval.Rules) (http.Handler, identity.Credentials, identity.Credentials, string, string) {
		t.Helper()
		log := slog.New(slog.NewTextHandler(io.Discard, nil))
		st := store.NewMemory()
		t.Cleanup(func() { _ = st.Close() })
		admin := identity.Credentials{AccessKey: "ADMINKEY000000000000", SecretKey: "AdminSecret000000000"}
		dir := identity.NewDirectory(testAccount, admin)
		key, err := vault.NewKey()
		if err != nil {
			t.Fatal(err)
		}
		vlt, err := vault.New(key)
		if err != nil {
			t.Fatal(err)
		}
		svc, err := New(Deps{Store: st, Logger: log, Directory: dir, IDs: ids.NewSeeded(3), Vault: vlt, DefaultRegion: testRegion, DefaultProjectID: testProject})
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.Resume(t.Context()); err != nil {
			t.Fatal(err)
		}
		opts := server.Options{
			Config: config.Config{Region: testRegion, IAM: config.IAMEnforce}, ProjectID: testProject,
			Logger: log, Store: st, Engine: lifecycle.New(lifecycle.Options{}), IDs: ids.New(),
			Services: []server.Service{svc}, Directory: dir, Accounts: svc, Temporary: svc,
			Permissions: svc, Sealer: vlt, Audit: audit.Discard,
		}
		if rules != nil {
			opts.Approvals = fixedApprovalRules{rules}
			opts.Dependents = testApprovalListers(svc)
		}
		srv, err := server.New(opts)
		if err != nil {
			t.Fatal(err)
		}
		do := func(c identity.Credentials, method, path, body string) (int, string) {
			r := httptest.NewRequest(method, path, strings.NewReader(body))
			r.Host = "localhost"
			if body != "" {
				r.Header.Set("Content-Type", "application/json")
			}
			sigcheck.SignSDKHMAC(r, c.AccessKey, c.SecretKey, r.URL.Path, []byte(body), time.Now())
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, r)
			return w.Code, w.Body.String()
		}
		field := func(body string, path ...string) string {
			var v any
			if err := json.Unmarshal([]byte(body), &v); err != nil {
				t.Fatalf("%v: %s", err, body)
			}
			for _, k := range path {
				v = v.(map[string]any)[k]
			}
			return v.(string)
		}
		code, out := do(admin, http.MethodPost, "/iam/v3/users", `{"user":{"name":"alice"}}`)
		if code != http.StatusCreated {
			t.Fatalf("create alice = %d %s", code, out)
		}
		aliceID := field(out, "user", "id")
		code, out = do(admin, http.MethodPost, "/iam/v3/users", `{"user":{"name":"bob"}}`)
		if code != http.StatusCreated {
			t.Fatalf("create bob = %d %s", code, out)
		}
		bobID := field(out, "user", "id")
		code, out = do(admin, http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/credentials", `{"credential":{"user_id":"`+aliceID+`"}}`)
		if code != http.StatusCreated {
			t.Fatalf("create alice key = %d %s", code, out)
		}
		alice := identity.Credentials{AccessKey: field(out, "credential", "access"), SecretKey: field(out, "credential", "secret")}
		return srv.Handler(), admin, alice, aliceID, bobID
	}

	call := func(h http.Handler, c identity.Credentials, method, path, body string) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = "localhost"
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		sigcheck.SignSDKHMAC(r, c.AccessKey, c.SecretKey, r.URL.Path, []byte(body), time.Now())
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}

	// Without rules: updating own info succeeds (204); updating another user's info is forbidden as before.
	hNoRules, _, aliceNoRules, aliceIDNoRules, bobIDNoRules := newSrv(t, nil)
	if code, out := call(hNoRules, aliceNoRules, http.MethodPut, "/iam/v3.0/OS-USER/users/"+aliceIDNoRules+"/info", `{"user":{"email":"a@example.com","mobile":"44-7000000000"}}`); code != http.StatusNoContent {
		t.Fatalf("own info without rules = %d %s, want 204", code, out)
	}
	if code, out := call(hNoRules, aliceNoRules, http.MethodPut, "/iam/v3.0/OS-USER/users/"+bobIDNoRules+"/info", `{"user":{"email":"b@example.com"}}`); code != http.StatusForbidden || strings.Contains(out, "encoded_authorization_message") {
		t.Fatalf("other user info without rules = %d %s, want 403 without encoded_authorization_message", code, out)
	}

	// With rule on iam:users:update: updating own info waits for approval and succeeds once approved.
	rules, err := approval.ParseRules([]byte(`{"version":1,"rules":[{"id":"user-update","actions":["iam:users:update"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	h, admin, alice, aliceID, _ := newSrv(t, rules)
	infoPath := "/iam/v3.0/OS-USER/users/" + aliceID + "/info"
	infoBody := `{"user":{"email":"new@example.com","mobile":"44-7111111111"}}`
	code, out := call(h, alice, http.MethodPut, infoPath, infoBody)
	if code != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
		t.Fatalf("own info under rule = %d %s, want 403 %s", code, out, approval.CodeNeeded)
	}
	_, id, _ := strings.Cut(out, "waiting as ")
	id, _, _ = strings.Cut(id, ":")
	code, details := call(h, admin, http.MethodGet, "/_weistack/approvals/"+id+"/details", "")
	if code != http.StatusOK {
		t.Fatalf("details %s = %d %s", id, code, details)
	}
	sum := sha256.Sum256([]byte(details))
	if code, resp := call(h, admin, http.MethodPost, "/_weistack/approvals/"+id+"/approve", `{"shown":"`+hex.EncodeToString(sum[:])+`"}`); code != http.StatusOK {
		t.Fatalf("approve %s = %d %s", id, code, resp)
	}
	if code, out = call(h, alice, http.MethodPut, infoPath, infoBody); code != http.StatusNoContent {
		t.Fatalf("own info after approval = %d %s, want 204", code, out)
	}
}

func TestUpdateUserV5DeniedMessageUnchanged(t *testing.T) {
	t.Parallel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st := store.NewMemory()
	t.Cleanup(func() { _ = st.Close() })
	admin := identity.Credentials{AccessKey: "ADMINKEY000000000000", SecretKey: "AdminSecret000000000"}
	dir := identity.NewDirectory(testAccount, admin)
	key, err := vault.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	vlt, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := New(Deps{Store: st, Logger: log, Directory: dir, IDs: ids.NewSeeded(4), Vault: vlt, DefaultRegion: testRegion, DefaultProjectID: testProject})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Resume(t.Context()); err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(server.Options{
		Config: config.Config{Region: testRegion, IAM: config.IAMEnforce}, ProjectID: testProject,
		Logger: log, Store: st, Engine: lifecycle.New(lifecycle.Options{}), IDs: ids.New(),
		Services: []server.Service{svc}, Directory: dir, Accounts: svc, Temporary: svc,
		Permissions: svc, Sealer: vlt, Audit: audit.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	do := func(c identity.Credentials, method, path, body string) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = "localhost"
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		sigcheck.SignSDKHMAC(r, c.AccessKey, c.SecretKey, r.URL.Path, []byte(body), time.Now())
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	field := func(body string, path ...string) string {
		var v any
		if err := json.Unmarshal([]byte(body), &v); err != nil {
			t.Fatalf("%v: %s", err, body)
		}
		for _, k := range path {
			v = v.(map[string]any)[k]
		}
		return v.(string)
	}
	code, out := do(admin, http.MethodPost, "/iam/v3/users", `{"user":{"name":"alice"}}`)
	if code != http.StatusCreated {
		t.Fatalf("create alice = %d %s", code, out)
	}
	uid := field(out, "user", "id")
	code, out = do(admin, http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/credentials", `{"credential":{"user_id":"`+uid+`"}}`)
	if code != http.StatusCreated {
		t.Fatalf("create key = %d %s", code, out)
	}
	alice := identity.Credentials{AccessKey: field(out, "credential", "access"), SecretKey: field(out, "credential", "secret")}

	// Without rules, a policy denial on UpdateUserV5 keeps the original error text.
	code, out = do(alice, http.MethodPut, "/iam/v5/users/"+uid, `{"new_description":"x"}`)
	if code != http.StatusForbidden || !strings.Contains(out, "the root user cannot be renamed or disabled") {
		t.Fatalf("UpdateUserV5 denied without rules = %d %s, want 403 with original text", code, out)
	}
}
