package kms

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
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

func TestGrants(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	partner := identity.Account{ID: "0123456789abcdef0123456789abcdef", Name: "partner"}
	if err := e.dir.AddAccount(partner, identity.Credentials{AccessKey: "PARTNERKEY0000000000", SecretKey: "PartnerSecret0000000"}); err != nil {
		t.Fatal(err)
	}
	partnerProject := partner.DerivedProjectID(testRegion)
	if err := e.dir.Register("USERKEY0000000000000", identity.Principal{AccountID: testAccount.ID, UserID: "ureader", UserName: "reader"}, "s"); err != nil {
		t.Fatal(err)
	}
	id := e.newKey(t, `{"key_alias":"shared"}`)
	ct := e.ok(t, "encrypt-data", `{"key_id":"`+id+`","plain_text":"for the partner"}`)["cipher_text"].(string)

	// Before a grant, the partner does not find the key.
	asPartner := func(op, body string) (int, map[string]any) {
		return e.callAs(t, "PARTNERKEY0000000000", partnerProject, http.MethodPost, op, body)
	}
	if code, _ := asPartner("decrypt-data", `{"cipher_text":"`+ct+`"}`); code != http.StatusNotFound {
		t.Fatalf("decrypt before the grant = %d", code)
	}

	// A grant to the partner's account, for decryption only.
	gid := e.ok(t, "create-grant", `{"key_id":"`+id+`","grantee_principal":"`+partner.ID+`","grantee_principal_type":"domain","operations":["decrypt-data","describe-key"],"name":"partner"}`)["grant_id"].(string)
	if len(gid) != 64 {
		t.Errorf("grant_id %q", gid)
	}
	if code, out := asPartner("decrypt-data", `{"cipher_text":"`+ct+`"}`); code != http.StatusOK || out["plain_text"] != "for the partner" {
		t.Errorf("decrypt with the grant = %d %v", code, out)
	}
	if code, out := asPartner("describe-key", ref(id)); code != http.StatusOK || out["key_info"].(map[string]any)["domain_id"] != testAccount.ID {
		t.Errorf("describe with the grant = %d %v", code, out)
	}
	if code, _ := asPartner("encrypt-data", `{"key_id":"`+id+`","plain_text":"x"}`); code != http.StatusNotFound {
		t.Errorf("encrypt without the operation granted = %d", code)
	}

	// A user grant with a retiring principal.
	ug := e.ok(t, "create-grant", `{"key_id":"`+id+`","grantee_principal":"ureader","operations":["encrypt-data"],"retiring_principal":"ureader"}`)["grant_id"].(string)
	asUser := func(op, body string) (int, map[string]any) {
		return e.callAs(t, "USERKEY0000000000000", testProject, http.MethodPost, op, body)
	}
	if code, out := asUser("list-retirable-grants", `{}`); code != http.StatusOK || out["total"] != float64(1) {
		t.Errorf("retirable = %d %v", code, out)
	}
	list := e.ok(t, "list-grants", ref(id))
	if list["total"] != float64(2) {
		t.Errorf("list-grants = %v", list)
	}
	first := list["grants"].([]any)[0].(map[string]any)
	if first["grant_id"] != gid || first["grantee_principal_type"] != "domain" || first["issuing_principal"] != testAccount.ID {
		t.Errorf("first grant = %v", first)
	}
	if code, out := asUser("retire-grant", `{"key_id":"`+id+`","grant_id":"`+ug+`"}`); code != http.StatusOK {
		t.Errorf("retire = %d %v", code, out)
	}

	// Revoking ends the partner's access.
	e.ok(t, "revoke-grant", `{"key_id":"`+id+`","grant_id":"`+gid+`"}`)
	if code, _ := asPartner("decrypt-data", `{"cipher_text":"`+ct+`"}`); code != http.StatusNotFound {
		t.Errorf("decrypt after revoking = %d", code)
	}

	// Errors.
	for _, c := range []struct{ body, code string }{
		{`{"key_id":"` + id + `","grantee_principal":"x","operations":["create-grant"]}`, "KMS.2401"},
		{`{"key_id":"` + id + `","grantee_principal":"a-b","operations":["encrypt-data"]}`, "KMS.2402"},
		{`{"key_id":"` + id + `","grantee_principal":"x","operations":["delete-key"]}`, "KMS.0308"},
		{`{"key_id":"` + id + `","grantee_principal":"x","operations":["encrypt-data"],"grantee_principal_type":"group"}`, "KMS.0308"},
		{`{"key_id":"` + id + `","grantee_principal":"x"}`, "KMS.0204"},
	} {
		e.wantErr(t, 400, c.code, "create-grant", c.body)
	}
	e.wantErr(t, 400, "KMS.2501", "revoke-grant", `{"key_id":"`+id+`","grant_id":"`+gid+`"}`)
	other := e.newKey(t, `{"key_alias":"other"}`)
	g2 := e.ok(t, "create-grant", `{"key_id":"`+id+`","grantee_principal":"x","operations":["encrypt-data"]}`)["grant_id"].(string)
	e.wantErr(t, 400, "KMS.2502", "revoke-grant", `{"key_id":"`+other+`","grant_id":"`+g2+`"}`)
	dk, err := e.svc.defaultKey(t.Context(), tenant{Region: testRegion, ProjectID: testProject, Account: testAccount}, "obs")
	if err != nil {
		t.Fatal(err)
	}
	e.wantErr(t, 400, "KMS.0211", "create-grant", `{"key_id":"`+dk.ID+`","grantee_principal":"x","operations":["encrypt-data"]}`)
}

type fixedApprovalRules struct{ rules *approval.Rules }

func (f fixedApprovalRules) Current() (*approval.Rules, string, error) { return f.rules, "1", nil }

func TestGrantNeedsApproval(t *testing.T) {
	t.Parallel()
	rules, err := approval.ParseRules([]byte(`{"version":1,"rules":[{"id":"kms-ops","actions":["kms:cmk:encryptData","kms:cmk:decryptData","kms:cmk:retireGrant"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st := store.NewMemory()
	t.Cleanup(func() { _ = st.Close() })
	admin := identity.Credentials{AccessKey: "ADMINKEY000000000000", SecretKey: "AdminSecret000000000"}
	dir := identity.NewDirectory(testAccount, admin)
	grantee := identity.Credentials{AccessKey: "USERKEY0000000000000", SecretKey: "UserSecret0000000000"}
	if err := dir.Register(grantee.AccessKey, identity.Principal{AccountID: testAccount.ID, UserID: "ureader", UserName: "reader"}, grantee.SecretKey); err != nil {
		t.Fatal(err)
	}
	partner := identity.Account{ID: "0123456789abcdef0123456789abcdef", Name: "partner"}
	partnerCreds := identity.Credentials{AccessKey: "PARTNERKEY0000000000", SecretKey: "PartnerSecret0000000"}
	if err := dir.AddAccount(partner, partnerCreds); err != nil {
		t.Fatal(err)
	}
	partnerProject := partner.DerivedProjectID(testRegion)
	key, err := vault.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	vlt, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := New(Deps{
		Store: st, Logger: log, IDs: ids.NewSeeded(1), Vault: vlt, Directory: dir,
		Now:           func() time.Time { return time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC) },
		DefaultRegion: testRegion, DefaultProjectID: testProject,
	})
	if err != nil {
		t.Fatal(err)
	}
	listers := map[string]approval.Lister{}
	for _, row := range server.AlsoHolds() {
		listers[row.Action] = func(_ context.Context, _ approval.Where, _ approval.Request, x approval.Target) ([]approval.Target, error) {
			return approval.Nothing(x), nil
		}
	}
	cfg := config.Config{Region: testRegion, IAM: config.IAMEnforce}
	srv, err := server.New(server.Options{
		Config: cfg, ProjectID: testProject, Logger: log, Store: st, Engine: lifecycle.New(lifecycle.Options{}),
		IDs: ids.New(), Services: []server.Service{svc}, Directory: dir, Sealer: vlt, Audit: audit.Discard,
		Approvals: fixedApprovalRules{rules}, Dependents: listers,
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

	base := "/kms/v1.0/" + testProject + "/kms/"
	code, out := do(admin, http.MethodPost, base+"create-key", `{"key_alias":"guarded"}`)
	if code != http.StatusOK {
		t.Fatalf("create-key = %d %s", code, out)
	}
	keyID := field(t, out, "key_info", "key_id")
	code, out = do(admin, http.MethodPost, base+"create-grant", `{"key_id":"`+keyID+`","grantee_principal":"ureader","operations":["encrypt-data"],"retiring_principal":"ureader"}`)
	if code != http.StatusOK {
		t.Fatalf("create-grant = %d %s", code, out)
	}
	grantID := field(t, out, "grant_id")
	if code, out = do(admin, http.MethodPost, base+"create-grant", `{"key_id":"`+keyID+`","grantee_principal":"`+partner.ID+`","grantee_principal_type":"domain","operations":["decrypt-data"]}`); code != http.StatusOK {
		t.Fatalf("create partner grant = %d %s", code, out)
	}

	// Encrypting through a user grant must wait for approval.
	encBody := `{"key_id":"` + keyID + `","plain_text":"secret"}`
	if code, out = do(grantee, http.MethodPost, base+"encrypt-data", encBody); code != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
		t.Fatalf("encrypt-data via grant = %d %s, want 403 %s", code, out, approval.CodeNeeded)
	}
	approve(t, out)
	if code, out = do(grantee, http.MethodPost, base+"encrypt-data", encBody); code != http.StatusOK {
		t.Fatalf("encrypt-data after approval = %d %s", code, out)
	}
	ct := field(t, out, "cipher_text")

	// Decrypting through a cross-account domain grant must wait for approval.
	partnerBase := "/kms/v1.0/" + partnerProject + "/kms/"
	decBody := `{"cipher_text":"` + ct + `"}`
	if code, out = do(partnerCreds, http.MethodPost, partnerBase+"decrypt-data", decBody); code != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
		t.Fatalf("decrypt-data via partner grant = %d %s, want 403 %s", code, out, approval.CodeNeeded)
	}
	approve(t, out)
	if code, out = do(partnerCreds, http.MethodPost, partnerBase+"decrypt-data", decBody); code != http.StatusOK {
		t.Fatalf("decrypt-data after approval = %d %s", code, out)
	}

	// Retiring a grant as the retiring principal must also wait for approval.
	retireBody := `{"key_id":"` + keyID + `","grant_id":"` + grantID + `"}`
	if code, out = do(grantee, http.MethodPost, base+"retire-grant", retireBody); code != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
		t.Fatalf("retire-grant as retiring principal = %d %s, want 403 %s", code, out, approval.CodeNeeded)
	}
	approve(t, out)
	if code, out = do(grantee, http.MethodPost, base+"retire-grant", retireBody); code != http.StatusOK {
		t.Fatalf("retire-grant after approval = %d %s", code, out)
	}
}

type testAccounts struct{ acct identity.Account }

func (a testAccounts) NewAccount(context.Context, string, *identity.Credentials) (identity.Account, identity.Credentials, error) {
	return identity.Account{}, identity.Credentials{}, nil
}
func (a testAccounts) Accounts() []identity.Account { return []identity.Account{a.acct} }
func (a testAccounts) ProjectIDOf(identity.Account, string) string {
	return testProject
}
func (a testAccounts) ProjectOwner(projectID, _ string) (string, bool) {
	if projectID == testProject {
		return a.acct.ID, true
	}
	return "", false
}

func TestGrantThroughUnownedProject(t *testing.T) {
	t.Parallel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st := store.NewMemory()
	t.Cleanup(func() { _ = st.Close() })
	admin := identity.Credentials{AccessKey: "ADMINKEY000000000000", SecretKey: "AdminSecret000000000"}
	dir := identity.NewDirectory(testAccount, admin)
	grantee := identity.Credentials{AccessKey: "USERKEY0000000000000", SecretKey: "UserSecret0000000000"}
	if err := dir.Register(grantee.AccessKey, identity.Principal{AccountID: testAccount.ID, UserID: "ugrant", UserName: "ugrant"}, grantee.SecretKey); err != nil {
		t.Fatal(err)
	}
	key, err := vault.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	vlt, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := New(Deps{
		Store: st, Logger: log, IDs: ids.NewSeeded(2), Vault: vlt, Directory: dir,
		Now:           func() time.Time { return time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC) },
		DefaultRegion: testRegion, DefaultProjectID: testProject,
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Region: testRegion, IAM: config.IAMEnforce}
	srv, err := server.New(server.Options{
		Config: cfg, ProjectID: testProject, Logger: log, Store: st, Engine: lifecycle.New(lifecycle.Options{}),
		IDs: ids.New(), Services: []server.Service{svc}, Directory: dir, Accounts: testAccounts{acct: testAccount},
		Sealer: vlt, Audit: audit.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	do := func(c identity.Credentials, path, body string) (int, string) {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.Host = "localhost"
		r.Header.Set("Content-Type", "application/json")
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

	base := "/kms/v1.0/" + testProject + "/kms/"
	code, out := do(admin, base+"create-key", `{"key_alias":"grant-unowned"}`)
	if code != http.StatusOK {
		t.Fatalf("create-key = %d %s", code, out)
	}
	keyID := field(t, out, "key_info", "key_id")
	code, out = do(admin, base+"create-grant", `{"key_id":"`+keyID+`","grantee_principal":"ugrant","operations":["describe-key","create-datakey"],"retiring_principal":"ugrant"}`)
	if code != http.StatusOK {
		t.Fatalf("create-grant = %d %s", code, out)
	}
	grantID := field(t, out, "grant_id")

	unownedBase := "/kms/v1.0/ffffffffffffffffffffffffffffffff/kms/"
	if code, out = do(grantee, unownedBase+"describe-key", `{"key_id":"`+keyID+`"}`); code != http.StatusOK {
		t.Fatalf("describe-key via unowned project = %d %s, want 200", code, out)
	}
	if code, out = do(grantee, unownedBase+"create-datakey", `{"key_id":"`+keyID+`"}`); code != http.StatusOK {
		t.Fatalf("create-datakey via unowned project = %d %s, want 200", code, out)
	}
	if code, out = do(grantee, unownedBase+"retire-grant", `{"key_id":"`+keyID+`","grant_id":"`+grantID+`"}`); code != http.StatusOK {
		t.Fatalf("retire-grant via unowned project = %d %s, want 200", code, out)
	}
}
