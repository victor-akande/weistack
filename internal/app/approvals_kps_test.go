package app

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/approval"
)

func (b *approvalBench) approvalDetails(out string) (id, shown string, targets []approval.Target) {
	b.t.Helper()
	_, id, ok := strings.Cut(out, "waiting as ")
	if !ok {
		b.t.Fatalf("no approval ID in %s", out)
	}
	id, _, _ = strings.Cut(id, ":")
	raw := b.mustAdmin(http.MethodGet, "/_weistack/approvals/"+id+"/details", "")
	var d struct {
		Targets []approval.Target `json:"targets"`
	}
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		b.t.Fatalf("unmarshal details: %v: %s", err, raw)
	}
	return id, shownHash(raw), d.Targets
}

func targetActions(ts []approval.Target) []string {
	out := make([]string, len(ts))
	for i, t := range ts {
		out[i] = t.Action
	}
	return out
}

// KMS-protected KPS calls ask for one approval covering all of their checks
// (including kms:cmk:list), work once, and work only for the exact same body.
func TestKPSKMSOneApprovalOnceAndSameBody(t *testing.T) {
	t.Parallel()
	b := newApprovalBench(t)

	keyID := jsonField(t, b.adminOp("kms.CreateKey", `{"key_alias":"kps-ap-key"}`, ""), "key_info", "key_id")
	key2ID := jsonField(t, b.adminOp("kms.CreateKey", `{"key_alias":"kps-ap-key-2"}`, ""), "key_info", "key_id")

	// Seed an unprotected domain-scoped keypair for ImportPrivateKey.
	seedOut := b.adminOp("kms.CreateKeypair", `{"keypair":{"name":"kp-imp","scope":"domain"}}`, "")
	privPEM := strings.ReplaceAll(jsonField(t, seedOut, "keypair", "private_key"), "\n", `\n`)

	base := "/kms/v3/" + approvalProject

	// 1. CreateKeypair with KMS protection: one approval shows all three actions,
	// works only for the exact same body, and works exactly once.
	b.rules.set(t, "kps:SSHKeyPair:create")
	createBody := `{"keypair":{"name":"kp-kms-create","scope":"domain","key_protection":{"encryption":{"type":"kms","kms_key_id":"` + keyID + `"}}}}`
	otherBody := `{"keypair":{"name":"kp-kms-create","scope":"domain","key_protection":{"encryption":{"type":"kms","kms_key_id":"` + key2ID + `"}}}}`

	status, out := b.do(b.user, http.MethodPost, base+"/keypairs", createBody)
	if status != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
		t.Fatalf("create first = %d %s, want 403 %s", status, out, approval.CodeNeeded)
	}
	id, shown, targets := b.approvalDetails(out)
	wantActions := []string{"kps:SSHKeyPair:create", "kms:cmk:createDataKey", "kms:cmk:list"}
	if got := targetActions(targets); !slices.Equal(got, wantActions) {
		t.Fatalf("create targets = %v, want %v", got, wantActions)
	}
	if !targets[1].Found || targets[1].ID != keyID {
		t.Errorf("create KMS target not pinned: %+v", targets[1])
	}
	b.mustAdmin(http.MethodPost, "/_weistack/approvals/"+id+"/approve", `{"shown":"`+shown+`"}`)

	// Different body must not use the approval.
	if status, out = b.do(b.user, http.MethodPost, base+"/keypairs", otherBody); status != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
		t.Fatalf("create different body = %d %s, want 403 %s", status, out, approval.CodeNeeded)
	}

	// Exact same body succeeds on the first replay.
	if status, out = b.do(b.user, http.MethodPost, base+"/keypairs", createBody); status != http.StatusOK {
		t.Fatalf("create approved = %d %s, want 200", status, out)
	}

	// Deleting and re-sending the exact same body cannot reuse the spent approval.
	b.mustAdmin(http.MethodDelete, base+"/keypairs/kp-kms-create", "")
	if status, out = b.do(b.user, http.MethodPost, base+"/keypairs", createBody); status != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
		t.Fatalf("create replay twice = %d %s, want 403 %s", status, out, approval.CodeNeeded)
	}

	// Re-create kp-kms-create as admin so export tests can use it.
	b.mustAdmin(http.MethodPost, base+"/keypairs", createBody)

	// 2. CreateKeypair with uncreated kps/default stays WeiStack.0904 because
	// kms:cmk:createDataKey is not pinned.
	defaultBody := `{"keypair":{"name":"kp-kms-default","key_protection":{"encryption":{"type":"kms","kms_key_name":"kps/default"}}}}`
	if status, out = b.do(b.user, http.MethodPost, base+"/keypairs", defaultBody); status != http.StatusForbidden || !strings.Contains(out, approval.CodeUnavailable) {
		t.Fatalf("create kps/default = %d %s, want 403 %s", status, out, approval.CodeUnavailable)
	}

	// 3. ImportPrivateKey with KMS protection: one approval, same body, once.
	b.rules.set(t, "kps:SSHKeyPair:importPrivateKey")
	impBody := `{"keypair":{"name":"kp-imp","key_protection":{"private_key":"` + privPEM + `","encryption":{"type":"kms","kms_key_id":"` + keyID + `"}}}}`
	impOther := `{"keypair":{"name":"kp-imp","key_protection":{"private_key":"` + privPEM + `","encryption":{"type":"kms","kms_key_id":"` + key2ID + `"}}}}`
	status, out = b.do(b.user, http.MethodPost, base+"/keypairs/private-key/import", impBody)
	if status != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
		t.Fatalf("import first = %d %s, want 403 %s", status, out, approval.CodeNeeded)
	}
	id, shown, targets = b.approvalDetails(out)
	wantImp := []string{"kps:SSHKeyPair:importPrivateKey", "kms:cmk:createDataKey", "kms:cmk:list"}
	if got := targetActions(targets); !slices.Equal(got, wantImp) {
		t.Fatalf("import targets = %v, want %v", got, wantImp)
	}
	b.mustAdmin(http.MethodPost, "/_weistack/approvals/"+id+"/approve", `{"shown":"`+shown+`"}`)
	if status, out = b.do(b.user, http.MethodPost, base+"/keypairs/private-key/import", impOther); status != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
		t.Fatalf("import different body = %d %s, want 403 %s", status, out, approval.CodeNeeded)
	}
	if status, out = b.do(b.user, http.MethodPost, base+"/keypairs/private-key/import", impBody); status != http.StatusOK {
		t.Fatalf("import approved = %d %s, want 200", status, out)
	}
	if status, out = b.do(b.user, http.MethodPost, base+"/keypairs/private-key/import", impBody); status != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
		t.Fatalf("import replay twice = %d %s, want 403 %s", status, out, approval.CodeNeeded)
	}

	// 4. ExportPrivateKey with KMS protection: one approval (not two), once.
	b.rules.set(t, "kps:SSHKeyPair:exportPrivateKey")
	expBody := `{"keypair":{"name":"kp-kms-create"}}`
	expOther := `{"keypair":{"name":"kp-imp"}}`
	status, out = b.do(b.user, http.MethodPost, base+"/keypairs/private-key/export", expBody)
	if status != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
		t.Fatalf("export first = %d %s, want 403 %s", status, out, approval.CodeNeeded)
	}
	id, shown, targets = b.approvalDetails(out)
	wantExp := []string{"kps:SSHKeyPair:exportPrivateKey", "kms:cmk:decryptDataKey"}
	if got := targetActions(targets); !slices.Equal(got, wantExp) {
		t.Fatalf("export targets = %v, want %v", got, wantExp)
	}
	b.mustAdmin(http.MethodPost, "/_weistack/approvals/"+id+"/approve", `{"shown":"`+shown+`"}`)
	if status, out = b.do(b.user, http.MethodPost, base+"/keypairs/private-key/export", expOther); status != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
		t.Fatalf("export different body = %d %s, want 403 %s", status, out, approval.CodeNeeded)
	}
	if status, out = b.do(b.user, http.MethodPost, base+"/keypairs/private-key/export", expBody); status != http.StatusOK {
		t.Fatalf("export approved = %d %s, want 200", status, out)
	}
	if status, out = b.do(b.user, http.MethodPost, base+"/keypairs/private-key/export", expBody); status != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
		t.Fatalf("export replay twice = %d %s, want 403 %s", status, out, approval.CodeNeeded)
	}

	// The key's own rule asks once too, and not again when the key is used.
	b.rules.set(t, "kms:cmk:decryptDataKey")
	_, out = b.do(b.user, http.MethodPost, base+"/keypairs/private-key/export", expBody)
	id, shown, _ = b.approvalDetails(out)
	b.mustAdmin(http.MethodPost, "/_weistack/approvals/"+id+"/approve", `{"shown":"`+shown+`"}`)
	if status, out = b.do(b.user, http.MethodPost, base+"/keypairs/private-key/export", expBody); status != http.StatusOK {
		t.Fatalf("export approved under the key's rule = %d %s, want 200", status, out)
	}
	b.rules.set(t, "kps:SSHKeyPair:exportPrivateKey")

	// 5. BatchExportPrivateKey with KMS protection: one approval, once.
	batchExpBody := `[{"keypair":{"name":"kp-kms-create"}},{"keypair":{"name":"kp-imp"}}]`
	status, out = b.do(b.user, http.MethodPost, base+"/keypairs/private-key/batch-export", batchExpBody)
	if status != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
		t.Fatalf("batch export first = %d %s, want 403 %s", status, out, approval.CodeNeeded)
	}
	id, shown, targets = b.approvalDetails(out)
	if got := targetActions(targets); !slices.Contains(got, "kps:SSHKeyPair:exportPrivateKey") || !slices.Contains(got, "kms:cmk:decryptDataKey") {
		t.Fatalf("batch export targets = %v", got)
	}
	b.mustAdmin(http.MethodPost, "/_weistack/approvals/"+id+"/approve", `{"shown":"`+shown+`"}`)
	if status, out = b.do(b.user, http.MethodPost, base+"/keypairs/private-key/batch-export", batchExpBody); status != http.StatusOK {
		t.Fatalf("batch export approved = %d %s, want 200", status, out)
	}
	if status, out = b.do(b.user, http.MethodPost, base+"/keypairs/private-key/batch-export", batchExpBody); status != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
		t.Fatalf("batch export replay twice = %d %s, want 403 %s", status, out, approval.CodeNeeded)
	}

	// 6. BatchImportKeypair with KMS protection: one approval under kms:cmk:list rule.
	b.rules.set(t, "kms:cmk:list")
	batchImpBody := `[{"keypair":{"name":"kp-batch-kms","key_protection":{"encryption":{"type":"kms","kms_key_id":"` + keyID + `"}}}}]`
	status, out = b.do(b.user, http.MethodPost, base+"/keypairs/batch-import", batchImpBody)
	if status != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
		t.Fatalf("batch import first = %d %s, want 403 %s", status, out, approval.CodeNeeded)
	}
	id, shown, targets = b.approvalDetails(out)
	if got := targetActions(targets); !slices.Equal(got, wantActions) {
		t.Fatalf("batch import targets = %v, want %v", got, wantActions)
	}
	b.mustAdmin(http.MethodPost, "/_weistack/approvals/"+id+"/approve", `{"shown":"`+shown+`"}`)
	if status, out = b.do(b.user, http.MethodPost, base+"/keypairs/batch-import", batchImpBody); status != http.StatusOK {
		t.Fatalf("batch import approved = %d %s, want 200", status, out)
	}

	// 7. Calling kms:cmk:list alone still gets WeiStack.0904 (no pinned target).
	if status, out = b.do(b.user, http.MethodPost, "/kms/v1.0/"+approvalProject+"/kms/list-keys", `{}`); status != http.StatusForbidden || !strings.Contains(out, approval.CodeUnavailable) {
		t.Fatalf("standalone kms:cmk:list = %d %s, want 403 %s", status, out, approval.CodeUnavailable)
	}
}

// A batch item whose KMS key does not exist fails alone. It is not sealed
// with the default key instead, which would be made for it.
func TestBatchImportWithAnUnknownKMSKey(t *testing.T) {
	t.Parallel()
	b := newApprovalBench(t)
	keyID := jsonField(t, b.adminOp("kms.CreateKey", `{"key_alias":"batch-key"}`, ""), "key_info", "key_id")
	keys := func() string {
		return b.mustAdmin(http.MethodPost, "/kms/v1.0/"+approvalProject+"/kms/list-keys", `{}`)
	}
	before := keys()
	item := func(name, key string) string {
		return `{"keypair":{"name":"` + name + `","key_protection":{"encryption":{"type":"kms","kms_key_id":"` + key + `"}}}}`
	}
	status, out := b.do(b.user, http.MethodPost, "/kms/v3/"+approvalProject+"/keypairs/batch-import",
		"["+item("good", keyID)+","+item("bad", "00000000-0000-4000-8000-000000000000")+"]")
	var got struct {
		Failed []struct {
			Name string `json:"keypair_name"`
		} `json:"failed_keypairs"`
		Succeeded []struct {
			Keypair struct {
				Name string `json:"name"`
			} `json:"keypair"`
		} `json:"succeeded_keypairs"`
	}
	if err := json.Unmarshal([]byte(out), &got); status != http.StatusOK || err != nil {
		t.Fatalf("batch import = %d %v", status, err)
	}
	if len(got.Failed) != 1 || got.Failed[0].Name != "bad" || len(got.Succeeded) != 1 || got.Succeeded[0].Keypair.Name != "good" {
		t.Errorf("failed %+v, succeeded %+v; want bad and good", got.Failed, got.Succeeded)
	}
	if after := keys(); after != before {
		t.Errorf("the keys changed\nbefore: %s\nafter:  %s", before, after)
	}
}
