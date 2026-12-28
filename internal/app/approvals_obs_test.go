package app

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/approval"
)

// Creating a new bucket with an encryption header can be approved once under a
// rule on obs:bucket:putEncryptionConfiguration or obs:bucket:createBucket,
// while putEncryptionConfiguration alone on a missing bucket stays 0904.
func TestOBSCreateBucketWithEncryptionApproval(t *testing.T) {
	t.Parallel()
	b := newApprovalBench(t)

	for _, tc := range []struct {
		rule   string
		bucket string
	}{
		{"obs:bucket:putEncryptionConfiguration", "enc-new-rule-enc"},
		{"obs:bucket:createBucket", "enc-new-rule-create"},
	} {
		b.rules.set(t, tc.rule)
		path := "/obs/" + tc.bucket
		status, out := b.do(b.user, http.MethodPut, path, "", "x-obs-server-side-encryption", "AES256")
		if status != http.StatusForbidden || !strings.Contains(out, approval.CodeNeeded) {
			t.Fatalf("create %s under %s = %d %s, want 403 %s", tc.bucket, tc.rule, status, out, approval.CodeNeeded)
		}
		id, shown, targets := b.approvalDetails(out)
		want := []string{"obs:bucket:createBucket", "obs:bucket:putEncryptionConfiguration"}
		if got := targetActions(targets); !slices.Equal(got, want) {
			t.Fatalf("create %s targets = %v, want %v", tc.bucket, got, want)
		}
		// Bucket must not exist before approval.
		if headStatus, _ := b.do(b.admin, http.MethodHead, path, ""); headStatus != http.StatusNotFound {
			t.Fatalf("bucket %s existed before approval: %d", tc.bucket, headStatus)
		}

		// Approving once lets the exact same request succeed and applies AES256.
		b.mustAdmin(http.MethodPost, "/_weistack/approvals/"+id+"/approve", `{"shown":"`+shown+`"}`)
		if status, out = b.do(b.user, http.MethodPut, path, "", "x-obs-server-side-encryption", "AES256"); status != http.StatusOK {
			t.Fatalf("approved create %s = %d %s, want 200", tc.bucket, status, out)
		}
		encOut := b.mustAdmin(http.MethodGet, path+"?encryption", "")
		if !strings.Contains(encOut, "AES256") {
			t.Errorf("bucket %s encryption = %s, want AES256", tc.bucket, encOut)
		}
	}

	// putEncryptionConfiguration alone on a missing bucket stays WeiStack.0904.
	b.rules.set(t, "obs:bucket:putEncryptionConfiguration")
	encXML := `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`
	if status, out := b.do(b.user, http.MethodPut, "/obs/missing-bkt?encryption", encXML); status != http.StatusForbidden || !strings.Contains(out, approval.CodeUnavailable) {
		t.Fatalf("putEncryption on missing bucket = %d %s, want 403 %s", status, out, approval.CodeUnavailable)
	}
}
