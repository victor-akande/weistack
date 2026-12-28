package obs

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Another service's write lands as an ordinary object of the account's
// bucket, and only there.
func TestWriteObject(t *testing.T) {
	t.Parallel()
	acct := identity.Account{ID: "0123456789abcdef0123456789abcdef", Name: identity.AccountName}
	keys := identity.NewDirectory(acct, identity.Credentials{AccessKey: "ADMINKEY000000000000", SecretKey: "s"})
	e := newEnvDir(t, store.NewMemory(), t.TempDir(), keys)
	const admin, stranger = "OBS ADMINKEY000000000000:c2ln", "OBS AKSTRANGER:c2ln"
	ctx := context.Background()
	mustStatus(t, e.as(t, admin, http.MethodPut, "/logs"), http.StatusOK)
	mustStatus(t, e.as(t, stranger, http.MethodPut, "/keyless"), http.StatusOK)

	if err := e.svc.WriteObject(ctx, acct.ID, "logs", "RMSLogs/a/b.json.gz", []byte("gz"), "application/gzip", false); err != nil {
		t.Fatal(err)
	}
	got := e.as(t, admin, http.MethodGet, "/logs/RMSLogs/a/b.json.gz")
	if got.Status != http.StatusOK || got.Body != "gz" || got.Header.Get("Content-Type") != "application/gzip" {
		t.Fatalf("reading the delivered object: %d %q %q", got.Status, got.Body, got.Header.Get("Content-Type"))
	}
	if list := e.as(t, admin, http.MethodGet, "/logs"); !strings.Contains(list.Body, "<Key>RMSLogs/a/b.json.gz</Key>") {
		t.Fatalf("the object is not listed: %s", list.Body)
	}
	// Writing again replaces it.
	if err := e.svc.WriteObject(ctx, acct.ID, "logs", "RMSLogs/a/b.json.gz", []byte("v2"), "", false); err != nil {
		t.Fatal(err)
	}
	if got := e.as(t, admin, http.MethodGet, "/logs/RMSLogs/a/b.json.gz"); got.Body != "v2" {
		t.Fatalf("after overwrite: %q", got.Body)
	}

	for _, tc := range []struct {
		name, account, bucket string
		keyless               bool
		want                  error
	}{
		{"no such bucket", acct.ID, "gone", false, ErrBucketGone},
		{"another account's bucket", "fedcba9876543210fedcba9876543210", "logs", false, ErrNotAccountBucket},
		{"no account", "", "logs", false, ErrNotAccountBucket},
		{"a keyless bucket under enforce", acct.ID, "keyless", false, ErrNotAccountBucket},
	} {
		if err := e.svc.WriteObject(ctx, tc.account, tc.bucket, "k", []byte("x"), "", tc.keyless); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
	// In accept, a keyless bucket counts as no other account's.
	if err := e.svc.WriteObject(ctx, acct.ID, "keyless", "k", []byte("x"), "", true); err != nil {
		t.Errorf("a keyless bucket in accept: %v", err)
	}
	if got := e.as(t, stranger, http.MethodGet, "/keyless/k"); got.Body != "x" {
		t.Errorf("the keyless bucket's owner reading it: %d %q", got.Status, got.Body)
	}

	// A bucket that encrypts with a KMS key by default is refused.
	b, err := e.svc.buckets().Get(ctx, "logs")
	if err != nil {
		t.Fatal(err)
	}
	b.Encryption = &bucketSSE{Algorithm: sseKMS, KeyID: "k"}
	if err := e.svc.buckets().Put(ctx, "logs", b); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.WriteObject(ctx, acct.ID, "logs", "k", []byte("x"), "", false); !errors.Is(err, ErrBucketKMS) {
		t.Errorf("a KMS bucket: %v", err)
	}
	if err := e.svc.WriteObject(ctx, acct.ID, "logs", strings.Repeat("k", maxKeyBytes+1), []byte("x"), "", false); err == nil {
		t.Error("an over-long key was written")
	}
}

// A delivery does not reach a bucket that the same account deleted and made
// again, at the same moment, while the body was being stored.
func TestWriteObjectDoesNotReachARemadeBucket(t *testing.T) {
	t.Parallel()
	acct := identity.Account{ID: "0123456789abcdef0123456789abcdef", Name: identity.AccountName}
	keys := identity.NewDirectory(acct, identity.Credentials{AccessKey: "ADMINKEY000000000000", SecretKey: "s"})
	e := newEnvDir(t, store.NewMemory(), t.TempDir(), keys)
	const admin = "OBS ADMINKEY000000000000:c2ln"
	mustStatus(t, e.as(t, admin, http.MethodPut, "/logs"), http.StatusOK)
	stored := false
	e.svc.now = func() time.Time { // called once the body is stored
		if !stored {
			stored = true
			mustStatus(t, e.as(t, admin, http.MethodDelete, "/logs"), http.StatusNoContent)
			mustStatus(t, e.as(t, admin, http.MethodPut, "/logs"), http.StatusOK)
		}
		return testEpoch
	}
	if err := e.svc.WriteObject(t.Context(), acct.ID, "logs", "k", []byte("late"), "", false); !errors.Is(err, ErrNotAccountBucket) {
		t.Errorf("err = %v, want %v", err, ErrNotAccountBucket)
	}
	if got := e.as(t, admin, http.MethodGet, "/logs/k"); !stored || got.Status != http.StatusNotFound {
		t.Errorf("the new bucket's object = %d", got.Status)
	}
	wantBlobs(t, e, 0)
}
