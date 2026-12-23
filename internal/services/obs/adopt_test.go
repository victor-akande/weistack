package obs

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/adoption"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/quota"
	"github.com/victor-akande/weistack/internal/core/store"
)

const (
	adoptAdmin    = "OBS ADMINKEY000000000000:c2ln"
	adoptStranger = "OBS AKSTRANGER:c2ln"
	adoptLate     = "OBS LATEKEY0000000000000:c2ln"
)

var (
	adoptPrimary = identity.Account{ID: "0123456789abcdef0123456789abcdef", Name: identity.AccountName}
	adoptOther   = identity.Account{ID: "fedcba9876543210fedcba9876543210", Name: "partner"}
)

// newAdoptEnv has four buckets: "own", the primary account's; "nobody",
// made by an unsigned request; "stranger", by an unknown key; and "late",
// by a key that is unknown until registerLate.
func newAdoptEnv(t *testing.T, st store.Store) (*env, *identity.Directory) {
	t.Helper()
	keys := identity.NewDirectory(adoptPrimary, identity.Credentials{AccessKey: "ADMINKEY000000000000", SecretKey: "s"})
	e := newEnvDir(t, st, t.TempDir(), keys)
	for name, as := range map[string]string{"own": adoptAdmin, "nobody": "", "stranger": adoptStranger, "late": adoptLate} {
		mustStatus(t, e.as(t, as, http.MethodPut, "/"+name+"-bucket"), http.StatusOK)
	}
	return e, keys
}

// registerLate makes LATEKEY the root key of a second account.
func registerLate(t *testing.T, keys *identity.Directory) {
	t.Helper()
	if err := keys.AddAccount(adoptOther, identity.Credentials{AccessKey: "LATEKEY0000000000000", SecretKey: "PARTNERSECRET0000000"}); err != nil {
		t.Fatal(err)
	}
}

func (e *env) adopt(t *testing.T, req adoption.Request) []string {
	t.Helper()
	req.Account = adoptPrimary.ID
	got, err := e.svc.AdoptBuckets(context.Background(), req)
	if err != nil {
		t.Fatalf("AdoptBuckets(%+v): %v", req, err)
	}
	names := make([]string, 0, len(got))
	for _, b := range got {
		names = append(names, b.Name)
		if (b.AdoptedBy == "") != req.DryRun || (b.AdoptedAt == nil) != req.DryRun {
			t.Errorf("dry run %v, but %+v", req.DryRun, b)
		}
	}
	return names
}

func TestAdoptAll(t *testing.T) {
	t.Parallel()
	e, keys := newAdoptEnv(t, store.NewMemory())
	registerLate(t, keys)

	want := []string{"nobody-bucket", "stranger-bucket"}
	if got := e.adopt(t, adoption.Request{All: true, DryRun: true}); !slices.Equal(got, want) {
		t.Fatalf("dry run = %v, want %v", got, want)
	}
	wantError(t, e.as(t, adoptAdmin, http.MethodGet, "/nobody-bucket"), http.StatusForbidden, "AccessDenied")

	if got := e.adopt(t, adoption.Request{All: true}); !slices.Equal(got, want) {
		t.Fatalf("adopted %v, want %v", got, want)
	}
	if got := e.adopt(t, adoption.Request{All: true}); len(got) != 0 {
		t.Errorf("a second run adopted %v", got)
	}

	// The buckets are the account's, listed once; the stored owner stays.
	list := e.as(t, adoptAdmin, http.MethodGet, "/")
	for _, name := range append(want, "own-bucket") {
		if n := strings.Count(list.Body, "<Name>"+name+"</Name>"); n != 1 {
			t.Errorf("%s is listed %d times: %s", name, n, list.Body)
		}
	}
	if strings.Contains(list.Body, "late-bucket") {
		t.Errorf("a second account's bucket is listed: %s", list.Body)
	}
	for name, owner := range map[string]string{"nobody-bucket": anonymous, "stranger-bucket": "AKSTRANGER"} {
		b, err := e.svc.buckets().Get(context.Background(), name)
		if err != nil || b.Owner != owner || b.AdoptedBy != adoptPrimary.ID || b.AdoptedAt == nil {
			t.Errorf("%s = %+v, %v", name, b, err)
		}
	}
	// Whoever made them has lost them, in accept mode too.
	wantError(t, e.as(t, "", http.MethodGet, "/nobody-bucket"), http.StatusForbidden, "AccessDenied")
	wantError(t, e.as(t, adoptStranger, http.MethodGet, "/stranger-bucket"), http.StatusForbidden, "AccessDenied")
	if got := e.as(t, adoptStranger, http.MethodGet, "/"); strings.Contains(got.Body, "stranger-bucket") {
		t.Errorf("still listed for its maker: %s", got.Body)
	}
}

func TestAdoptRefuses(t *testing.T) {
	t.Parallel()
	e, keys := newAdoptEnv(t, store.NewMemory())
	registerLate(t, keys)
	e.adopt(t, adoption.Request{Buckets: []string{"stranger-bucket"}})
	held := "AKSTRANGER2"
	mustStatus(t, e.as(t, "OBS "+held+":c2ln", http.MethodPut, "/held-bucket"), http.StatusOK)
	e.svc.keyHeld = func(_ context.Context, ak string) (bool, error) { return ak == held, nil }

	for _, tc := range []struct {
		bucket string
		want   error
	}{
		{"gone-bucket", adoption.ErrNotFound},
		{"own-bucket", adoption.ErrRefused},
		{"late-bucket", adoption.ErrRefused},     // its key became an account's
		{"held-bucket", adoption.ErrRefused},     // its key is an account's inactive one
		{"stranger-bucket", adoption.ErrRefused}, // adopted already
	} {
		// One that cannot be adopted stops the others.
		_, err := e.svc.AdoptBuckets(context.Background(), adoption.Request{
			Account: adoptPrimary.ID, Buckets: []string{"nobody-bucket", tc.bucket},
		})
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.bucket, err, tc.want)
		}
	}
	mustStatus(t, e.as(t, adoptAdmin, http.MethodHead, "/nobody-bucket"), http.StatusForbidden)
	if got, want := e.adopt(t, adoption.Request{All: true, DryRun: true}), []string{"nobody-bucket"}; !slices.Equal(got, want) {
		t.Errorf("all = %v, want %v", got, want)
	}
	failed := errors.New("reading IAM's keys")
	e.svc.keyHeld = func(context.Context, string) (bool, error) { return false, failed }
	if _, err := e.svc.AdoptBuckets(context.Background(), adoption.Request{Account: adoptPrimary.ID, All: true}); !errors.Is(err, failed) {
		t.Errorf("when keys cannot be read: %v", err)
	}
}

// A key that becomes another account's after the adoption takes nothing.
func TestAdoptionOutlivesTheKey(t *testing.T) {
	t.Parallel()
	e, keys := newAdoptEnv(t, store.NewMemory())
	e.adopt(t, adoption.Request{Buckets: []string{"late-bucket", "late-bucket"}})
	registerLate(t, keys)

	ctx := context.Background()
	wantError(t, e.as(t, adoptLate, http.MethodGet, "/late-bucket"), http.StatusForbidden, "AccessDenied")
	mustStatus(t, e.as(t, adoptAdmin, http.MethodGet, "/late-bucket"), http.StatusOK)
	if account, ok, err := e.svc.BucketAccount(ctx, "late-bucket"); account != adoptPrimary.ID || !ok || err != nil {
		t.Errorf("BucketAccount = %q, %v, %v", account, ok, err)
	}
	if err := e.svc.WriteObject(ctx, adoptPrimary.ID, "late-bucket", "k", []byte("x"), "", false); err != nil {
		t.Errorf("a delivery of the primary account: %v", err)
	}
	if err := e.svc.WriteObject(ctx, adoptOther.ID, "late-bucket", "k", []byte("x"), "", true); !errors.Is(err, ErrNotAccountBucket) {
		t.Errorf("a delivery of the key's account: %v", err)
	}
	err := e.svc.ReportResources(ctx, func(r inventory.Resource) error {
		if r.ID == "late-bucket" && r.AccountID != adoptPrimary.ID {
			t.Errorf("the inventory gives it to %q", r.AccountID)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Every kind of operation works on an adopted bucket and its old objects.
func TestAdoptedBucketOperations(t *testing.T) {
	t.Parallel()
	e, _ := newAdoptEnv(t, store.NewMemory())
	mustStatus(t, e.do(t, req{Method: http.MethodPut, Path: "/nobody-bucket/old", Body: "old"}), http.StatusOK)
	e.adopt(t, adoption.Request{Buckets: []string{"nobody-bucket"}})

	if got := e.as(t, adoptAdmin, http.MethodGet, "/nobody-bucket/old"); got.Status != http.StatusOK || got.Body != "old" {
		t.Fatalf("the old object: %d %q", got.Status, got.Body)
	}
	if acl := e.as(t, adoptAdmin, http.MethodGet, "/nobody-bucket?acl"); !strings.Contains(acl.Body, "<ID>"+adoptPrimary.ID+"</ID>") {
		t.Errorf("acl = %s", acl.Body)
	}
	mustStatus(t, e.do(t, req{Method: http.MethodPut, Path: "/own-bucket/copy", Auth: adoptAdmin,
		Headers: map[string]string{"x-obs-copy-source": "/nobody-bucket/old"}}), http.StatusOK)
	wantError(t, e.do(t, req{Method: http.MethodPut, Path: "/stranger-bucket/copy", Auth: adoptStranger,
		Headers: map[string]string{"x-obs-copy-source": "/nobody-bucket/old"}}), http.StatusForbidden, "AccessDenied")
	mustStatus(t, e.as(t, adoptAdmin, http.MethodPost, "/nobody-bucket/big?uploads"), http.StatusOK)
	wantError(t, e.as(t, adoptAdmin, http.MethodPut, "/nobody-bucket"), http.StatusConflict, "BucketAlreadyOwnedByYou")
	wantError(t, e.as(t, "", http.MethodPut, "/nobody-bucket"), http.StatusConflict, "BucketAlreadyExists")

	// Default encryption rewrites the record and keeps the adoption.
	mustStatus(t, e.do(t, req{Method: http.MethodPut, Path: "/nobody-bucket?encryption", Auth: adoptAdmin,
		Body: `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`}), http.StatusOK)
	if b, err := e.svc.buckets().Get(context.Background(), "nobody-bucket"); err != nil || b.AdoptedBy == "" || b.Encryption == nil {
		t.Errorf("after setting encryption: %+v, %v", b, err)
	}
	wantError(t, e.as(t, adoptAdmin, http.MethodDelete, "/nobody-bucket"), http.StatusConflict, "BucketNotEmpty")

	// Deleted, its name is free, and a new bucket is its maker's again.
	e.adopt(t, adoption.Request{Buckets: []string{"stranger-bucket"}})
	mustStatus(t, e.as(t, adoptAdmin, http.MethodDelete, "/stranger-bucket"), http.StatusNoContent)
	mustStatus(t, e.as(t, adoptStranger, http.MethodPut, "/stranger-bucket"), http.StatusOK)
	mustStatus(t, e.as(t, adoptStranger, http.MethodGet, "/stranger-bucket"), http.StatusOK)
}

// Adoption is not refused by the quota, and what it adopts counts.
func TestAdoptedBucketsCountInTheQuota(t *testing.T) {
	t.Parallel()
	e, _ := newAdoptEnv(t, store.NewMemory())
	limit := 2
	e.svc.quotas = quota.For(map[quota.Key]int{quota.OBSBuckets: limit})
	if got := e.adopt(t, adoption.Request{All: true}); len(got) <= limit {
		t.Fatalf("adopted %v, want more than %d", got, limit)
	}
	wantError(t, e.as(t, adoptAdmin, http.MethodPut, "/one-more"), http.StatusBadRequest, "TooManyBuckets")
}

// A bucket nobody adopted is stored exactly as before.
func TestBucketRecordWithoutAdoption(t *testing.T) {
	t.Parallel()
	raw, err := json.Marshal(Bucket{Name: "b", Owner: anonymous})
	if err != nil || strings.Contains(string(raw), "adopted") {
		t.Errorf("record = %s, %v", raw, err)
	}
}
