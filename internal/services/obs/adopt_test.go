package obs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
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
		if b.Status != adoption.Adopted || b.AdoptedBy != adoptPrimary.ID || b.AdoptedAt == nil {
			t.Errorf("adopted %+v", b)
		}
	}
	return names
}

// preview returns the status of each bucket a preview shows.
func (e *env) preview(t *testing.T, names ...string) map[string]adoption.Status {
	t.Helper()
	got, err := e.svc.PreviewAdoption(context.Background(), names)
	if err != nil {
		t.Fatalf("PreviewAdoption(%v): %v", names, err)
	}
	out := map[string]adoption.Status{}
	for _, b := range got {
		if b.Reason == "" {
			t.Errorf("no reason: %+v", b)
		}
		out[b.Name] = b.Status
	}
	return out
}

func wantPreview(t *testing.T, got, want map[string]adoption.Status) {
	t.Helper()
	if !maps.Equal(got, want) {
		t.Errorf("preview = %v, want %v", got, want)
	}
}

func TestAdoptAll(t *testing.T) {
	t.Parallel()
	e, keys := newAdoptEnv(t, store.NewMemory())
	registerLate(t, keys)

	want := []string{"nobody-bucket", "stranger-bucket"}
	wantPreview(t, e.preview(t), map[string]adoption.Status{
		"nobody-bucket": adoption.WouldAdopt, "stranger-bucket": adoption.WouldAdopt, "late-bucket": adoption.KeyActive,
	})
	wantError(t, e.as(t, adoptAdmin, http.MethodGet, "/nobody-bucket"), http.StatusForbidden, "AccessDenied")

	if got := e.adopt(t, adoption.Request{All: true}); !slices.Equal(got, want) {
		t.Fatalf("adopted %v, want %v", got, want)
	}
	if got := e.adopt(t, adoption.Request{All: true}); len(got) != 0 {
		t.Errorf("a second run adopted %v", got)
	}
	wantPreview(t, e.preview(t), map[string]adoption.Status{
		"nobody-bucket": adoption.Adopted, "stranger-bucket": adoption.Adopted, "late-bucket": adoption.KeyActive,
	})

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
	e.svc.keyHeld = func(_ store.Reader, ak string) (bool, error) { return ak == held, nil }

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
	wantPreview(t, e.preview(t, "gone-bucket", "own-bucket", "late-bucket", "held-bucket", "stranger-bucket", "nobody-bucket"),
		map[string]adoption.Status{
			"gone-bucket": adoption.NotFound, "own-bucket": adoption.AccountOwned, "late-bucket": adoption.KeyActive,
			"held-bucket": adoption.KeyInactive, "stranger-bucket": adoption.Adopted, "nobody-bucket": adoption.WouldAdopt,
		})
	failed := errors.New("reading IAM's keys")
	e.svc.keyHeld = func(store.Reader, string) (bool, error) { return false, failed }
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

// A preview writes nothing: it works on a store that refuses every write.
func TestPreviewAdoptionOnlyReads(t *testing.T) {
	t.Parallel()
	e, _ := newAdoptEnv(t, store.NewMemory())
	before, err := e.store.Dump(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	e.svc.store = readOnly{e.store}
	if got := e.preview(t); len(got) != 3 {
		t.Errorf("preview = %v, want 3 buckets", got)
	}
	after, err := e.store.Dump(context.Background())
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Errorf("the store changed, %v", err)
	}
}

// readOnly is a store without its writes: calling one panics.
type readOnly struct{ s store.Store }

func (r readOnly) Get(ctx context.Context, sc store.Scope, id string) (store.Record, error) {
	return r.s.Get(ctx, sc, id)
}
func (r readOnly) List(ctx context.Context, sc store.Scope) ([]store.Record, error) {
	return r.s.List(ctx, sc)
}
func (r readOnly) Any(ctx context.Context, sc store.Scope) (bool, error)       { return r.s.Any(ctx, sc) }
func (r readOnly) Dump(ctx context.Context) (map[string][]store.Record, error) { return r.s.Dump(ctx) }
func (r readOnly) Scopes(ctx context.Context, kind string) ([]store.Scope, error) {
	return r.s.Scopes(ctx, kind)
}
func (readOnly) Create(context.Context, store.Scope, string, []byte) (store.Record, error) {
	panic("Create")
}
func (readOnly) Put(context.Context, store.Scope, string, []byte) (store.Record, error) {
	panic("Put")
}
func (readOnly) CompareAndSwap(context.Context, store.Scope, string, uint64, []byte) (store.Record, error) {
	panic("CompareAndSwap")
}
func (readOnly) Delete(context.Context, store.Scope, string) error    { panic("Delete") }
func (readOnly) UpdateTx(context.Context, func(store.Tx) error) error { panic("UpdateTx") }
func (readOnly) Reset(context.Context) error                          { panic("Reset") }
func (readOnly) Close() error                                         { panic("Close") }

// Announce comes before any write, and its error stops the adoption.
func TestAdoptAnnouncesFirst(t *testing.T) {
	t.Parallel()
	e, _ := newAdoptEnv(t, store.NewMemory())
	failed := errors.New("the audit log is full")
	req := adoption.Request{Account: adoptPrimary.ID, All: true}
	req.Announce = func(got []adoption.Bucket) error {
		if len(got) != 3 {
			t.Errorf("announced %+v, want 3 buckets", got)
		}
		return failed
	}
	if _, err := e.svc.AdoptBuckets(context.Background(), req); !errors.Is(err, failed) {
		t.Fatalf("err = %v, want Announce's", err)
	}
	for name, st := range e.preview(t) {
		if st != adoption.WouldAdopt {
			t.Errorf("%s is %s after a failed adoption", name, st)
		}
	}
	req.Announce = nil
	if got := e.adopt(t, req); len(got) != 3 {
		t.Errorf("a re-run adopted %v, want all 3", got)
	}
}

// heldKeys is where these tests keep the keys IAM would hold.
var heldKeys = store.Scope{Region: globalRegion, ProjectID: store.Global, Kind: "test.key"}

func keyRecorded(r store.Reader, ak string) (bool, error) {
	_, err := r.Get(heldKeys, ak)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// An account gets the key, inactive, after the adoption looked and before
// it writes: it must look again as it writes, and adopt nothing.
func TestAdoptRechecksHeldKeysAtTheWrite(t *testing.T) {
	t.Parallel()
	e, _ := newAdoptEnv(t, store.NewMemory())
	e.svc.keyHeld = keyRecorded
	_, err := e.svc.AdoptBuckets(context.Background(), adoption.Request{
		Account: adoptPrimary.ID, Buckets: []string{"nobody-bucket", "stranger-bucket"},
		Announce: func([]adoption.Bucket) error {
			_, err := e.store.Create(context.Background(), heldKeys, "AKSTRANGER", []byte("{}"))
			return err
		},
	})
	if !errors.Is(err, adoption.ErrRefused) {
		t.Errorf("err = %v, want ErrRefused", err)
	}
	wantPreview(t, e.preview(t, "nobody-bucket", "stranger-bucket"), map[string]adoption.Status{
		"nobody-bucket": adoption.WouldAdopt, "stranger-bucket": adoption.KeyInactive,
	})
}

// The same race with real concurrency, on both stores: a key recorded
// while its bucket was not adopted keeps the bucket from being adopted,
// whatever the timing.
func TestAdoptRacesWithAKey(t *testing.T) {
	t.Parallel()
	bolt, err := store.OpenBolt(filepath.Join(t.TempDir(), "race.db"))
	if err != nil {
		t.Fatal(err)
	}
	for name, st := range map[string]store.Store{"memory": store.NewMemory(), "bolt": bolt} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rounds := 300
			if name == "bolt" {
				rounds = 30 // each write is synced to disk
			}
			ctx := context.Background()
			e, _ := newAdoptEnv(t, st)
			e.svc.keyHeld = keyRecorded
			for i := range rounds {
				bucket, key := fmt.Sprintf("race-%d", i), fmt.Sprintf("AKRACE%d", i)
				if _, err := e.svc.CreateBucket(ctx, key, testRegion, bucket); err != nil {
					t.Fatal(err)
				}
				var (
					wg       sync.WaitGroup
					adoptErr error
					first    bool // the key was recorded before the adoption
				)
				looked, recorded := make(chan struct{}), make(chan struct{})
				wg.Go(func() {
					_, adoptErr = e.svc.AdoptBuckets(ctx, adoption.Request{
						Account: adoptPrimary.ID, Buckets: []string{bucket},
						// The key's writer starts once the adoption has looked.
						// Every other round it wins; in the rest either may.
						Announce: func([]adoption.Bucket) error {
							close(looked)
							if i%2 == 0 {
								<-recorded
							}
							return nil
						},
					})
				})
				wg.Go(func() {
					defer close(recorded)
					<-looked
					err := st.UpdateTx(ctx, func(tx store.Tx) error {
						b, err := readBucket(tx, bucket)
						if err != nil {
							return err
						}
						first = b.AdoptedBy == ""
						_, err = tx.Put(heldKeys, key, []byte("{}"))
						return err
					})
					if err != nil {
						t.Error(err)
					}
				})
				wg.Wait()
				b, err := e.svc.buckets().Get(ctx, bucket)
				if err != nil {
					t.Fatal(err)
				}
				if adopted := b.AdoptedBy != ""; adopted == first || adopted != (adoptErr == nil) {
					t.Fatalf("round %d: key first %v, adopted %v, err %v", i, first, adopted, adoptErr)
				}
			}
		})
	}
}
