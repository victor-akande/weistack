package obs

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/store"
)

// leave stores an object and an upload with a part under a bucket's name,
// whether or not the bucket exists, as an earlier release could.
func (e *env) leave(t *testing.T, bucket, prefix string) (blobs []string) {
	t.Helper()
	for _, part := range []string{"object", "part"} {
		id := e.svc.ids.UUID()
		if _, _, err := e.svc.blobs.put(id, strings.NewReader(prefix+" "+part)); err != nil {
			t.Fatal(err)
		}
		blobs = append(blobs, id)
	}
	if err := e.svc.objects(bucket).Put(t.Context(), prefix+"-object", Object{Key: prefix + "-object", Blob: blobs[0], Size: 1}); err != nil {
		t.Fatal(err)
	}
	u := Upload{ID: strings.ToUpper(prefix), Key: "k", Parts: map[int]Part{1: {Blob: blobs[1], Size: 1}}, Completing: true}
	if err := e.svc.uploads(bucket).Put(t.Context(), u.ID, u); err != nil {
		t.Fatal(err)
	}
	return blobs
}

// held counts the records stored under a bucket's name.
func (e *env) held(t *testing.T, bucket string) int {
	t.Helper()
	objects, err := e.svc.objects(bucket).List(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	uploads, err := e.svc.uploads(bucket).List(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return len(objects) + len(uploads)
}

func (e *env) hasBlob(id string) bool {
	f, err := e.svc.blobs.open(id)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

// Earlier releases could leave objects and uploads of a deleted bucket
// behind. A new bucket of that name does not show them, and buckets that
// exist, or have a similar name, keep all of theirs.
func TestNewBucketHasNoLeftovers(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	gone := e.leave(t, "a-b", "gone")
	var kept []string
	for _, name := range []string{"a-b-c", "a-b.c", "aa-b"} {
		kept = append(kept, e.leave(t, name, "similar")...)
	}
	e.bucket(t, "exists")
	e.bucket(t, "adopted")
	kept = append(append(kept, e.leave(t, "exists", "own")...), e.leave(t, "adopted", "own")...)
	if _, err := e.svc.buckets().Update(t.Context(), "adopted", func(b *Bucket) error { b.AdoptedBy = "acct"; return nil }); err != nil {
		t.Fatal(err)
	}
	// A leftover that names the body of an existing bucket's object.
	if err := e.svc.objects("a-b").Put(t.Context(), "shared", Object{Key: "shared", Blob: kept[len(kept)-2]}); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"exists", "adopted"} {
		for _, who := range []string{alice, bob} {
			mustStatus(t, e.as(t, who, http.MethodPut, "/"+name), http.StatusConflict)
		}
	}
	mustStatus(t, e.as(t, bob, http.MethodPut, "/a-b"), http.StatusOK)
	if n := e.held(t, "a-b"); n != 0 {
		t.Errorf("the new bucket has %d leftover records", n)
	}
	if o := e.as(t, bob, http.MethodGet, "/a-b/gone-object"); o.Status != http.StatusNotFound {
		t.Errorf("the new bucket shows the former owner's object: %d %q", o.Status, o.Body)
	}
	for _, id := range gone {
		if e.hasBlob(id) {
			t.Errorf("the leftover body %s is still stored", id)
		}
	}
	for _, name := range []string{"a-b-c", "a-b.c", "aa-b", "exists", "adopted"} {
		if n := e.held(t, name); n != 2 {
			t.Errorf("%s has %d records, want 2", name, n)
		}
	}
	for _, id := range kept {
		if !e.hasBlob(id) {
			t.Errorf("the body %s of another bucket is gone", id)
		}
	}
	mustStatus(t, e.as(t, bob, http.MethodDelete, "/a-b"), http.StatusNoContent)
}

// A bucket that may not be created leaves everything as it is.
func TestRefusedBucketKeepsLeftovers(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	gone := e.leave(t, "a-b", "gone")
	e.svc.store = failingTx{e.store}
	if r := e.as(t, bob, http.MethodPut, "/a-b"); r.Status < 500 {
		t.Fatalf("create = %d", r.Status)
	}
	if n := e.held(t, "a-b"); n != 2 || !e.hasBlob(gone[0]) || !e.hasBlob(gone[1]) {
		t.Errorf("%d records are left, want 2 with their bodies", n)
	}
}

// failingTx is a store whose transactions roll back at their end.
type failingTx struct{ store.Store }

func (f failingTx) UpdateTx(ctx context.Context, fn func(store.Tx) error) error {
	return f.Store.UpdateTx(ctx, func(tx store.Tx) error {
		return errors.Join(fn(tx), errors.New("disk full"))
	})
}
