package obs

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/store"
)

// panicStore panics once, on the next call that armed describes.
type panicStore struct {
	store.Store
	armed atomic.Pointer[string]
}

func (p *panicStore) arm(call string) { p.armed.Store(&call) }

func (p *panicStore) hit(op, kind string) {
	if a := p.armed.Load(); a != nil && *a == op+" "+kind && p.armed.CompareAndSwap(a, nil) {
		panic("store: " + op + " " + kind)
	}
}

func (p *panicStore) Get(ctx context.Context, sc store.Scope, id string) (store.Record, error) {
	p.hit("get", sc.Kind)
	return p.Store.Get(ctx, sc, id)
}

func (p *panicStore) Put(ctx context.Context, sc store.Scope, id string, data []byte) (store.Record, error) {
	p.hit("put", sc.Kind)
	return p.Store.Put(ctx, sc, id, data)
}

func (p *panicStore) Delete(ctx context.Context, sc store.Scope, id string) error {
	p.hit("delete", sc.Kind)
	return p.Store.Delete(ctx, sc, id)
}

// TestPanicHoldsNoLock: a call that panics in the store fails alone. The
// calls after it are answered, and an upload that it was completing can
// still be aborted, and its bucket deleted.
func TestPanicHoldsNoLock(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, call string }{
		{"object read", "get " + objectScope("data").Kind},
		{"object write", "put " + objectScope("data").Kind},
		{"object delete", "delete " + objectScope("data").Kind},
		{"upload removal", "delete " + uploadScope("data").Kind},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			st := &panicStore{Store: store.NewMemory()}
			e := newEnvWith(t, st, t.TempDir())
			e.bucket(t, "data")
			do := func(method, path, body string) resp {
				t.Helper()
				done := make(chan resp, 1)
				go func() { done <- e.do(t, req{Method: method, Path: path, Auth: alice, Body: body}) }()
				select {
				case r := <-done:
					return r
				case <-time.After(10 * time.Second):
					t.Fatalf("%s %s hangs", method, path)
					return resp{}
				}
			}
			mustStatus(t, do(http.MethodPut, "/data/old", "old"), http.StatusOK)
			id := e.initiate(t, "/data/big", nil)
			etag := strings.Trim(mustStatus(t, e.uploadPart(t, "/data/big", id, 1, "part"), http.StatusOK).Header.Get("ETag"), `"`)

			st.arm(c.call)
			if c.name == "object delete" {
				mustStatus(t, do(http.MethodDelete, "/data/old", ""), http.StatusInternalServerError)
			} else {
				mustStatus(t, do(http.MethodPost, "/data/big?uploadId="+id, completeBody("1:"+etag)), http.StatusInternalServerError)
			}
			if st.armed.Load() != nil {
				t.Fatal("the store did not panic")
			}

			if got := mustStatus(t, do(http.MethodGet, "/data/old", ""), http.StatusOK); got.Body != "old" {
				t.Errorf("the old object reads %q", got.Body)
			}
			mustStatus(t, do(http.MethodDelete, "/data/big?uploadId="+id, ""), http.StatusNoContent)
			mustStatus(t, do(http.MethodPut, "/data/new", "new"), http.StatusOK)
			for _, key := range []string{"old", "new", "big"} {
				mustStatus(t, do(http.MethodDelete, "/data/"+key, ""), http.StatusNoContent)
			}
			mustStatus(t, do(http.MethodDelete, "/data", ""), http.StatusNoContent)
		})
	}
}

// failingStore fails the next delete of an upload's record.
type failingStore struct {
	store.Store
	armed atomic.Bool
}

func (f *failingStore) Delete(ctx context.Context, sc store.Scope, id string) error {
	if sc.Kind == uploadScope("data").Kind && f.armed.CompareAndSwap(true, false) {
		return errors.New("no space left")
	}
	return f.Store.Delete(ctx, sc, id)
}

// TestCompletedUploadWithoutRemoval: the object is there, and what is left of
// its upload can be aborted, so that the bucket can be deleted.
func TestCompletedUploadWithoutRemoval(t *testing.T) {
	t.Parallel()
	st := &failingStore{Store: store.NewMemory()}
	e := newEnvWith(t, st, t.TempDir())
	e.bucket(t, "data")
	id := e.initiate(t, "/data/big", nil)
	etag := strings.Trim(mustStatus(t, e.uploadPart(t, "/data/big", id, 1, "part"), http.StatusOK).Header.Get("ETag"), `"`)
	do := func(method, path, body string) resp {
		return e.do(t, req{Method: method, Path: path, Auth: alice, Body: body})
	}

	st.armed.Store(true)
	mustStatus(t, do(http.MethodPost, "/data/big?uploadId="+id, completeBody("1:"+etag)), http.StatusOK)
	if st.armed.Load() {
		t.Fatal("the store did not fail")
	}
	mustStatus(t, do(http.MethodDelete, "/data/big?uploadId="+id, ""), http.StatusNoContent)
	if got := mustStatus(t, do(http.MethodGet, "/data/big", ""), http.StatusOK); got.Body != "part" {
		t.Errorf("the object reads %q", got.Body)
	}
	mustStatus(t, do(http.MethodDelete, "/data/big", ""), http.StatusNoContent)
	mustStatus(t, do(http.MethodDelete, "/data", ""), http.StatusNoContent)
}
