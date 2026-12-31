package obs

import (
	"context"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/victor-akande/weistack/internal/core/store"
)

// watchedStore calls around with each Put and List of a scope of the kind.
type watchedStore struct {
	store.Store
	kind   string
	around func(op string, do func())
}

func (w watchedStore) Put(ctx context.Context, sc store.Scope, id string, data []byte) (rec store.Record, err error) {
	if sc.Kind != w.kind {
		return w.Store.Put(ctx, sc, id, data)
	}
	w.around("Put", func() { rec, err = w.Store.Put(ctx, sc, id, data) })
	return rec, err
}

func (w watchedStore) List(ctx context.Context, sc store.Scope) (recs []store.Record, err error) {
	if sc.Kind != w.kind {
		return w.Store.List(ctx, sc)
	}
	w.around("List", func() { recs, err = w.Store.List(ctx, sc) })
	return recs, err
}

// Deleting a bucket holds up every other one, so it does not read all that
// the bucket holds.
func TestDeleteBucketDoesNotListItsObjects(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.bucket(t, "full")
	mustStatus(t, e.put(t, "/full/k", "v", nil), http.StatusOK)
	lists := 0
	e.svc.store = watchedStore{e.store, objectScope("full").Kind, func(_ string, do func()) { lists++; do() }}
	wantError(t, e.as(t, alice, http.MethodDelete, "/full"), http.StatusConflict, "BucketNotEmpty")
	if lists != 0 {
		t.Errorf("the objects were listed %d times", lists)
	}
}

// A client that goes away while its upload is being completed leaves an
// upload that can be aborted, or an object without the upload.
func TestDisconnectDuringCompletion(t *testing.T) {
	t.Parallel()
	for _, when := range []string{"before", "after"} {
		t.Run(when+" the object is stored", func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.bucket(t, "bkt")
			id := e.initiate(t, "/bkt/k", nil)
			part := mustStatus(t, e.uploadPart(t, "/bkt/k", id, 1, "data"), http.StatusOK)

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			e.svc.store = watchedStore{e.store, objectScope("bkt").Kind, func(op string, do func()) {
				if op != "Put" {
					do()
					return
				}
				if when == "before" {
					cancel()
				}
				do()
				cancel()
			}}
			body := completeBody("1:" + strings.Trim(part.Header.Get("ETag"), `"`))
			r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/bkt/k?uploadId="+id, strings.NewReader(body))
			r.Host = testHost
			r.Header.Set("Authorization", alice)
			e.handler.ServeHTTP(httptest.NewRecorder(), r)
			if ctx.Err() == nil {
				t.Fatal("the client did not go away")
			}
			e.svc.store = e.store

			want, object := http.StatusNoContent, http.StatusNotFound
			if when == "after" {
				want, object = http.StatusNotFound, http.StatusOK
			}
			mustStatus(t, e.as(t, alice, http.MethodDelete, "/bkt/k?uploadId="+id), want)
			mustStatus(t, e.as(t, alice, http.MethodGet, "/bkt/k"), object)
			mustStatus(t, e.as(t, alice, http.MethodDelete, "/bkt/k"), http.StatusNoContent)
			mustStatus(t, e.as(t, alice, http.MethodDelete, "/bkt"), http.StatusNoContent)
			wantBlobs(t, e, 0)
		})
	}
}

// Uploads and deletes of one key at once leave one body at most, the
// object's.
func TestRacingWritesLeaveNoBodies(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.bucket(t, "bkt")
	for range 100 {
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Go(func() {
				if i%4 == 0 {
					e.as(t, alice, http.MethodDelete, "/bkt/k")
				} else {
					e.put(t, "/bkt/k", "v", nil)
				}
			})
		}
		wg.Wait()
	}
	var list struct {
		Contents []struct{ Key string }
	}
	if err := xml.Unmarshal([]byte(e.as(t, alice, http.MethodGet, "/bkt").Body), &list); err != nil {
		t.Fatal(err)
	}
	wantBlobs(t, e, len(list.Contents))
}
