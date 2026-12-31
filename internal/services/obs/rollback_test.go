package obs

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/victor-akande/weistack/internal/core/store"
)

type cancelStore struct {
	store.Store
	mu   sync.Mutex
	hook func(op string, scope store.Scope)
}

func (c *cancelStore) arm(fn func(op string, scope store.Scope)) {
	c.mu.Lock()
	c.hook = fn
	c.mu.Unlock()
}

func (c *cancelStore) fire(op string, scope store.Scope) {
	c.mu.Lock()
	fn := c.hook
	c.mu.Unlock()
	if fn != nil {
		fn(op, scope)
	}
}

func (c *cancelStore) Put(ctx context.Context, scope store.Scope, id string, data []byte) (store.Record, error) {
	c.fire("put", scope)
	return c.Store.Put(ctx, scope, id, data)
}

func (c *cancelStore) Delete(ctx context.Context, scope store.Scope, id string) error {
	c.fire("delete", scope)
	return c.Store.Delete(ctx, scope, id)
}

func TestCompleteUploadCancelReleasesUploadLock(t *testing.T) {
	t.Parallel()
	cs := &cancelStore{Store: store.NewMemory()}
	e := newEnvWith(t, cs, t.TempDir())
	e.bucket(t, "data")

	id := e.initiate(t, "/data/big.bin", nil)
	partRes := mustStatus(t, e.uploadPart(t, "/data/big.bin", id, 1, "hello-part"), http.StatusOK)
	etag := strings.Trim(partRes.Header.Get("ETag"), `"`)

	reqCtx, cancelReq := context.WithCancel(t.Context())
	defer cancelReq()
	cancelled := false
	cs.arm(func(op string, scope store.Scope) {
		if op == "put" && scope.Kind == "obs.object.data" {
			cancelled = true
			cs.arm(nil)
			cancelReq()
		}
	})

	r := httptest.NewRequest(http.MethodPost, "/data/big.bin?uploadId="+id, strings.NewReader(completeBody("1:"+etag))).WithContext(reqCtx)
	r.Host = testHost
	r.Header.Set("Authorization", alice)
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, r)

	if !cancelled {
		t.Fatal("cancellation point during putObject was never hit")
	}
	if w.Code == http.StatusOK {
		t.Fatalf("cancelled CompleteMultipartUpload returned 200: %s", w.Body.String())
	}

	// Upload must not be wedged in Completing=true: abort and bucket delete both succeed.
	mustStatus(t, e.do(t, req{Method: http.MethodDelete, Path: "/data/big.bin?uploadId=" + id, Auth: alice}), http.StatusNoContent)
	mustStatus(t, e.as(t, alice, http.MethodDelete, "/data"), http.StatusNoContent)
}

func TestCompleteUploadCancelAfterCommitStillDeletesUpload(t *testing.T) {
	t.Parallel()
	cs := &cancelStore{Store: store.NewMemory()}
	e := newEnvWith(t, cs, t.TempDir())
	e.bucket(t, "data")

	id := e.initiate(t, "/data/done.bin", nil)
	partRes := mustStatus(t, e.uploadPart(t, "/data/done.bin", id, 1, "payload"), http.StatusOK)
	etag := strings.Trim(partRes.Header.Get("ETag"), `"`)

	reqCtx, cancelReq := context.WithCancel(t.Context())
	defer cancelReq()
	cancelled := false
	cs.arm(func(op string, scope store.Scope) {
		if op == "delete" && scope.Kind == "obs.upload.data" {
			cancelled = true
			cs.arm(nil)
			cancelReq()
		}
	})

	r := httptest.NewRequest(http.MethodPost, "/data/done.bin?uploadId="+id, strings.NewReader(completeBody("1:"+etag))).WithContext(reqCtx)
	r.Host = testHost
	r.Header.Set("Authorization", alice)
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, r)

	if !cancelled {
		t.Fatal("cancellation point during upload delete was never hit")
	}

	// Upload record was still deleted, so removing the object lets the bucket be deleted.
	mustStatus(t, e.as(t, alice, http.MethodDelete, "/data/done.bin"), http.StatusNoContent)
	mustStatus(t, e.as(t, alice, http.MethodDelete, "/data"), http.StatusNoContent)
}
