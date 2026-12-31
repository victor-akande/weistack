package obs

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/cmk"
)

// hookBody is a request body that runs hook before its first byte is read,
// as if the client had sent its headers and then waited.
type hookBody struct {
	hook func()
	r    io.Reader
}

func (b *hookBody) Read(p []byte) (int, error) {
	if b.hook != nil {
		b.hook()
		b.hook = nil
	}
	return b.r.Read(p)
}

func wantBlobs(t *testing.T, e *env, want int) {
	t.Helper()
	if n := e.blobFiles(t); n != want {
		t.Errorf("%d object bodies are stored, want %d", n, want)
	}
}

// slow sends a request whose body arrives after meanwhile has run.
func (e *env) slow(t *testing.T, q req, meanwhile func()) resp {
	t.Helper()
	r := httptest.NewRequest(q.Method, q.Path, &hookBody{hook: meanwhile, r: strings.NewReader(q.Body)})
	r.Host = testHost
	r.Header.Set("Authorization", q.Auth)
	for k, v := range q.Headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, r)
	return resp{Status: w.Code, Header: w.Header(), Body: w.Body.String()}
}

// A request acts on the bucket it was checked against, and not on one that
// was made under the same name before its body arrived, whoever made it. The
// clock stands still, so the two buckets differ in nothing but their ID.
func TestRequestsDoNotReachARemadeBucket(t *testing.T) {
	t.Parallel()
	const encryption = `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`
	for name, q := range map[string]req{
		"put":               {Method: http.MethodPut, Path: "/shared/k", Body: "late"},
		"batch delete":      {Method: http.MethodPost, Path: "/shared?delete", Body: `<Delete><Object><Key>k</Key></Object></Delete>`},
		"default encrypted": {Method: http.MethodPut, Path: "/shared?encryption", Body: encryption},
	} {
		for _, next := range []string{bob, alice} {
			t.Run(name+"/"+next[:3], func(t *testing.T) {
				t.Parallel()
				e := newEnv(t)
				mustStatus(t, e.as(t, alice, http.MethodPut, "/shared"), http.StatusOK)
				q := q
				q.Auth = alice
				got := e.slow(t, q, func() {
					mustStatus(t, e.as(t, alice, http.MethodDelete, "/shared"), http.StatusNoContent)
					mustStatus(t, e.as(t, next, http.MethodPut, "/shared"), http.StatusOK)
					mustStatus(t, e.do(t, req{Method: http.MethodPut, Path: "/shared/k", Auth: next, Body: "theirs"}), http.StatusOK)
				})
				if name == "batch delete" && got.Status == http.StatusOK {
					t.Errorf("the batch delete was accepted: %s", got.Body)
				} else {
					wantError(t, got, http.StatusNotFound, "NoSuchBucket")
				}
				if o := e.as(t, next, http.MethodGet, "/shared/k"); o.Status != http.StatusOK || o.Body != "theirs" {
					t.Errorf("the new bucket's object = %d %q", o.Status, o.Body)
				}
				if enc := e.as(t, next, http.MethodGet, "/shared?encryption"); enc.Status != http.StatusNotFound {
					t.Errorf("the new bucket's encryption = %d %s", enc.Status, enc.Body)
				}
				wantBlobs(t, e, 1)
			})
		}
	}
}

// The same for an upload to a bucket that is gone: nothing is left for the
// next bucket of that name to show.
func TestUploadToADeletedBucketLeavesNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	mustStatus(t, e.as(t, alice, http.MethodPut, "/shared"), http.StatusOK)
	got := e.slow(t, req{Method: http.MethodPut, Path: "/shared/k", Auth: alice, Body: "late"}, func() {
		mustStatus(t, e.as(t, alice, http.MethodDelete, "/shared"), http.StatusNoContent)
	})
	wantError(t, got, http.StatusNotFound, "NoSuchBucket")
	mustStatus(t, e.as(t, bob, http.MethodPut, "/shared"), http.StatusOK)
	if o := e.as(t, bob, http.MethodGet, "/shared/k"); o.Status != http.StatusNotFound {
		t.Errorf("the next bucket shows the object: %d %q", o.Status, o.Body)
	}
	wantBlobs(t, e, 0)
}

// A part whose upload was aborted, and its bucket remade, is not kept, and
// a completion does not reach the new bucket's object.
func TestMultipartDoesNotReachARemadeBucket(t *testing.T) {
	t.Parallel()
	for _, step := range []string{"part", "complete"} {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			mustStatus(t, e.as(t, alice, http.MethodPut, "/shared"), http.StatusOK)
			id := e.initiate(t, "/shared/k", nil)
			target := "/shared/k?uploadId=" + id
			part := mustStatus(t, e.do(t, req{Method: http.MethodPut, Path: target + "&partNumber=1", Auth: alice, Body: "late"}), http.StatusOK)
			q := req{Method: http.MethodPut, Path: target + "&partNumber=2", Auth: alice, Body: "late"}
			if step == "complete" {
				q = req{Method: http.MethodPost, Path: target, Auth: alice,
					Body: `<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>` + part.Header.Get("ETag") + `</ETag></Part></CompleteMultipartUpload>`}
			}
			got := e.slow(t, q, func() {
				mustStatus(t, e.as(t, alice, http.MethodDelete, target), http.StatusNoContent)
				mustStatus(t, e.as(t, alice, http.MethodDelete, "/shared"), http.StatusNoContent)
				mustStatus(t, e.as(t, bob, http.MethodPut, "/shared"), http.StatusOK)
			})
			if got.Status < 400 {
				t.Errorf("%s = %d %s", step, got.Status, got.Body)
			}
			if o := e.as(t, bob, http.MethodGet, "/shared/k"); o.Status != http.StatusNotFound {
				t.Errorf("the new bucket shows the object: %d %q", o.Status, o.Body)
			}
			wantBlobs(t, e, 0)
		})
	}
}

// An upload that began before its bucket was adopted by an account does not
// land in what is now the account's bucket.
func TestUploadDoesNotReachAnAdoptedBucket(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	mustStatus(t, e.as(t, alice, http.MethodPut, "/shared"), http.StatusOK)
	got := e.slow(t, req{Method: http.MethodPut, Path: "/shared/k", Auth: alice, Body: "late"}, func() {
		if _, err := e.svc.buckets().Update(t.Context(), "shared", func(b *Bucket) error { b.AdoptedBy = "acct"; return nil }); err != nil {
			t.Fatal(err)
		}
	})
	wantError(t, got, http.StatusForbidden, "AccessDenied")
	wantBlobs(t, e, 0)
}

// A bucket stored by a release that gave buckets no ID works as before, and
// one made under its name is another bucket.
func TestBucketWithoutAnID(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	old := `{"name":"shared","owner":"AKALICE","region":"` + testRegion + `","created":"2026-11-10T09:30:00Z"}`
	if _, err := e.store.Create(t.Context(), bucketScope, "shared", []byte(old)); err != nil {
		t.Fatal(err)
	}
	put := req{Method: http.MethodPut, Path: "/shared/k", Auth: alice, Body: "v"}
	mustStatus(t, e.do(t, put), http.StatusOK)
	mustStatus(t, e.as(t, alice, http.MethodDelete, "/shared/k"), http.StatusNoContent)
	got := e.slow(t, put, func() {
		mustStatus(t, e.as(t, alice, http.MethodDelete, "/shared"), http.StatusNoContent)
		mustStatus(t, e.as(t, alice, http.MethodPut, "/shared"), http.StatusOK)
	})
	wantError(t, got, http.StatusNotFound, "NoSuchBucket")
	rec, err := e.store.Get(t.Context(), bucketScope, "shared")
	if err != nil || !strings.Contains(string(rec.Data), `"id":"`) {
		t.Errorf("the new bucket = %s, %v; want an ID", rec.Data, err)
	}
}

// hookKeys is a KMS that runs hook when it makes a data key.
type hookKeys struct {
	fakeKeys
	hook func()
}

func (k *hookKeys) NewDataKey(ctx context.Context, region, keyID, service string) (cmk.DataKey, error) {
	k.hook()
	return k.fakeKeys.NewDataKey(ctx, region, keyID, service)
}

// Requests without a body of their own have the same gap while a data key is
// made or bytes are copied.
func TestCopyAndInitiateDoNotReachARemadeBucket(t *testing.T) {
	t.Parallel()
	for name, q := range map[string]req{
		"copy":     {Method: http.MethodPut, Path: "/shared/k", Headers: map[string]string{"x-obs-copy-source": "/source/k"}},
		"initiate": {Method: http.MethodPost, Path: "/shared/k?uploads"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.bucket(t, "source")
			e.bucket(t, "shared")
			mustStatus(t, e.put(t, "/source/k", "mine", nil), http.StatusOK)
			e.svc.keys = &hookKeys{hook: func() {
				mustStatus(t, e.as(t, alice, http.MethodDelete, "/shared"), http.StatusNoContent)
				mustStatus(t, e.as(t, bob, http.MethodPut, "/shared"), http.StatusOK)
			}}
			if q.Headers == nil {
				q.Headers = map[string]string{}
			}
			q.Headers["x-obs-server-side-encryption"], q.Auth = "kms", alice
			wantError(t, e.do(t, q), http.StatusNotFound, "NoSuchBucket")
			if o := e.as(t, bob, http.MethodGet, "/shared/k"); o.Status != http.StatusNotFound {
				t.Errorf("the new bucket shows the object: %d", o.Status)
			}
			if u := e.as(t, bob, http.MethodGet, "/shared?uploads"); strings.Contains(u.Body, "<Upload>") {
				t.Errorf("the new bucket shows the upload: %s", u.Body)
			}
			wantBlobs(t, e, 1)
		})
	}
}

// While a request changes what a bucket holds, the bucket cannot be deleted;
// afterwards it is not empty. Otherwise an object could be left without a
// bucket, for the next one of that name.
func TestBucketStaysWhileItIsChanged(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.bucket(t, "shared")
	b, err := e.svc.bucketFor(t.Context(), "AKALICE", "shared")
	if err != nil {
		t.Fatal(err)
	}
	deleted := make(chan error, 1)
	err = e.svc.inBucket(t.Context(), "AKALICE", b, func() error {
		go func() { deleted <- e.svc.DeleteBucket(context.Background(), "AKALICE", "shared") }()
		select {
		case err := <-deleted:
			deleted <- err
			t.Errorf("the bucket was deleted meanwhile: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
		return e.svc.putObject(t.Context(), "shared", Object{Key: "k", Blob: storedBody(e.svc)}, nil)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-deleted; !errors.Is(err, errBucketNotEmpty) {
		t.Errorf("deleting afterwards = %v, want BucketNotEmpty", err)
	}
}
