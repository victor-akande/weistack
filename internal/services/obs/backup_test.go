package obs

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/victor-akande/weistack/internal/core/store"
)

// storedBody stores a body that no record names yet.
func storedBody(s *Service) string {
	id := s.ids.UUID()
	if _, _, err := s.blobs.put(id, strings.NewReader("body")); err != nil {
		panic(err)
	}
	return id
}

// marks counts the files that say that a body is kept for a backup.
func (e *env) marks(t *testing.T) int {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(e.dir, TempDir, keptPrefix+"*"))
	if err != nil {
		t.Fatal(err)
	}
	return len(m)
}

func (e *env) blobOf(t *testing.T, bucket, key string) string {
	t.Helper()
	o, err := e.svc.objects(bucket).Get(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	return o.Blob
}

// TestBodiesStayDuringBackups: bodies go when the last backup ends, and
// count as used until then.
func TestBodiesStayDuringBackups(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.bucket(t, "bkt")
	put := func(key, body string) {
		mustStatus(t, e.put(t, "/bkt/"+key, body, nil), http.StatusOK)
	}
	put("over", "first")
	put("gone", "first")
	old := []string{e.blobOf(t, "bkt", "over"), e.blobOf(t, "bkt", "gone")}
	used := e.svc.blobs.used.Load()

	one, two := e.svc.KeepBodies(), e.svc.KeepBodies()
	put("over", "again")
	mustStatus(t, e.as(t, alice, http.MethodDelete, "/bkt/gone"), http.StatusNoContent)
	one()
	one() // a second call is nothing
	for _, id := range old {
		if !e.hasBlob(id) {
			t.Fatalf("the body %s went while a backup runs", id)
		}
	}
	if got := e.svc.blobs.used.Load(); got != used+int64(len("again")) {
		t.Errorf("%d bytes used while a backup runs, want %d", got, used+int64(len("again")))
	}
	if n := e.marks(t); n != 2 {
		t.Errorf("%d marks, want 2", n)
	}
	two()
	for _, id := range old {
		if e.hasBlob(id) {
			t.Errorf("the body %s is still there after the backups", id)
		}
	}
	if got := e.svc.blobs.used.Load(); got != int64(len("again")) {
		t.Errorf("%d bytes used after the backups, want %d", got, len("again"))
	}
	if n := e.marks(t); n != 0 {
		t.Errorf("%d marks after the backups", n)
	}
	put("over", "third") // without a backup it goes at once
	if n := e.marks(t); n != 0 {
		t.Errorf("%d marks without a backup", n)
	}
}

// TestResetDuringABackup: a reset leaves the bodies to a backup that runs.
func TestResetDuringABackup(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.bucket(t, "bkt")
	mustStatus(t, e.put(t, "/bkt/k", "body", nil), http.StatusOK)
	id := e.blobOf(t, "bkt", "k")
	done := e.svc.KeepBodies()
	if err := e.store.Reset(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Reset(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !e.hasBlob(id) {
		t.Fatal("the reset removed a body that the backup needs")
	}
	done()
	if e.hasBlob(id) || e.marks(t) != 0 || e.svc.blobs.used.Load() != 0 {
		t.Errorf("after the backup: body %v, %d marks, %d bytes used", e.hasBlob(id), e.marks(t), e.svc.blobs.used.Load())
	}
}

// TestStartRemovesKeptBodies: a process that is killed during a backup
// leaves unused bodies, which the next start removes, and no others.
func TestStartRemovesKeptBodies(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.bucket(t, "bkt")
	mustStatus(t, e.put(t, "/bkt/k", "first", nil), http.StatusOK)
	old := e.blobOf(t, "bkt", "k")
	e.svc.KeepBodies() // never done
	mustStatus(t, e.put(t, "/bkt/k", "again", nil), http.StatusOK)
	now := e.blobOf(t, "bkt", "k")
	// The record of a body marked in vain, as after a power loss.
	if err := os.WriteFile(e.svc.blobs.keptMark(now), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	next := newEnvWith(t, e.store, e.dir)
	if next.hasBlob(old) {
		t.Error("the unused body is still there")
	}
	if o := next.get(t, "/bkt/k", nil); o.Status != http.StatusOK || o.Body != "again" {
		t.Errorf("GET = %d %q", o.Status, o.Body)
	}
	if n := next.marks(t); n != 0 {
		t.Errorf("%d marks after the start", n)
	}
	if got := next.svc.blobs.used.Load(); got != int64(len("again")) {
		t.Errorf("%d bytes used, want %d", got, len("again"))
	}
}

// TestStartKeepsWhatItCannotTell: with a record that cannot be read, no body
// is known to be unused.
func TestStartKeepsWhatItCannotTell(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id := e.svc.ids.UUID()
	if _, _, err := e.svc.blobs.put(id, strings.NewReader("body")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.svc.blobs.keptMark(id), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.Put(t.Context(), objectScope("bkt"), "k", []byte("not JSON")); err != nil {
		t.Fatal(err)
	}
	if next := newEnvWith(t, e.store, e.dir); !next.hasBlob(id) || next.marks(t) != 1 {
		t.Error("the body or its mark is gone")
	}
}

// wipe is what a reset of WeiStack does to the store and then to OBS, with
// between in the middle.
func (e *env) wipe(t *testing.T, between func()) {
	t.Helper()
	if err := e.store.Reset(t.Context()); err != nil {
		t.Error(err)
	}
	between()
	if err := e.svc.Reset(t.Context()); err != nil {
		t.Error(err)
	}
}

// TestResetKeepsWhatIsStoredMeanwhile: an object or part that is stored
// after a reset wiped the records keeps its body, and all other bodies go.
func TestResetKeepsWhatIsStoredMeanwhile(t *testing.T) {
	t.Parallel()
	for _, during := range []bool{false, true} { // a backup
		e := newEnv(t)
		e.bucket(t, "bkt")
		mustStatus(t, e.put(t, "/bkt/k", "old", nil), http.StatusOK)
		done := func() {}
		if during {
			done = e.svc.KeepBodies()
		}
		var id string
		e.wipe(t, func() {
			e.bucket(t, "bkt")
			mustStatus(t, e.put(t, "/bkt/k", "new", nil), http.StatusOK)
			id = e.initiate(t, "/bkt/big", nil)
			mustStatus(t, e.uploadPart(t, "/bkt/big", id, 1, "part"), http.StatusOK)
		})
		done()
		if o := e.get(t, "/bkt/k", nil); o.Status != http.StatusOK || o.Body != "new" {
			t.Errorf("GET = %d %q", o.Status, o.Body)
		}
		mustStatus(t, e.complete(t, "/bkt/big", id, completeBody("1:"+md5hex("part"))), http.StatusOK)
		if n := e.blobFiles(t); n != 2 {
			t.Errorf("%d bodies are left, want 2", n)
		}
		if used := e.svc.blobs.used.Load(); used != int64(len("new")+len("part")) {
			t.Errorf("%d bytes used", used)
		}
	}
}

// TestNoRecordNamesABodyThatAResetRemoved: a write whose body went before its
// record was made fails. Without that, the object would have no data.
func TestNoRecordNamesABodyThatAResetRemoved(t *testing.T) {
	t.Parallel()
	for _, during := range []bool{false, true} { // a backup
		e := newEnv(t)
		done := func() {}
		if during {
			done = e.svc.KeepBodies()
		}
		id := storedBody(e.svc)
		e.wipe(t, func() {})
		if err := e.svc.putObject(t.Context(), "bkt", Object{Key: "k", Blob: id}, nil); !errors.Is(err, errBodyReset) {
			t.Errorf("with a backup %v: storing the record = %v", during, err)
		}
		done()
	}
}

// onUploadGet is a store that calls got before it reads an upload's record.
type onUploadGet struct {
	store.Store
	got func()
}

func (o *onUploadGet) Get(ctx context.Context, sc store.Scope, id string) (store.Record, error) {
	if o.got != nil && strings.HasPrefix(sc.Kind, kindUploadPrefix) {
		o.got()
	}
	return o.Store.Get(ctx, sc, id)
}

// TestNoUploadNamesAPartThatAResetRemoved is the same for a part.
func TestNoUploadNamesAPartThatAResetRemoved(t *testing.T) {
	t.Parallel()
	st := &onUploadGet{Store: store.NewMemory()}
	e := newEnvWith(t, st, t.TempDir())
	e.bucket(t, "bkt")
	id := e.initiate(t, "/bkt/k", nil)
	st.got = func() { // the last time, the part's body is there and its record is not
		if err := e.svc.blobs.reset(func(string) bool { return false }); err != nil {
			t.Error(err)
		}
	}
	wantError(t, e.uploadPart(t, "/bkt/k", id, 1, "part"), http.StatusServiceUnavailable, "ServiceUnavailable")
}

// TestResetsWhileClientsWrite: no record is left without its body, whatever
// a reset comes between.
func TestResetsWhileClientsWrite(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	halt := make(chan struct{})
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Go(func() {
			for i := 0; ; i++ {
				select {
				case <-halt:
					return
				default:
				}
				e.as(t, alice, http.MethodPut, "/bkt")
				e.put(t, fmt.Sprintf("/bkt/k%d-%d", w, i%5), "body", nil)
				u := e.do(t, req{Method: http.MethodPost, Path: "/bkt/big?uploads", Auth: alice})
				if _, rest, ok := strings.Cut(u.Body, "<UploadId>"); ok {
					id, _, _ := strings.Cut(rest, "<")
					e.uploadPart(t, "/bkt/big", id, 1, "part")
				}
			}
		})
	}
	bodies := func(when string) int {
		// The lock keeps the records and the files of one moment.
		e.svc.mu.Lock()
		defer e.svc.mu.Unlock()
		named, err := e.svc.bodiesNow(t.Context())
		if err != nil {
			t.Error(err)
		}
		for file, what := range named.Files {
			if !e.svc.blobs.has(path.Base(file)) {
				t.Errorf("%s: %s has no body", when, what)
			}
		}
		return len(named.Files)
	}
	seen := 0
	for i := 0; i < 60 || seen == 0; i++ {
		done := func() {}
		if i%2 == 0 {
			done = e.svc.KeepBodies()
		}
		e.wipe(t, func() {})
		done()
		seen += bodies(fmt.Sprintf("after reset %d", i))
	}
	close(halt)
	wg.Wait()
	bodies("at the end")
}

// keepsUploads is a store that cannot delete the records of uploads.
type keepsUploads struct{ store.Store }

func (k keepsUploads) Delete(ctx context.Context, sc store.Scope, id string) error {
	if strings.HasPrefix(sc.Kind, kindUploadPrefix) {
		return errors.New("disk error")
	}
	return k.Store.Delete(ctx, sc, id)
}

// TestPartsStayWithTheirRecord: where the record of a completed upload cannot
// be removed, its parts stay too. Without them no backup would be complete.
func TestPartsStayWithTheirRecord(t *testing.T) {
	t.Parallel()
	e := newEnvWith(t, keepsUploads{store.NewMemory()}, t.TempDir())
	e.bucket(t, "bkt")
	id := e.initiate(t, "/bkt/k", nil)
	mustStatus(t, e.uploadPart(t, "/bkt/k", id, 1, "part"), http.StatusOK)
	mustStatus(t, e.complete(t, "/bkt/k", id, completeBody("1:"+md5hex("part"))), http.StatusOK)
	u, err := e.svc.uploads("bkt").Get(t.Context(), id)
	if err != nil || !e.hasBlob(u.Parts[1].Blob) {
		t.Errorf("the part of the upload that stayed is gone (%v)", err)
	}
}

// TestObjectDirectoryMayBeALink: what is stored counts, and a reset removes it.
func TestObjectDirectoryMayBeALink(t *testing.T) {
	t.Parallel()
	link := filepath.Join(t.TempDir(), "objects")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Skip(err)
	}
	e := newEnvWith(t, store.NewMemory(), link)
	e.bucket(t, "bkt")
	mustStatus(t, e.put(t, "/bkt/k", "body", nil), http.StatusOK)
	next := newEnvWith(t, e.store, link)
	if got := next.svc.blobs.used.Load(); got != int64(len("body")) {
		t.Errorf("%d bytes used after a start", got)
	}
	next.wipe(t, func() {})
	if n := objectFilesIn(t, link); n != 0 {
		t.Errorf("%d bodies after the reset", n)
	}
}

func objectFilesIn(t *testing.T, dir string) int {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "??", "*"))
	if err != nil {
		t.Fatal(err)
	}
	return len(files)
}

// TestDirectoriesThatHoldNoBodies: the root of a disk has a lost+found that
// WeiStack cannot read. It starts and resets all the same. A directory that
// can hold bodies must be readable.
func TestDirectoriesThatHoldNoBodies(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("permissions do not stop this user")
	}
	disk := t.TempDir()
	lock := func(name string) {
		t.Helper()
		dir := filepath.Join(disk, name)
		if err := errors.Join(os.MkdirAll(dir, 0o700), os.Chmod(dir, 0)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	}
	lock("lost+found")
	link := filepath.Join(t.TempDir(), "objects")
	if err := os.Symlink(disk, link); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{disk, link} {
		e := newEnvWith(t, store.NewMemory(), dir)
		e.bucket(t, "bkt")
		mustStatus(t, e.put(t, "/bkt/k", "body", nil), http.StatusOK)
		e.wipe(t, func() {})
		if n := e.svc.blobs.used.Load(); n != 0 {
			t.Errorf("%d bytes used after the reset", n)
		}
	}

	e := newEnvWith(t, store.NewMemory(), disk)
	lock("zz") // no body's ID starts like this
	if _, err := newBlobStore(disk, nil); !errors.Is(err, os.ErrPermission) {
		t.Errorf("starting without reading a directory of bodies: %v", err)
	}
	if err := e.svc.Reset(t.Context()); !errors.Is(err, os.ErrPermission) {
		t.Errorf("a reset without reading a directory of bodies: %v", err)
	}
}

// TestBodyIsLeavingUntilItIsGone: after a backup, a body that was kept for it
// is not there for a new record while it still waits to be deleted.
func TestBodyIsLeavingUntilItIsGone(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.svc.blobs
	id := storedBody(e.svc)
	done := b.keep()
	if err := b.remove(id); err != nil {
		t.Fatal(err)
	}
	// A directory with something in it cannot be deleted like a file.
	if err := errors.Join(os.Remove(b.path(id)), os.MkdirAll(filepath.Join(b.path(id), "x"), 0o700)); err != nil {
		t.Fatal(err)
	}
	if err := done(); err == nil {
		t.Fatal("the body was deleted")
	}
	if b.has(id) {
		t.Error("a body that is about to go counts as stored")
	}
	if err := os.Remove(filepath.Join(b.path(id), "x")); err != nil {
		t.Fatal(err)
	}
	if err := b.keep()(); err != nil { // the end of the next backup tries again
		t.Error(err)
	}
	if _, err := os.Stat(b.path(id)); !errors.Is(err, os.ErrNotExist) || len(b.kept) != 0 {
		t.Errorf("the body: %v, %d still kept", err, len(b.kept))
	}
}
