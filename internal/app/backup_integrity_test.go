package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/backup"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/authority"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/server"
	"github.com/victor-akande/weistack/internal/services/obs"
)

// obsCall sends a request to OBS as the owner of the tests' buckets.
func obsCall(inst *instance, method, path, body string) (int, string, error) {
	req, err := http.NewRequestWithContext(context.Background(), method, "http://"+inst.addr+"/obs/"+path, strings.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Authorization", "OBS AKOWNER:c2ln")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer res.Body.Close()
	out, err := io.ReadAll(res.Body)
	return res.StatusCode, string(out), err
}

func mustOBS(t *testing.T, inst *instance, method, path, body string) string {
	t.Helper()
	code, out, err := obsCall(inst, method, path, body)
	if err != nil || code/100 != 2 {
		t.Fatalf("%s %s = %d %s, %v", method, path, code, out, err)
	}
	return out
}

// runningBackup is a backup whose client has read its first byte only.
type runningBackup struct {
	res  *http.Response
	body *bufio.Reader
}

// startBackup returns once the database is being copied. The data must be
// more than the connection's buffers hold, so that the server waits for the
// client before it has copied the objects.
func startBackup(t *testing.T, inst *instance) *runningBackup {
	t.Helper()
	res, err := http.Get("http://" + inst.addr + "/_weistack/backup")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = res.Body.Close() })
	b := &runningBackup{res: res, body: bufio.NewReader(res.Body)}
	if _, err := b.body.Peek(1); err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("backup = %d, %v", res.StatusCode, err)
	}
	return b
}

// restore reads the rest of the backup and starts a WeiStack on it.
func (b *runningBackup) restore(t *testing.T) *instance {
	t.Helper()
	archive := filepath.Join(t.TempDir(), "a.tar.gz")
	f, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(f, b.body); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return startInstance(t, persistVars(restoreInto(t, archive)))
}

type resetAnswer struct {
	Status, Backup string
	MissingCount   int `json:"missing_count"`
	Missing        []string
}

func resetBackup(t *testing.T, inst *instance) (a resetAnswer) {
	t.Helper()
	res, err := http.Post("http://"+inst.addr+"/_weistack/reset", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if err := json.Unmarshal(body, &a); err != nil || res.StatusCode != http.StatusOK || a.Status != "reset" || a.Backup == "" {
		t.Fatalf("reset = %d %s, %v", res.StatusCode, body, err)
	}
	return a
}

func objectFiles(t *testing.T, data string) int {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(data, objectsDir, "??", "*"))
	if err != nil {
		t.Fatal(err)
	}
	return len(files)
}

const heavyObjects, heavySize = 16, 1 << 20

// putHeavy stores objects that do not compress.
func putHeavy(t *testing.T, inst *instance) {
	t.Helper()
	body := make([]byte, heavySize)
	for i := range heavyObjects {
		_, _ = rand.Read(body)
		mustOBS(t, inst, http.MethodPut, fmt.Sprintf("hot/heavy%d", i), string(body))
	}
}

// TestBackupHoldsWhatItsDatabaseNames: objects and parts that are replaced or
// removed after the database was copied, in every way there is, are in the
// backup, as they were. So are they, as they are then, in the backup of a
// reset that comes while the first one's client does not read. Another client
// is refused meanwhile.
func TestBackupHoldsWhatItsDatabaseNames(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	inst := startInstance(t, persistVars(data))
	mustOBS(t, inst, http.MethodPut, "hot", "")
	putHeavy(t, inst)
	const each = 20
	for _, kind := range []string{"over", "copied", "gone", "batch"} {
		for i := range each {
			mustOBS(t, inst, http.MethodPut, fmt.Sprintf("hot/%s%d", kind, i), fmt.Sprintf("first %s%d", kind, i))
		}
	}
	upload := func(key string) (id, etag string) {
		m := regexp.MustCompile(`<UploadId>(.+)</UploadId>`).FindStringSubmatch(mustOBS(t, inst, http.MethodPost, "hot/"+key+"?uploads", ""))
		if m == nil {
			t.Fatal("no upload ID")
		}
		mustOBS(t, inst, http.MethodPut, "hot/"+key+"?partNumber=1&uploadId="+m[1], "part of "+key)
		list := mustOBS(t, inst, http.MethodGet, "hot/"+key+"?uploadId="+m[1], "")
		return m[1], regexp.MustCompile(`<ETag>(.+)</ETag>`).FindStringSubmatch(list)[1]
	}
	finish := func(on *instance, key, id, etag string) {
		mustOBS(t, on, http.MethodPost, "hot/"+key+"?uploadId="+id,
			"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"+etag+"</ETag></Part></CompleteMultipartUpload>")
	}
	completed, completedTag := upload("completed")
	aborted, abortedTag := upload("aborted")
	again, _ := upload("again")

	first := startBackup(t, inst)
	for i := range each {
		mustOBS(t, inst, http.MethodPut, fmt.Sprintf("hot/over%d", i), fmt.Sprintf("second over%d", i))
		req, _ := http.NewRequest(http.MethodPut, fmt.Sprintf("http://%s/obs/hot/copied%d", inst.addr, i), nil)
		req.Header.Set("Authorization", "OBS AKOWNER:c2ln")
		req.Header.Set("x-obs-copy-source", fmt.Sprintf("/hot/over%d", i))
		res, err := http.DefaultClient.Do(req)
		if err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("copy: %v, %v", res, err)
		}
		_ = res.Body.Close()
		mustOBS(t, inst, http.MethodDelete, fmt.Sprintf("hot/gone%d", i), "")
	}
	var batch strings.Builder
	for i := range each {
		fmt.Fprintf(&batch, "<Object><Key>batch%d</Key></Object>", i)
	}
	mustOBS(t, inst, http.MethodPost, "hot?delete", "<Delete>"+batch.String()+"</Delete>")
	finish(inst, "completed", completed, completedTag)
	mustOBS(t, inst, http.MethodDelete, "hot/aborted?uploadId="+aborted, "")
	mustOBS(t, inst, http.MethodPut, "hot/again?partNumber=1&uploadId="+again, "another part")

	res, err := http.Get("http://" + inst.addr + "/_weistack/backup")
	if err != nil {
		t.Fatal(err)
	}
	refusal, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusConflict || !strings.Contains(string(refusal), "another backup is being made") {
		t.Errorf("a second backup = %d %.200s", res.StatusCode, refusal)
	}
	second := resetBackup(t, inst).Backup

	old := first.restore(t)
	for i := range heavyObjects {
		if got := mustOBS(t, old, http.MethodGet, fmt.Sprintf("hot/heavy%d", i), ""); len(got) != heavySize {
			t.Errorf("heavy%d has %d bytes", i, len(got))
		}
	}
	for _, kind := range []string{"over", "copied", "gone", "batch"} {
		for i := range each {
			if code, got, err := obsCall(old, http.MethodGet, fmt.Sprintf("hot/%s%d", kind, i), ""); got != fmt.Sprintf("first %s%d", kind, i) {
				t.Errorf("the first backup, %s%d = %d %.200s, %v", kind, i, code, got, err)
			}
		}
	}
	finish(old, "completed", completed, completedTag)
	finish(old, "aborted", aborted, abortedTag)
	if got := mustOBS(t, old, http.MethodGet, "hot/aborted", ""); got != "part of aborted" {
		t.Errorf("the upload that was aborted later = %q", got)
	}

	newer := startInstance(t, persistVars(restoreInto(t, second)))
	for i := range each {
		for _, kind := range []string{"over", "copied"} {
			if code, got, err := obsCall(newer, http.MethodGet, fmt.Sprintf("hot/%s%d", kind, i), ""); got != fmt.Sprintf("second over%d", i) {
				t.Errorf("the backup of the reset, %s%d = %d %.200s, %v", kind, i, code, got, err)
			}
		}
	}
	if got := mustOBS(t, newer, http.MethodGet, "hot/completed", ""); got != "part of completed" {
		t.Errorf("the completed upload = %q", got)
	}

	// Stopping waits for what still runs; then nothing unused is left.
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}
	if n := objectFiles(t, data); n != 0 {
		t.Errorf("%d object files are left after the reset and the backups", n)
	}
}

// TestBackupWhileObjectsChange: whatever moment an object is overwritten or
// deleted at, the backup has one of its bodies, whole.
func TestBackupWhileObjectsChange(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	inst := startInstance(t, persistVars(data))
	mustOBS(t, inst, http.MethodPut, "hot", "")
	putHeavy(t, inst)
	const objects = 40
	for i := range objects {
		mustOBS(t, inst, http.MethodPut, fmt.Sprintf("hot/h%d", i), fmt.Sprintf("body of h%d, 0", i))
	}
	halt := make(chan struct{})
	halted := func() bool {
		select {
		case <-halt:
			return true
		default:
			return false
		}
	}
	const writers = 4
	errs := make(chan error, writers)
	var wg sync.WaitGroup
	for w := range writers {
		wg.Go(func() {
			for n := 1; !halted(); n++ {
				for i := w; i < objects; i += writers {
					key := fmt.Sprintf("hot/h%d", i)
					if n%3 == 0 {
						if code, out, err := obsCall(inst, http.MethodDelete, key, ""); err != nil || code/100 != 2 {
							errs <- fmt.Errorf("DELETE %s = %d %s, %w", key, code, out, err)
							return
						}
					}
					if code, out, err := obsCall(inst, http.MethodPut, key, fmt.Sprintf("body of h%d, %d", i, n)); err != nil || code/100 != 2 {
						errs <- fmt.Errorf("PUT %s = %d %s, %w", key, code, out, err)
						return
					}
				}
			}
		})
	}
	var restored []*instance
	for range 2 {
		restored = append(restored, startBackup(t, inst).restore(t))
	}
	close(halt)
	wg.Wait()
	select {
	case err := <-errs:
		t.Fatal(err)
	default:
	}
	key := regexp.MustCompile(`<Key>(h\d+)</Key>`)
	for n, r := range restored {
		listed := key.FindAllStringSubmatch(mustOBS(t, r, http.MethodGet, "hot?prefix=h", ""), -1)
		if len(listed) < objects-writers { // one of each writer's can be deleted just then
			t.Errorf("backup %d lists %d objects", n, len(listed))
		}
		for _, k := range listed {
			if code, got, err := obsCall(r, http.MethodGet, "hot/"+k[1], ""); err != nil || !strings.HasPrefix(got, "body of "+k[1]+", ") {
				t.Errorf("backup %d, %s = %d %.200s, %v", n, k[1], code, got, err)
			}
		}
	}
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}
	if got := objectFiles(t, data); got > heavyObjects+objects {
		t.Errorf("%d object files are left, of %d objects", got, heavyObjects+objects)
	}
}

// writerFunc is an io.Writer.
type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

const testOwner = "0123456789abcdef0123456789abcdef"

// newDataBackups returns the backups of a new data directory, with a bucket.
func newDataBackups(t *testing.T) *dataBackups {
	t.Helper()
	dir := t.TempDir()
	log := slog.New(slog.DiscardHandler)
	db, err := store.OpenBolt(filepath.Join(dir, databaseFile))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	trail, err := audit.Open(audit.Options{Dir: filepath.Join(dir, auditDir), CheckpointKey: []byte("key"), Logger: log, Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = trail.Close() })
	svc, err := obs.New(obs.Deps{
		Store: db, IDs: ids.NewSeeded(1), Logger: log, DataDir: filepath.Join(dir, objectsDir),
		AccountOf: func(string) (string, bool) { return testOwner, true },
	})
	if err != nil {
		t.Fatal(err)
	}
	rules, err := authority.Open(authority.Options{TLSDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateBucket(t.Context(), testOwner, "ap-southeast-1", "hot"); err != nil {
		t.Fatal(err)
	}
	return &dataBackups{cfg: config.Config{DataDir: dir, TLSDir: t.TempDir()}, db: db, audit: trail, bodies: svc, rules: rules, log: log, now: time.Now}
}

// heldTrail counts who keeps the segments of an audit log.
type heldTrail struct {
	auditTrail
	held int
}

func (h *heldTrail) KeepSegments() func() {
	h.held++
	return func() { h.held-- }
}

// TestBackupKeepsSegments: no segment of the audit log is pruned while a
// backup copies them.
func TestBackupKeepsSegments(t *testing.T) {
	t.Parallel()
	b := newDataBackups(t)
	trail := &heldTrail{auditTrail: b.audit}
	b.audit = trail
	writes := 0
	if err := b.Write(t.Context(), writerFunc(func(p []byte) (int, error) {
		writes++
		if trail.held != 1 {
			t.Error("the segments are not kept")
		}
		return len(p), nil
	}), false); err != nil || writes == 0 {
		t.Fatalf("%d writes, %v", writes, err)
	}
	if trail.held != 0 {
		t.Error("the segments are still kept afterwards")
	}
}

// TestOneBackupAtATime: a second is refused, a reset is not, and the next one
// is made when the first has ended.
func TestOneBackupAtATime(t *testing.T) {
	t.Parallel()
	b := newDataBackups(t)
	tried := false
	if err := b.Write(t.Context(), writerFunc(func(p []byte) (int, error) {
		if !tried {
			tried = true
			if err := b.Write(t.Context(), io.Discard, true); !errors.Is(err, server.ErrBackupRunning) {
				t.Errorf("a second backup: %v", err)
			}
			if got, err := b.BeforeReset(t.Context()); err != nil || got.Path == "" {
				t.Errorf("a reset: %+v, %v", got, err)
			}
		}
		return len(p), nil
	}), false); err != nil {
		t.Fatal(err)
	}
	if err := b.Write(t.Context(), io.Discard, false); err != nil {
		t.Errorf("a backup after that: %v", err)
	}
}

// TestUnreadableRecordHidesNoBody: where a record cannot be read, bodies that
// no other record names may be its own, and are archived.
func TestUnreadableRecordHidesNoBody(t *testing.T) {
	t.Parallel()
	b := newDataBackups(t)
	const body = "ab/abcd"
	file := filepath.Join(b.cfg.DataDir, objectsDir, filepath.FromSlash(body))
	if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o700), os.WriteFile(file, []byte("body"), 0o600)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.db.Put(t.Context(), store.Scope{Region: "global", ProjectID: store.Global, Kind: "obs.object.hot"}, "k", []byte("not JSON")); err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	if err := b.Write(t.Context(), &archive, false); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "d")
	if _, err := backup.Restore(&archive, dir, store.FormatVersion, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, objectsDir, filepath.FromSlash(body))); err != nil {
		t.Error(err)
	}
}

// TestArchiveThatMayNotBeOnDisk: the archive is there, so the command does not
// fail.
func TestArchiveThatMayNotBeOnDisk(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("permissions do not stop this user")
	}
	b := newDataBackups(t)
	if err := errors.Join(b.audit.(*audit.Log).Close(), b.db.Close()); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if err := os.Chmod(out, 0o300); err != nil { // files can be made, and no sync can open it
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(out, 0o700) })
	file := filepath.Join(out, "a.tar.gz")
	msg, err := runCommand(t, map[string]string{"WEISTACK_DATA_DIR": b.cfg.DataDir}, "backup", file)
	if err != nil || !strings.Contains(msg, "may not survive a power loss") || !strings.Contains(msg, "backed up") {
		t.Errorf("backup = %v (%s)", err, msg)
	}
	restoreInto(t, file)
}

// TestCancelledBackupKeepsNothing: when a backup's client goes away, what was
// kept for it goes at once, and the next backup is right.
func TestCancelledBackupKeepsNothing(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	b := newDataBackups(t)
	dir := b.cfg.DataDir
	write := func(body string) {
		t.Helper()
		if err := b.bodies.WriteObject(ctx, testOwner, "hot", "k", []byte(body), "", true); err != nil {
			t.Fatal(err)
		}
	}
	write("first")

	gone := errors.New("the client went away")
	during := 0
	err := b.Write(ctx, writerFunc(func([]byte) (int, error) {
		write("second")
		during = objectFiles(t, dir)
		return 0, gone
	}), false)
	if !errors.Is(err, gone) || during < 2 {
		t.Fatalf("Write = %v, with %d object files meanwhile", err, during)
	}
	if n := objectFiles(t, dir); n != 1 {
		t.Errorf("%d object files after the cancelled backup, want 1", n)
	}
	var archive bytes.Buffer
	if err := b.Write(ctx, &archive, false); err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(t.TempDir(), "d")
	if _, err := backup.Restore(&archive, restored, store.FormatVersion, nil); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(restored, objectsDir, "??", "*"))
	if len(files) != 1 {
		t.Fatalf("restored %v", files)
	}
	if got, err := os.ReadFile(files[0]); err != nil || string(got) != "second" {
		t.Errorf("restored %q, %v", got, err)
	}
}

// TestMissingBodies: a backup of data that already lacks the file of an object
// or part fails and names it, running or not. With -allow-missing it is made
// without them, and says so, as does its restore. A reset goes on.
func TestMissingBodies(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	inst := startInstance(t, persistVars(data))
	mustOBS(t, inst, http.MethodPut, "hot", "")
	const objects = resetMissingShown + 1
	for i := range objects {
		mustOBS(t, inst, http.MethodPut, fmt.Sprintf("hot/lost%d", i), "body")
	}
	m := regexp.MustCompile(`<UploadId>(.+)</UploadId>`).FindStringSubmatch(mustOBS(t, inst, http.MethodPost, "hot/big?uploads", ""))
	if m == nil {
		t.Fatal("no upload ID")
	}
	mustOBS(t, inst, http.MethodPut, "hot/big?partNumber=1&uploadId="+m[1], "part")
	files, _ := filepath.Glob(filepath.Join(data, objectsDir, "??", "*"))
	if len(files) != objects+1 {
		t.Fatalf("object files %v", files)
	}
	for _, f := range files {
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
	}
	mustOBS(t, inst, http.MethodPut, "hot/there", "still here")

	_, port, _ := net.SplitHostPort(inst.addr)
	vars := map[string]string{"WEISTACK_DATA_DIR": data, "WEISTACK_TLS_DIR": t.TempDir()}
	out := t.TempDir()
	check := func(name string, args ...string) {
		t.Helper()
		file := filepath.Join(out, name+".tar.gz")
		args = append([]string{"backup", file}, args...)
		msg, err := runCommand(t, vars, args...)
		text := fmt.Sprint(err, msg)
		if err == nil {
			t.Fatalf("%s: a backup without %d bodies was made", name, objects+1)
		}
		for _, want := range []string{"12 stored items", "lost0", "in the bucket hot", "and 2 more", "abort", "-allow-missing"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: no %q in %s", name, want, text)
			}
		}
		if _, err := os.Stat(file); err == nil {
			t.Errorf("%s: the failed backup left a file", name)
		}
		all := func(what, msg string) {
			t.Helper()
			for i := range objects {
				if !strings.Contains(msg, fmt.Sprintf("the object \"lost%d\" in the bucket hot", i)) {
					t.Errorf("%s, %s: lost%d is not named: %s", name, what, i, msg)
				}
			}
			if !strings.Contains(msg, "part 1 of the unfinished upload "+m[1]) {
				t.Errorf("%s, %s: the part is not named: %s", name, what, msg)
			}
		}
		msg, err = runCommand(t, vars, append(args, "-allow-missing")...)
		if err != nil {
			t.Fatalf("%s: %v (%s)", name, err, msg)
		}
		all("backup", msg)
		res := runMain(t, vars, append(args, "-allow-missing=true", "-output", "json")...)
		var made backupOutput
		if err := json.Unmarshal([]byte(res.stdout), &made); err != nil || res.code != exitOK || made.MissingCount != objects+1 {
			t.Errorf("%s: exit %d, %s, %v (%s)", name, res.code, res.stdout, err, res.stderr)
		}
		all("backup, JSON", strings.Join(made.Missing, ", "))
		to := filepath.Join(t.TempDir(), "data")
		msg, err = runCommand(t, nil, "restore", file, "-data-dir", to)
		if err != nil {
			t.Fatalf("%s: %v (%s)", name, err, msg)
		}
		all("restore", msg)
		if got := mustOBS(t, startInstance(t, persistVars(to)), http.MethodGet, "hot/there", ""); got != "still here" {
			t.Errorf("%s: the object that was there = %q", name, got)
		}
	}
	check("online", "-port", port)
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}
	check("offline")

	inst = startInstance(t, persistVars(data))
	reset := resetBackup(t, inst)
	if reset.MissingCount != objects+1 || len(reset.Missing) != resetMissingShown || !strings.Contains(reset.Missing[1], "lost0") {
		t.Errorf("reset = %+v", reset)
	}
	if got := resetBackup(t, inst); got.MissingCount != 0 || got.Missing != nil {
		t.Errorf("the next reset = %+v", got)
	}
	if got := mustOBS(t, startInstance(t, persistVars(restoreInto(t, reset.Backup))), http.MethodGet, "hot/there", ""); got != "still here" {
		t.Errorf("the object in the backup of the reset = %q", got)
	}
}

// TestObjectsOnAnotherDisk: the directory of the objects may be a link.
func TestObjectsOnAnotherDisk(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(data, objectsDir)); err != nil {
		t.Skip(err)
	}
	inst := startInstance(t, persistVars(data))
	mustOBS(t, inst, http.MethodPut, "hot", "")
	mustOBS(t, inst, http.MethodPut, "hot/k", "body")
	reset := resetBackup(t, inst)
	if reset.MissingCount != 0 {
		t.Errorf("reset = %+v", reset)
	}
	if n := objectFiles(t, data); n != 0 {
		t.Errorf("%d object files after the reset", n)
	}
	if got := mustOBS(t, startInstance(t, persistVars(restoreInto(t, reset.Backup))), http.MethodGet, "hot/k", ""); got != "body" {
		t.Errorf("restored %q", got)
	}
}

// TestRestoreNamesPartialCopies: what a killed restore left is named, and
// stays.
func TestRestoreNamesPartialCopies(t *testing.T) {
	t.Parallel()
	inst := startInstance(t, persistVars(t.TempDir()))
	archive := filepath.Join(t.TempDir(), "a.tar.gz")
	f, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(f, startBackup(t, inst).body); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	left := filepath.Join(parent, ".data.restoring-123")
	for _, d := range []string{left, filepath.Join(parent, ".other.restoring-123")} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	msg, err := runCommand(t, map[string]string{"WEISTACK_TLS_DIR": t.TempDir()}, "restore", "-data-dir", filepath.Join(parent, "data"), archive)
	if err != nil {
		t.Fatalf("%v (%s)", err, msg)
	}
	if !strings.Contains(msg, left+" is left over") || strings.Contains(msg, ".other") {
		t.Errorf("restore said %q", msg)
	}
	if _, err := os.Stat(left); err != nil {
		t.Errorf("the partial copy: %v", err)
	}
	if _, err := os.Stat(filepath.Join(parent, "data", auditDir, restoredFile)); err != nil {
		t.Errorf("the restore's mark: %v", err)
	}
}

// TestRestoreSaysThatRulesAreGone: only where there were approval rules, and
// there are none now.
func TestRestoreSaysThatRulesAreGone(t *testing.T) {
	t.Parallel()
	const says = "approval rules were in use when this backup was made"
	data, tls := t.TempDir(), t.TempDir()
	vars := persistVars(data)
	vars["WEISTACK_TLS_DIR"], vars["WEISTACK_IAM"] = tls, "accept"
	inst := startInstance(t, vars)
	_, port, _ := net.SplitHostPort(inst.addr)
	dir := t.TempDir()
	archive := func(name string, args ...string) string {
		t.Helper()
		file := filepath.Join(dir, name)
		if msg, err := runCommand(t, vars, append([]string{"backup", file}, args...)...); err != nil {
			t.Fatalf("%v (%s)", err, msg)
		}
		return file
	}
	restore := func(archive, tls string, more ...string) string {
		t.Helper()
		msg, err := runCommand(t, map[string]string{"WEISTACK_TLS_DIR": tls},
			append([]string{"restore", archive, "-data-dir", filepath.Join(t.TempDir(), "data")}, more...)...)
		if err != nil {
			t.Fatalf("%v (%s)", err, msg)
		}
		return msg
	}
	without := archive("without.tar.gz", "-port", port)
	applyApprovalRules(t, tls)
	online := archive("online.tar.gz", "-port", port)
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}
	offline := archive("offline.tar.gz")

	if msg := restore(without, t.TempDir()); strings.Contains(msg, says) {
		t.Errorf("no rules when the backup was made: %q", msg)
	}
	for _, a := range []string{online, offline} {
		other := t.TempDir()
		for _, more := range [][]string{nil, {"-output", "json"}} {
			if msg := restore(a, other, more...); !strings.Contains(msg, says) || !strings.Contains(msg, other) || !strings.Contains(msg, "weistack approvals rules apply") {
				t.Errorf("%s with another TLS directory, %v: %q", filepath.Base(a), more, msg)
			}
		}
		if msg := restore(a, tls); strings.Contains(msg, says) {
			t.Errorf("%s with the rules still there: %q", filepath.Base(a), msg)
		}
	}
}
