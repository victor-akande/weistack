package backup

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/store"
)

// smallArchive is an archive of a few hundred bytes: its database is not one.
func smallArchive(t *testing.T) []byte {
	t.Helper()
	src := t.TempDir()
	writeFile(t, src, "objects/ab/abcd", "the bytes of an object")
	writeFile(t, src, "account.json", `{"id":"0123456789"}`)
	const db = "stands in for a database"
	snapshot := func(fn func(store.Snapshot) error) error {
		return fn(store.Snapshot{Size: int64(len(db)), Format: 1, WriteTo: func(w io.Writer) (int64, error) {
			n, err := io.WriteString(w, db)
			return int64(n), err
		}})
	}
	var archive bytes.Buffer
	if _, err := Write(&archive, source(src, snapshot)); err != nil {
		t.Fatal(err)
	}
	return archive.Bytes()
}

// contents returns every file in dir with its bytes.
func contents(t *testing.T, dir string) string {
	t.Helper()
	var out strings.Builder
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		out.WriteString(strings.TrimPrefix(p, dir) + "=" + string(b) + "\n")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// TestUnpackFindsEveryChangedBit: whichever bit of an archive changes, it is
// refused, or what is unpacked is right all the same: some bits of gzip's
// header carry nothing, and a run of zeros can be compressed in many ways.
func TestUnpackFindsEveryChangedBit(t *testing.T) {
	t.Parallel()
	archive := smallArchive(t)
	intact := t.TempDir()
	if _, err := unpack(bytes.NewReader(archive), intact, store.FormatVersion); err != nil {
		t.Fatal(err)
	}
	want := contents(t, intact)
	refused := 0
	base := t.TempDir()
	for bit := range len(archive) * 8 {
		broken := bytes.Clone(archive)
		broken[bit/8] ^= 1 << (bit % 8)
		dir, err := os.MkdirTemp(base, "")
		if err != nil {
			t.Fatal(err)
		}
		_, err = unpack(bytes.NewReader(broken), dir, store.FormatVersion)
		switch {
		case err != nil:
			refused++
		case contents(t, dir) != want:
			t.Errorf("bit %d of byte %d: other data is unpacked", bit%8, bit/8)
		}
		_ = os.RemoveAll(dir)
	}
	if refused < len(archive)*7 {
		t.Errorf("%d of %d changed bits were noticed, want most", refused, len(archive)*8)
	}
}

func TestRestoreRefusesADamagedArchive(t *testing.T) {
	t.Parallel()
	archive := smallArchive(t)
	damage := map[string][]byte{}
	for _, n := range []int{1, 4, 8, 9, 100} {
		damage[fmt.Sprintf("the last %d bytes are missing", n)] = archive[:len(archive)-n]
	}
	trailer := bytes.Clone(archive)
	trailer[len(trailer)-8] ^= 1 // the checksum
	damage["the checksum is changed"] = trailer
	length := bytes.Clone(archive)
	length[len(length)-1] ^= 1
	damage["the length is changed"] = length
	for name, b := range damage {
		parent := t.TempDir()
		_, err := Restore(bytes.NewReader(b), filepath.Join(parent, "data"), store.FormatVersion, nil)
		if err == nil || !strings.Contains(err.Error(), "damaged or cut off") || !strings.Contains(err.Error(), "copy it again") {
			t.Errorf("%s: %v", name, err)
		}
		if left, _ := os.ReadDir(parent); len(left) != 0 {
			t.Errorf("%s: left %v behind", name, left)
		}
	}
}

// TestRestoreReadsNoFurther: what follows the archive costs nothing, and a
// pipe that stays open does not hold a restore up.
func TestRestoreReadsNoFurther(t *testing.T) {
	t.Parallel()
	archive := smallArchive(t)
	never := readerFunc(func([]byte) (int, error) { return 0, errors.New("read past the end of the archive") })
	if _, err := Restore(io.MultiReader(bytes.NewReader(archive), never), filepath.Join(t.TempDir(), "d"), store.FormatVersion, nil); err != nil {
		t.Fatal(err)
	}

	// Compressed data after the end of the tar is read up to a limit.
	plain, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	tarred, err := io.ReadAll(plain)
	if err != nil {
		t.Fatal(err)
	}
	for extra, ok := range map[int]bool{maxTrailing: true, maxTrailing + 1: false} {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		_, _ = gz.Write(tarred)
		_, _ = gz.Write(make([]byte, extra))
		_ = gz.Close()
		if _, err := Restore(&buf, filepath.Join(t.TempDir(), "d"), store.FormatVersion, nil); (err == nil) != ok {
			t.Errorf("%d bytes after the end of the tar: %v", extra, err)
		}
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// TestRestorePreparesBeforeItAppears: what prepare adds is there as soon as
// the directory is, and nothing is there if it fails.
func TestRestorePreparesBeforeItAppears(t *testing.T) {
	t.Parallel()
	archive := smallArchive(t)
	parent := t.TempDir()
	dir := filepath.Join(parent, "data")
	fail := errors.New("disk full")
	if _, err := Restore(bytes.NewReader(archive), dir, store.FormatVersion, func(string, Manifest) error { return fail }); !errors.Is(err, fail) {
		t.Fatalf("Restore = %v", err)
	}
	if left, _ := os.ReadDir(parent); len(left) != 0 {
		t.Fatalf("left %v behind", left)
	}
	if _, err := Restore(bytes.NewReader(archive), dir, store.FormatVersion, func(tmp string, m Manifest) error {
		if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the directory is there before it is ready: %v", err)
		}
		if got := Partial(dir); len(got) != 1 || got[0] != tmp {
			t.Errorf("Partial = %v, want %s", got, tmp)
		}
		if m.Format != 1 {
			t.Errorf("manifest %+v", m)
		}
		return os.WriteFile(filepath.Join(tmp, "mark"), nil, 0o600)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "mark")); err != nil {
		t.Fatal(err)
	}
	if got := Partial(dir); len(got) != 0 {
		t.Errorf("Partial = %v after a restore", got)
	}
}

// TestNamedFiles: a file that the database names must be in the archive, and
// others under that directory are not.
func TestNamedFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, dir, "objects/ab/abcd", "named")
	writeFile(t, dir, "objects/ef/efgh", "of no record")
	writeFile(t, dir, "objects.txt", "beside")
	db, err := store.OpenBolt(filepath.Join(dir, "weistack.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	named := Named{Under: "objects", Files: map[string]string{"ab/abcd": "the object k"}}
	src := source(dir, db.Snapshot)
	src.Named = func(store.Snapshot) (Named, error) { return named, nil }

	for _, partial := range []bool{false, true} {
		named.Partial = partial
		var archive bytes.Buffer
		if _, err := Write(&archive, src); err != nil {
			t.Fatal(err)
		}
		dst := filepath.Join(t.TempDir(), "d")
		if _, err := Restore(&archive, dst, store.FormatVersion, nil); err != nil {
			t.Fatal(err)
		}
		got := contents(t, dst)
		if !strings.Contains(got, "named") || !strings.Contains(got, "beside") || strings.Contains(got, "of no record") != partial {
			t.Errorf("partial %v: restored %q", partial, got)
		}
	}

	for i := range missingShown + 2 {
		named.Files["zz/zz"+string(rune('a'+i))] = "the object gone" + string(rune('a'+i))
	}
	named.Remedy = "do this"
	var archive bytes.Buffer
	_, err = Write(&archive, src)
	if err == nil || !strings.Contains(err.Error(), "do this") || !strings.Contains(err.Error(), "12 stored items") || !strings.Contains(err.Error(), "the object gonea,") ||
		!strings.Contains(err.Error(), "and 2 more") || strings.Contains(err.Error(), "the object k") {
		t.Errorf("Write = %v", err)
	}
	if archive.Len() != 0 {
		t.Errorf("%d bytes were written before the backup failed", archive.Len())
	}
}

// namedSource is a data directory with a database, which names two objects,
// and the file of one of them.
func namedSource(t *testing.T, dir string) Source {
	t.Helper()
	writeFile(t, dir, "objects/ab/abcd", "body of k")
	writeFile(t, dir, "objects/tmp/upload-1", "partial")
	db, err := store.OpenBolt(filepath.Join(dir, "weistack.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	src := source(dir, db.Snapshot)
	src.Named = func(store.Snapshot) (Named, error) {
		return Named{Under: "objects", Files: map[string]string{"ab/abcd": "the object k", "ef/efgh": "the object lost"}}, nil
	}
	return src
}

// TestAllowMissing: the archive has the rest, and says itself what it lacks.
func TestAllowMissing(t *testing.T) {
	t.Parallel()
	src := namedSource(t, t.TempDir())
	src.AllowMissing = true
	var archive bytes.Buffer
	wrote, err := Write(&archive, src)
	if err != nil {
		t.Fatal(err)
	}
	read, err := ReadManifest(bytes.NewReader(archive.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "d")
	restored, err := Restore(&archive, dst, store.FormatVersion, nil)
	if err != nil {
		t.Fatal(err)
	}
	for what, m := range map[string]Manifest{"Write": wrote, "ReadManifest": read, "Restore": restored} {
		if m.MissingCount != 1 || m.MissingItems(true) != "the object lost" {
			t.Errorf("%s: %+v", what, m)
		}
	}
	if got := contents(t, dst); !strings.Contains(got, "body of k") {
		t.Errorf("restored %q", got)
	}
}

// TestManifestHasRoom: however much is missing, the manifest can be read.
func TestManifestHasRoom(t *testing.T) {
	t.Parallel()
	const n = 5000
	src := namedSource(t, t.TempDir())
	src.AllowMissing = true
	src.Named = func(store.Snapshot) (Named, error) {
		files := map[string]string{}
		for i := range n {
			files[fmt.Sprintf("zz/zz%d", i)] = fmt.Sprintf("the object %q", strings.Repeat("<\"\x01", i%200))
		}
		return Named{Under: "objects", Files: files}, nil
	}
	var archive bytes.Buffer
	if _, err := Write(&archive, src); err != nil {
		t.Fatal(err)
	}
	m, err := Restore(&archive, filepath.Join(t.TempDir(), "d"), store.FormatVersion, nil)
	if err != nil || m.MissingCount != n || len(m.Missing) == 0 {
		t.Fatalf("%d missing, %d named, %v", m.MissingCount, len(m.Missing), err)
	}
	if want := fmt.Sprintf(", and %d more", n-len(m.Missing)); !strings.HasSuffix(m.MissingItems(true), want) {
		t.Errorf("no %q", want)
	}
}

// TestNamedFileGoesDuringTheBackup: what was there when the files were listed
// and then went is never left out without a word.
func TestNamedFileGoesDuringTheBackup(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := namedSource(t, dir)
	src.AllowMissing = true // that the manifest does not say it
	took := src.Snapshot
	src.Snapshot = func(fn func(store.Snapshot) error) error {
		err := took(fn)
		return errors.Join(err, os.Remove(filepath.Join(dir, "objects", "ab", "abcd")))
	}
	if _, err := Write(io.Discard, src); err == nil || !strings.Contains(err.Error(), "the object k") {
		t.Errorf("Write = %v", err)
	}
}

// TestLinkedDirectories: the data directory and that of the objects may be
// links, for a larger disk.
func TestLinkedDirectories(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := namedSource(t, dir)
	src.AllowMissing = true
	other := filepath.Join(t.TempDir(), "o")
	if err := os.Rename(filepath.Join(dir, "objects"), other); err != nil {
		t.Fatal(err)
	}
	src.Dir = filepath.Join(t.TempDir(), "link")
	if err := errors.Join(os.Symlink(other, filepath.Join(dir, "objects")), os.Symlink(dir, src.Dir)); err != nil {
		t.Skip(err)
	}
	var archive bytes.Buffer
	if _, err := Write(&archive, src); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "d")
	m, err := Restore(&archive, dst, store.FormatVersion, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := contents(t, dst); m.MissingItems(true) != "the object lost" || !strings.Contains(got, "body of k") || strings.Contains(got, "partial") {
		t.Errorf("missing %q, restored %q", m.MissingItems(true), got)
	}
}

// TestUnreadableDirectories: one that cannot hold named files is passed over,
// behind a link or not. Any other fails the backup.
func TestUnreadableDirectories(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("permissions do not stop this user")
	}
	for _, linked := range []bool{false, true} {
		dir := t.TempDir()
		src := namedSource(t, dir)
		src.AllowMissing = true
		named := src.Named
		src.Named = func(s store.Snapshot) (Named, error) {
			n, err := named(s)
			n.Holds = func(dir string) bool { return dir != "lost+found" }
			return n, err
		}
		objects := filepath.Join(dir, "objects")
		if linked {
			other := filepath.Join(t.TempDir(), "o")
			if err := errors.Join(os.Rename(objects, other), os.Symlink(other, objects)); err != nil {
				t.Fatal(err)
			}
		}
		for name, ok := range map[string]bool{"objects/lost+found": true, "objects/cd": false, "lost+found": true, "audit": false} {
			locked := filepath.Join(dir, filepath.FromSlash(name))
			if err := os.Mkdir(locked, 0); err != nil {
				t.Fatal(err)
			}
			_, err := Write(io.Discard, src)
			if ok && err != nil || !ok && !errors.Is(err, os.ErrPermission) {
				t.Errorf("linked %v, %s: %v", linked, name, err)
			}
			if err := os.Remove(locked); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestRestoreSyncs: what cannot be written to disk is not put in its place,
// and a rename that cannot be is said.
func TestRestoreSyncs(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("permissions do not stop this user")
	}
	parent := t.TempDir()
	dir := filepath.Join(parent, "d")
	_, err := Restore(bytes.NewReader(smallArchive(t)), dir, store.FormatVersion, func(tmp string, _ Manifest) error {
		return os.WriteFile(filepath.Join(tmp, "locked"), nil, 0) // no sync can open it
	})
	if err == nil || !strings.Contains(err.Error(), "writing the data to disk") {
		t.Errorf("a file that cannot be synced: %v", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the data directory appeared: %v", err)
	}
	if err := os.Chmod(parent, 0o300); err != nil { // entries can be made, and no sync can open it
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0o700) })
	_, err = Restore(bytes.NewReader(smallArchive(t)), dir, store.FormatVersion, nil)
	if err == nil || !strings.Contains(err.Error(), "may not survive a power loss") {
		t.Errorf("a parent that cannot be synced: %v", err)
	}
}
