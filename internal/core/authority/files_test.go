package authority

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// set changes a package variable for one test. Tests that use it, or run
// beside it, are not parallel.
func set[T any](t *testing.T, v *T, to T) {
	t.Helper()
	old := *v
	*v = to
	t.Cleanup(func() { *v = old })
}

func needModes(t *testing.T) {
	t.Helper()
	if !ownerAndModes {
		t.Skip("no owner and no mode bits here")
	}
}

func options(t *testing.T) Options {
	t.Helper()
	return Options{
		TLSDir: filepath.Join(t.TempDir(), "tls"),
		Now:    func() time.Time { return time.Date(2027, 1, 2, 10, 0, 0, 5, time.UTC) },
	}
}

func mustWrite(t *testing.T, path, data string, mode fs.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
	mustChmod(t, path, mode)
}

func mustChmod(t *testing.T, path string, mode fs.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// tree is every path below dir, with its mode and content.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		out[rel] = info.Mode().String()
		if info.Mode().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			out[rel] += " " + string(b)
		}
		return nil
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return out
}

func TestWriteFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	for _, data := range []string{"one", "two"} {
		if err := writeFile(path, []byte(data)); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(path); string(b) != data {
			t.Fatalf("read %q, want %q", b, data)
		}
	}
	if err := writeFile(filepath.Join(t.TempDir(), "none", "f"), nil); err == nil {
		t.Fatal("wrote into a directory that does not exist")
	}
	if got := tree(t, filepath.Dir(path)); len(got) != 2 { // the directory and the file
		t.Fatalf("left behind: %v", got)
	}
}

// TestFileSystemWithoutModes: where modes are not kept, nobody gets an
// authority, and nothing stays behind.
func TestFileSystemWithoutModes(t *testing.T) {
	needModes(t)
	for name, change := range map[string]func(t *testing.T){
		"mode": func(t *testing.T) {
			set(t, &chmod, func(p string, _ fs.FileMode) error { return os.Chmod(p, 0o777) })
		},
		"owner": func(t *testing.T) {
			set(t, &lstat, func(p string) (meta, error) {
				m, err := lstatFile(p)
				m.uid++
				return m, err
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			change(t)
			o := options(t)
			for op, err := range map[string]error{
				"Init":  Init(o),
				"Apply": second(Apply(o, []byte(testRules))),
				"Reset": second(Reset(o)),
			} {
				if !errors.Is(err, errModes) {
					t.Errorf("%s: %v, want %v", op, err, errModes)
				}
			}
			if got := tree(t, filepath.Dir(o.TLSDir)); len(got) != 1 {
				t.Errorf("left behind: %v", got)
			}
		})
	}
}

func second[T any](_ T, err error) error { return err }

func TestShellWord(t *testing.T) {
	for in, want := range map[string]string{
		"/home/a-b/.config/x": "/home/a-b/.config/x",
		"/Library/App S/x":    "'/Library/App S/x'",
		"/it's/$HOME":         `'/it'\''s/$HOME'`,
	} {
		if got := shellWord(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

// TestLock covers what a lock file can be instead.
func TestLock(t *testing.T) {
	needModes(t)
	o := options(t)
	if err := Init(o); err != nil {
		t.Fatal(err)
	}
	path := o.inside(lockName)
	mustChmod(t, path, 0o644)
	if _, err := lock(o); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("an open lock file: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(o.inside(recordName), path); err != nil {
		t.Fatal(err)
	}
	if _, err := lock(o); err == nil || !strings.Contains(err.Error(), "by hand") {
		t.Fatalf("a link as lock file: %v", err)
	}
}
