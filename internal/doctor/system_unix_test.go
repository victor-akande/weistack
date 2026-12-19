//go:build linux || darwin

package doctor

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestUnixProbesRefuseSymlinks(t *testing.T) {
	t.Parallel()

	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	realFile := filepath.Join(dir, "secret.pem")
	if err := os.WriteFile(realFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	realDir := filepath.Join(dir, "subdir")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}

	linkFile := filepath.Join(dir, "link-file.pem")
	if err := os.Symlink(realFile, linkFile); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(dir, "link-dir")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}

	if err := openReadOnlyUnix(linkFile); !isSymlinkPathError(err) {
		t.Fatalf("openReadOnlyUnix(symlink) = %v, want ELOOP or ENOTDIR", err)
	}
	if _, err := readFileUnix(linkFile); !isSymlinkPathError(err) {
		t.Fatalf("readFileUnix(symlink) = %v, want ELOOP or ENOTDIR", err)
	}
	if _, err := openDirUnix(linkDir); !isSymlinkPathError(err) {
		t.Fatalf("openDirUnix(symlink) = %v, want ELOOP or ENOTDIR", err)
	}
	if err := accessWriteUnix(linkDir); !isSymlinkPathError(err) {
		t.Fatalf("accessWriteUnix(symlink) = %v, want ELOOP or ENOTDIR", err)
	}

	st, err := lstatUnix(linkFile)
	if err != nil {
		t.Fatalf("lstatUnix(symlink): %v", err)
	}
	if st.Mode&fs.ModeSymlink == 0 {
		t.Fatalf("lstatUnix(symlink) mode = %v, want ModeSymlink", st.Mode)
	}

	// Real non-symlink paths still work normally.
	if err := openReadOnlyUnix(realFile); err != nil {
		t.Fatalf("openReadOnlyUnix(realFile) = %v, want nil", err)
	}
	if data, err := readFileUnix(realFile); err != nil || string(data) != "secret" {
		t.Fatalf("readFileUnix(realFile) = (%q, %v)", data, err)
	}
	if _, err := openDirUnix(realDir); err != nil {
		t.Fatalf("openDirUnix(realDir) = %v, want nil", err)
	}
	if err := accessWriteUnix(realDir); err != nil {
		t.Fatalf("accessWriteUnix(realDir) = %v, want nil", err)
	}
}
