//go:build unix

package doctor

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestUnixProbesRefuseSymlinks(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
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

	if err := openReadOnlyUnix(linkFile); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("openReadOnlyUnix(symlink) = %v, want ELOOP", err)
	}
	if _, err := readFileUnix(linkFile); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("readFileUnix(symlink) = %v, want ELOOP", err)
	}
	if _, err := openDirUnix(linkDir); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("openDirUnix(symlink) = %v, want ELOOP", err)
	}
	if err := accessWriteUnix(linkDir); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("accessWriteUnix(symlink) = %v, want ELOOP", err)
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
