//go:build linux

package doctor

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/victor-akande/weistack/internal/service"
)

func TestLinuxOpenatWalkRefusesSymlinkedIntermediateDir(t *testing.T) {
	t.Parallel()

	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	dirA := filepath.Join(dir, "a")
	dirB := filepath.Join(dirA, "b")
	filePath := filepath.Join(dirB, "file")
	if err := os.MkdirAll(dirB, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filePath, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	sys := RealSystem()

	// Real directory hierarchy succeeds before replacement.
	if err := sys.OpenReadOnly(filePath); err != nil {
		t.Fatalf("OpenReadOnly(%s) before swap = %v, want nil", filePath, err)
	}
	if data, err := sys.ReadFile(filePath); err != nil || string(data) != "secret" {
		t.Fatalf("ReadFile(%s) before swap = (%q, %v), want (\"secret\", nil)", filePath, data, err)
	}
	if entries, err := sys.OpenDir(dirB); err != nil || !slices.Equal(entries, []string{"file"}) {
		t.Fatalf("OpenDir(%s) before swap = (%v, %v), want ([file], nil)", dirB, entries, err)
	}
	if err := sys.AccessWrite(dirB); err != nil {
		t.Fatalf("AccessWrite(%s) before swap = %v, want nil", dirB, err)
	}

	// Replace intermediate directory "a" with a symlink pointing to the moved real directory.
	movedA := filepath.Join(dir, "real-a")
	if err := os.Rename(dirA, movedA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(movedA, dirA); err != nil {
		t.Fatal(err)
	}

	// Every walk-based operation must refuse with ELOOP or ENOTDIR.
	if err := sys.OpenReadOnly(filePath); !isSymlinkPathError(err) {
		t.Fatalf("OpenReadOnly(%s) after symlink swap = %v, want ELOOP or ENOTDIR", filePath, err)
	}
	if _, err := sys.ReadFile(filePath); !isSymlinkPathError(err) {
		t.Fatalf("ReadFile(%s) after symlink swap = %v, want ELOOP or ENOTDIR", filePath, err)
	}
	if _, err := sys.OpenDir(dirB); !isSymlinkPathError(err) {
		t.Fatalf("OpenDir(%s) after symlink swap = %v, want ELOOP or ENOTDIR", dirB, err)
	}
	if err := sys.AccessWrite(dirB); !isSymlinkPathError(err) {
		t.Fatalf("AccessWrite(%s) after symlink swap = %v, want ELOOP or ENOTDIR", dirB, err)
	}
	if _, err := sys.Lstat(filePath); !isSymlinkPathError(err) {
		t.Fatalf("Lstat(%s) after symlink swap = %v, want ELOOP or ENOTDIR", filePath, err)
	}

	// End-to-end doctor checks against the real Linux system fail on the symlinked intermediate component.
	marker := service.Marker{StateDir: dirB}
	for _, c := range []Check{
		checkOpenRefused(sys, "ca-key-open", filePath, ""),
		checkDataList(sys, marker, nil),
		checkStateWrite(sys, marker, nil),
	} {
		if c.Status != StatusFail || !strings.Contains(c.Detail, "path component is a symlink") {
			t.Errorf("%s against real symlinked dir/a = %+v, want fail with path component is a symlink", c.ID, c)
		}
	}

	// Verify permission denied is preserved on a real non-symlink path (non-root only).
	if os.Geteuid() != 0 {
		deniedDir := filepath.Join(dir, "denied")
		if err := os.Mkdir(deniedDir, 0o700); err != nil {
			t.Fatal(err)
		}
		deniedFile := filepath.Join(deniedDir, "secret")
		if err := os.WriteFile(deniedFile, []byte("x"), 0o000); err != nil {
			t.Fatal(err)
		}
		roDir := filepath.Join(dir, "readonly")
		if err := os.Mkdir(roDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = os.Chmod(deniedFile, 0o600)
			_ = os.Chmod(roDir, 0o700)
		})

		if err := sys.OpenReadOnly(deniedFile); !errors.Is(err, syscall.EACCES) {
			t.Fatalf("OpenReadOnly(0000 file) = %v, want EACCES", err)
		}
		if err := sys.AccessWrite(roDir); !errors.Is(err, syscall.EACCES) {
			t.Fatalf("AccessWrite(0500 dir) = %v, want EACCES", err)
		}
	}
}

func TestAccessWriteDirectoryThroughHeldDescriptor(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root can write anywhere")
	}
	root := t.TempDir()
	writable := filepath.Join(root, "w")
	readOnly := filepath.Join(root, "r")
	writeOnly := filepath.Join(root, "x")
	for dir, mode := range map[string]os.FileMode{writable: 0o755, readOnly: 0o555, writeOnly: 0o333} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_ = os.Chmod(readOnly, 0o755)
		_ = os.Chmod(writeOnly, 0o755)
	})

	if err := accessWriteUnix(writable); err != nil {
		t.Fatalf("writable dir: %v", err)
	}
	if err := accessWriteUnix(writeOnly); err != nil {
		t.Fatalf("write-only dir: %v", err)
	}
	if err := accessWriteUnix(readOnly); !isPermissionDenied(err) {
		t.Fatalf("read-only dir: got %v, want permission denied", err)
	}

	link := filepath.Join(root, "link")
	if err := os.Symlink(writable, link); err != nil {
		t.Fatal(err)
	}
	if err := accessWriteUnix(link); !isSymlinkPathError(err) {
		t.Fatalf("symlinked dir: got %v, want a symlink refusal", err)
	}
}
