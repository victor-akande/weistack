//go:build windows

package authority

import (
	"errors"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// ownerAndModes: Windows has no mode bits, so neither owner nor mode is
// checked here. The directory is private by where it lies, in the user's
// profile.
const ownerAndModes = false

func metaOf(info os.FileInfo) meta {
	m := meta{regular: info.Mode().IsRegular(), dir: info.IsDir()}
	m.id.size = info.Size()
	m.id.mtime = [2]int64{info.ModTime().Unix(), int64(info.ModTime().Nanosecond())}
	if d, ok := info.Sys().(*syscall.Win32FileAttributeData); ok {
		ns := d.CreationTime.Nanoseconds()
		m.id.ctime = [2]int64{ns / 1e9, ns % 1e9}
	}
	return m
}

func lstatFile(path string) (meta, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return meta{}, err
	}
	return metaOf(info), nil
}

func fstatFile(f *os.File) (meta, error) {
	info, err := f.Stat()
	if err != nil {
		return meta{}, err
	}
	return metaOf(info), nil
}

// sameFile cannot tell: the times of a handle and of a directory entry
// may differ. The look after reading finds a file that was replaced.
func sameFile(meta, meta) bool { return true }

func openFile(path string, flag int) (*os.File, error) {
	return os.OpenFile(path, flag, fileMode) //nolint:gosec // the authority's own files
}

// renameFile and removeFile try again for a moment: a reader that has the
// file open holds them up.
func renameFile(from, to string) error {
	return patiently(func() error { return os.Rename(from, to) })
}

func removeFile(path string) error {
	return patiently(func() error { return os.Remove(path) })
}

func patiently(do func() error) error {
	for try := 0; ; try++ {
		err := do()
		if err == nil || try == 50 ||
			!errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			return err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// syncDir does nothing: Windows cannot fsync a directory, and NTFS
// journals directory entries itself.
func syncDir(string) error { return nil }

func currentUID() int { return -1 }

func userName() string { return "" }
