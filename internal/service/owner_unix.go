//go:build unix

package service

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func toUint64[T ~int32 | ~uint32 | ~int64 | ~uint64](v T) uint64 {
	return uint64(v) //nolint:gosec // Stat_t.Dev and Stat_t.Ino are opaque OS identifiers
}

func fileMetaFromInfo(path string, info fs.FileInfo) (FileMeta, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return FileMeta{}, &Error{Kind: KindInternal, Err: fmt.Errorf("stat %s: unexpected file metadata", path)}
	}
	return FileMeta{
		Mode: info.Mode(),
		UID:  st.Uid,
		GID:  st.Gid,
		Dev:  toUint64(st.Dev),
		Ino:  toUint64(st.Ino),
	}, nil
}

func lstatMeta(path string) (FileMeta, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return FileMeta{}, err
	}
	return fileMetaFromInfo(path, info)
}

func statMeta(path string) (FileMeta, error) {
	info, err := os.Stat(path)
	if err != nil {
		return FileMeta{}, err
	}
	return fileMetaFromInfo(path, info)
}

func readServiceFile(path string, uid uint32) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &Error{
			Kind: KindData,
			Err:  &os.PathError{Op: "open", Path: path, Err: err},
		}
	}
	if fd < 0 {
		return nil, &Error{Kind: KindInternal, Err: fmt.Errorf("open %s: invalid file descriptor %d", path, fd)}
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, &Error{Kind: KindData, Err: fmt.Errorf("stat %s: %w", path, err)}
	}
	if !info.Mode().IsRegular() {
		return nil, &Error{Kind: KindData, Err: fmt.Errorf("%s is not a regular file", path)}
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, &Error{Kind: KindInternal, Err: fmt.Errorf("stat %s: unexpected file metadata", path)}
	}
	if st.Uid != uid {
		return nil, &Error{Kind: KindData, Err: fmt.Errorf("%s is owned by UID %d, want %d", path, st.Uid, uid)}
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, &Error{Kind: KindData, Err: fmt.Errorf("reading %s: %w", path, err)}
	}
	return data, nil
}

func euid() int {
	return os.Geteuid()
}

func chown(path string, uid, gid int) error {
	return os.Chown(path, uid, gid)
}

func writeExclusiveFile(path string, data []byte, perm fs.FileMode, uid, gid int) (err error) {
	fd, err := unix.Open(path, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(perm.Perm()))
	if err != nil {
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	if fd < 0 {
		return fmt.Errorf("open %s: invalid file descriptor %d", path, fd)
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(path)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if uid >= 0 || gid >= 0 {
		if err = f.Chown(uid, gid); err != nil {
			return err
		}
	}
	if err = f.Chmod(perm.Perm()); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	return nil
}
