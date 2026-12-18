//go:build unix

package doctor

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"sort"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/victor-akande/weistack/internal/service"
)

func openReadOnlyUnix(path string) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	_ = unix.Close(fd)
	return nil
}

func openDirUnix(path string) ([]string, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOTDIR) {
			if info, lerr := os.Lstat(path); lerr == nil && info.Mode()&fs.ModeSymlink != 0 {
				err = syscall.ELOOP
			}
		}
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if fd < 0 {
		return nil, &os.PathError{Op: "open", Path: path, Err: syscall.EBADF}
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()

	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	return names, nil
}

func readFileUnix(path string) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if fd < 0 {
		return nil, &os.PathError{Op: "open", Path: path, Err: syscall.EBADF}
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()

	return io.ReadAll(f)
}

func accessWriteUnix(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return &os.PathError{Op: "access", Path: path, Err: syscall.ELOOP}
	}
	if err := unix.Access(path, unix.W_OK); err != nil {
		return &os.PathError{Op: "access", Path: path, Err: err}
	}
	return nil
}

func statUnix(path string) (FileStat, error) {
	info, err := os.Stat(path)
	if err != nil {
		return FileStat{}, err
	}
	return fileStatFromInfo("stat", path, info)
}

func lstatUnix(path string) (FileStat, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return FileStat{}, err
	}
	return fileStatFromInfo("lstat", path, info)
}

func fileStatFromInfo(op, path string, info fs.FileInfo) (FileStat, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return FileStat{}, fmt.Errorf("%s %s: unexpected file metadata", op, path)
	}
	return FileStat{
		Mode:  info.Mode(),
		UID:   st.Uid,
		GID:   st.Gid,
		IsDir: info.IsDir(),
	}, nil
}

func currentUserUnix() (int, string, error) {
	uid := os.Geteuid()
	name := strconv.Itoa(uid)
	if u, err := user.LookupId(name); err == nil && u.Username != "" {
		name = u.Username
	}
	return uid, name, nil
}

func readMarkerUnix() (service.Marker, error) {
	return service.RealSystem().ReadMarker(service.MarkerPath)
}
