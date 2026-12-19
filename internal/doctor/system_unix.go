//go:build linux || darwin

package doctor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/victor-akande/weistack/internal/service"
)

func splitAbsolutePath(targetPath string) ([]string, error) {
	if !strings.HasPrefix(targetPath, "/") {
		return nil, syscall.EINVAL
	}
	var segs []string
	for _, seg := range strings.Split(targetPath, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return nil, syscall.EINVAL
		}
		segs = append(segs, seg)
	}
	return segs, nil
}

// walkParentDir walks targetPath from "/" using Openat with O_NOFOLLOW and
// O_DIRECTORY on every intermediate component, holding each directory
// descriptor while opening the next and closing the previous descriptor.
// It returns an open descriptor to the parent directory and the final path
// component name (or "." when targetPath is "/").
func walkParentDir(op, targetPath string) (int, string, error) {
	segs, err := splitAbsolutePath(targetPath)
	if err != nil {
		return -1, "", &os.PathError{Op: op, Path: targetPath, Err: err}
	}
	if err := walkSupported(); err != nil {
		return -1, "", &os.PathError{Op: op, Path: targetPath, Err: err}
	}

	dirfd, err := unix.Open("/", walkDirOpenFlags, 0)
	if err != nil {
		return -1, "", &os.PathError{Op: op, Path: "/", Err: err}
	}
	if dirfd < 0 {
		return -1, "", &os.PathError{Op: op, Path: "/", Err: syscall.EBADF}
	}
	if len(segs) == 0 {
		return dirfd, ".", nil
	}

	cur := ""
	for _, seg := range segs[:len(segs)-1] {
		cur += "/" + seg
		nextFD, openErr := unix.Openat(dirfd, seg, unix.O_NOFOLLOW|walkDirOpenFlags, 0)
		_ = unix.Close(dirfd)
		if openErr != nil {
			return -1, "", &os.PathError{Op: op, Path: cur, Err: openErr}
		}
		if nextFD < 0 {
			return -1, "", &os.PathError{Op: op, Path: cur, Err: syscall.EBADF}
		}
		dirfd = nextFD
	}
	return dirfd, segs[len(segs)-1], nil
}

func openAtWalk(targetPath string, finalFlags int) (int, error) {
	dirfd, base, err := walkParentDir("open", targetPath)
	if err != nil {
		return -1, err
	}
	fd, openErr := unix.Openat(dirfd, base, finalFlags, 0)
	_ = unix.Close(dirfd)
	if openErr != nil {
		return -1, &os.PathError{Op: "open", Path: targetPath, Err: openErr}
	}
	if fd < 0 {
		return -1, &os.PathError{Op: "open", Path: targetPath, Err: syscall.EBADF}
	}
	return fd, nil
}

func openReadOnlyUnix(path string) error {
	fd, err := openAtWalk(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC)
	if err != nil {
		return err
	}
	_ = unix.Close(fd)
	return nil
}

func openDirUnix(path string) ([]string, error) {
	fd, err := openAtWalk(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC)
	if err != nil {
		return nil, err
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
	fd, err := openAtWalk(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC)
	if err != nil {
		return nil, err
	}
	if fd < 0 {
		return nil, &os.PathError{Op: "open", Path: path, Err: syscall.EBADF}
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()

	return io.ReadAll(f)
}

func accessWriteUnix(path string) error {
	dirfd, base, err := walkParentDir("access", path)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dirfd) }()

	var st unix.Stat_t
	if err := unix.Fstatat(dirfd, base, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return &os.PathError{Op: "access", Path: path, Err: err}
	}
	if unixStatMode(st)&unix.S_IFMT == unix.S_IFLNK {
		return &os.PathError{Op: "access", Path: path, Err: syscall.ELOOP}
	}

	// A directory (the state directory) is checked through a descriptor held
	// from the same no-follow walk: faccessat(fd, ".") resolves nothing by
	// name, so no symlink can be swapped in between the check and the
	// decision (C-024-2 follow-up).
	if unixStatMode(st)&unix.S_IFMT == unix.S_IFDIR {
		fd, openErr := unix.Openat(dirfd, base, unix.O_NOFOLLOW|walkDirOpenFlags, 0)
		if isPermissionDenied(openErr) {
			// macOS opens directories O_RDONLY: a write-only directory
			// (mode -wx) cannot be opened but may still be writable, so ask
			// by name without following a final symlink.
			if err := unix.Faccessat(dirfd, base, unix.W_OK, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return &os.PathError{Op: "access", Path: path, Err: err}
			}
			return nil
		}
		if openErr != nil {
			return &os.PathError{Op: "access", Path: path, Err: openErr}
		}
		defer func() { _ = unix.Close(fd) }()
		var held unix.Stat_t
		if err := unix.Fstat(fd, &held); err != nil {
			return &os.PathError{Op: "access", Path: path, Err: err}
		}
		if unixStatDev(held) != unixStatDev(st) || held.Ino != st.Ino {
			return &os.PathError{Op: "access", Path: path, Err: errStateDirChanged}
		}
		if err := unix.Faccessat(fd, ".", unix.W_OK, 0); err != nil {
			return &os.PathError{Op: "access", Path: path, Err: err}
		}
		return nil
	}

	err = unix.Faccessat(dirfd, base, unix.W_OK, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EOPNOTSUPP) {
		// No symlink-safe faccessat for a non-directory: refuse to decide by
		// following the name.
		return &os.PathError{Op: "access", Path: path, Err: err}
	}
	if err != nil {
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
	dirfd, base, err := walkParentDir("lstat", path)
	if err != nil {
		return FileStat{}, err
	}
	defer func() { _ = unix.Close(dirfd) }()

	var st unix.Stat_t
	if err := unix.Fstatat(dirfd, base, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return FileStat{}, &os.PathError{Op: "lstat", Path: path, Err: err}
	}
	return fileStatFromUnixStat(st), nil
}

func fileStatFromUnixStat(st unix.Stat_t) FileStat {
	raw := unixStatMode(st)
	mode := fs.FileMode(raw & 0o777)
	switch raw & unix.S_IFMT {
	case unix.S_IFDIR:
		mode |= fs.ModeDir
	case unix.S_IFLNK:
		mode |= fs.ModeSymlink
	case unix.S_IFIFO:
		mode |= fs.ModeNamedPipe
	case unix.S_IFSOCK:
		mode |= fs.ModeSocket
	case unix.S_IFCHR:
		mode |= fs.ModeDevice | fs.ModeCharDevice
	case unix.S_IFBLK:
		mode |= fs.ModeDevice
	}
	if raw&unix.S_ISUID != 0 {
		mode |= fs.ModeSetuid
	}
	if raw&unix.S_ISGID != 0 {
		mode |= fs.ModeSetgid
	}
	if raw&unix.S_ISVTX != 0 {
		mode |= fs.ModeSticky
	}
	return FileStat{
		Mode:  mode,
		UID:   st.Uid,
		GID:   st.Gid,
		Dev:   unixStatDev(st),
		Ino:   st.Ino,
		IsDir: raw&unix.S_IFMT == unix.S_IFDIR,
	}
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
		Dev:   syscallStatDev(st),
		Ino:   st.Ino,
		IsDir: info.IsDir(),
	}, nil
}

func lookPathUnix(file string) (string, error) {
	return exec.LookPath(file)
}

func dialUnix(ctx context.Context, socketPath string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	dialCtx, cancel := context.WithTimeout(ctx, CommandTimeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "unix", socketPath)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

func effectiveGroupsUnix() ([]int, error) {
	groups, err := os.Getgroups()
	if err != nil {
		return nil, err
	}
	egid := os.Getegid()
	if !slices.Contains(groups, egid) {
		groups = append(groups, egid)
	}
	return groups, nil
}

func lookupGroupNameUnix(gid int) (string, error) {
	g, err := user.LookupGroupId(strconv.Itoa(gid))
	if err != nil {
		return "", err
	}
	return g.Name, nil
}

func walkDirUnix(root string, fn func(path string, st FileStat, err error) error) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fn(p, FileStat{}, walkErr)
		}
		info, err := d.Info()
		if err != nil {
			return fn(p, FileStat{}, err)
		}
		st, err := fileStatFromInfo("lstat", p, info)
		if err != nil {
			return fn(p, FileStat{}, err)
		}
		return fn(p, st, nil)
	})
}

func userHomeDirUnix() (string, error) {
	uid := os.Geteuid()
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil && u.HomeDir != "" {
		return u.HomeDir, nil
	}
	return os.UserHomeDir()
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
