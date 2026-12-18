//go:build unix

package doctor

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/victor-akande/weistack/internal/service"
)

func openReadOnlyUnix(path string) error {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	_ = unix.Close(fd)
	return nil
}

func openDirUnix(path string) ([]string, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	return names, nil
}

func accessWriteUnix(path string) error {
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
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return FileStat{}, fmt.Errorf("stat %s: unexpected file metadata", path)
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
