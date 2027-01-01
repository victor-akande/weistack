//go:build linux

package doctor

import (
	"context"
	"errors"
	"os"
	"runtime"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/victor-akande/weistack/internal/service"
)

const (
	walkDirOpenFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC
	maxXattrBytes    = 64 * 1024
)

func unixStatMode(st unix.Stat_t) uint32       { return st.Mode }
func unixStatDev(st unix.Stat_t) uint64        { return st.Dev }
func syscallStatDev(st *syscall.Stat_t) uint64 { return st.Dev }

type linuxSystem struct{ hostReach }

func newRealSystem() System { return linuxSystem{} }

func (linuxSystem) GOOS() string { return runtime.GOOS }

func (linuxSystem) OpenReadOnly(path string) error { return openReadOnlyUnix(path) }

func (linuxSystem) OpenDir(path string) ([]string, error) { return openDirUnix(path) }

func (linuxSystem) AccessWrite(path string) error { return accessWriteUnix(path) }

func (linuxSystem) ReadFile(path string) ([]byte, error) { return readFileUnix(path) }

func (linuxSystem) Stat(path string) (FileStat, error) { return statUnix(path) }

func (linuxSystem) Lstat(path string) (FileStat, error) { return lstatUnix(path) }

func (linuxSystem) WalkDir(root string, fn func(path string, st FileStat, err error) error) error {
	return walkDirUnix(root, fn)
}

// Mounts reads /proc/self/mountinfo: field 5 is the mount point and field
// 6 the per-mount options, where nosuid appears.
func (linuxSystem) Mounts() ([]Mount, error) {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	return parseMountinfo(string(data)), nil
}

func (linuxSystem) GetXattr(path, attr string) ([]byte, error) {
	for range 2 {
		sz, err := unix.Lgetxattr(path, attr, nil)
		if err != nil {
			return nil, err
		}
		if sz == 0 {
			return []byte{}, nil
		}
		if sz > maxXattrBytes {
			return nil, syscall.E2BIG
		}
		buf := make([]byte, sz)
		n, err := unix.Lgetxattr(path, attr, buf)
		if errors.Is(err, syscall.ERANGE) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return buf[:n], nil
	}
	return nil, syscall.ERANGE
}

func (linuxSystem) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	return runWithTimeout(ctx, commandTimeout(name), name, args...)
}

func (linuxSystem) LookPath(file string) (string, error) { return lookPathUnix(file) }

func (linuxSystem) DialUnix(ctx context.Context, socketPath string) error {
	return dialUnix(ctx, socketPath)
}

func (linuxSystem) CurrentUser() (int, string, error) { return currentUserUnix() }

func (linuxSystem) UserHomeDir() (string, error) { return userHomeDirUnix() }

func (linuxSystem) EffectiveGroups() ([]int, error) { return effectiveGroupsUnix() }

func (linuxSystem) LookupGroupName(gid int) (string, error) { return lookupGroupNameUnix(gid) }

func (linuxSystem) EffectiveCaps() (uint64, error) {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, err
	}
	return parseProcCapEff(data)
}

func (linuxSystem) PID() int { return os.Getpid() }

func (linuxSystem) ReadMarker() (service.Marker, error) { return readMarkerUnix() }

func (linuxSystem) Now() time.Time { return time.Now() }

// walkSupported: O_PATH has been in Linux since 2.6.39.
func walkSupported() error { return nil }
