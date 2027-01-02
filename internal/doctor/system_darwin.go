//go:build darwin

package doctor

import (
	"context"
	"os"
	"runtime"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/victor-akande/weistack/internal/service"
)

// walkDirOpenFlags open each directory of a walked path with search
// permission alone (O_SEARCH, macOS 13 and later), as the kernel's own
// path lookup needs. O_RDONLY would need read permission too, so a
// directory the user may cross but not list stopped the walk, and doctor
// reported a readable file as unreadable (found by CI on macOS, #283).
const walkDirOpenFlags = unix.O_SEARCH | unix.O_CLOEXEC

// walkSupported refuses the walk before macOS 13 (Darwin 22), which has
// no O_SEARCH: there a walk could neither cross a search-only directory
// nor be trusted to refuse one, so the checks cannot run (C-043-4). It is
// an ENOTSUP error, never a permission error, so no check reads it as a
// refusal.
func walkSupported() error {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return err
	}
	if darwinMajor(unix.ByteSliceToString(u.Release[:])) < 22 {
		return syscall.ENOTSUP
	}
	return nil
}

// darwinMajor parses the major version of a Darwin release, such as
// "23.6.0"; anything unparsable is 0.
func darwinMajor(release string) int {
	n := 0
	for _, c := range release {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func unixStatMode(st unix.Stat_t) uint32       { return uint32(st.Mode) }
func unixStatDev(st unix.Stat_t) uint64        { return uint64(uint32(st.Dev)) } //nolint:gosec // dev_t is an opaque device identifier
func syscallStatDev(st *syscall.Stat_t) uint64 { return uint64(uint32(st.Dev)) } //nolint:gosec // dev_t is an opaque device identifier

type darwinSystem struct{ hostReach }

func newRealSystem() System { return darwinSystem{} }

func (darwinSystem) GOOS() string { return runtime.GOOS }

func (darwinSystem) OpenReadOnly(path string) error { return openReadOnlyUnix(path) }

func (darwinSystem) OpenDir(path string) ([]string, error) { return openDirUnix(path) }

func (darwinSystem) AccessWrite(path string) error { return accessWriteUnix(path) }

func (darwinSystem) ReadFile(path string) ([]byte, error) { return readFileUnix(path) }

func (darwinSystem) Stat(path string) (FileStat, error) { return statUnix(path) }

func (darwinSystem) Lstat(path string) (FileStat, error) { return lstatUnix(path) }

func (darwinSystem) WalkDir(root string, fn func(path string, st FileStat, err error) error) error {
	return walkDirUnix(root, fn)
}

func (darwinSystem) Mounts() ([]Mount, error) { return nil, nil }

func (darwinSystem) GetXattr(string, string) ([]byte, error) { return nil, syscall.ENOTSUP }

func (darwinSystem) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	return runWithTimeout(ctx, commandTimeout(name), name, args...)
}

func (darwinSystem) LookPath(file string) (string, error) { return lookPathUnix(file) }

func (darwinSystem) DialUnix(ctx context.Context, socketPath string) error {
	return dialUnix(ctx, socketPath)
}

func (darwinSystem) CurrentUser() (int, string, error) { return currentUserUnix() }

func (darwinSystem) UserHomeDir() (string, error) { return userHomeDirUnix() }

func (darwinSystem) EffectiveGroups() ([]int, error) { return effectiveGroupsUnix() }

func (darwinSystem) LookupGroupName(gid int) (string, error) { return lookupGroupNameUnix(gid) }

func (darwinSystem) EffectiveCaps() (uint64, error) { return 0, nil }

func (darwinSystem) PID() int { return os.Getpid() }

func (darwinSystem) ReadMarker() (service.Marker, error) { return readMarkerUnix() }

func (darwinSystem) Now() time.Time { return time.Now() }
