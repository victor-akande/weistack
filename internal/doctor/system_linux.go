//go:build linux

package doctor

import (
	"context"
	"os"
	"runtime"
	"time"

	"golang.org/x/sys/unix"

	"github.com/victor-akande/weistack/internal/service"
)

const walkDirOpenFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC

func unixStatMode(st unix.Stat_t) uint32 { return st.Mode }

type linuxSystem struct{}

func newRealSystem() System { return linuxSystem{} }

func (linuxSystem) GOOS() string { return runtime.GOOS }

func (linuxSystem) OpenReadOnly(path string) error { return openReadOnlyUnix(path) }

func (linuxSystem) OpenDir(path string) ([]string, error) { return openDirUnix(path) }

func (linuxSystem) AccessWrite(path string) error { return accessWriteUnix(path) }

func (linuxSystem) ReadFile(path string) ([]byte, error) { return readFileUnix(path) }

func (linuxSystem) Stat(path string) (FileStat, error) { return statUnix(path) }

func (linuxSystem) Lstat(path string) (FileStat, error) { return lstatUnix(path) }

func (linuxSystem) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	return runWithTimeout(ctx, CommandTimeout, name, args...)
}

func (linuxSystem) CurrentUser() (int, string, error) { return currentUserUnix() }

func (linuxSystem) EffectiveCaps() (uint64, error) {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, err
	}
	return parseProcCapEff(data)
}

func (linuxSystem) ReadMarker() (service.Marker, error) { return readMarkerUnix() }

func (linuxSystem) Now() time.Time { return time.Now() }
