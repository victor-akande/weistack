//go:build darwin

package doctor

import (
	"context"
	"runtime"
	"time"

	"golang.org/x/sys/unix"

	"github.com/victor-akande/weistack/internal/service"
)

const walkDirOpenFlags = unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_RDONLY

func unixStatMode(st unix.Stat_t) uint32 { return uint32(st.Mode) }

type darwinSystem struct{}

func newRealSystem() System { return darwinSystem{} }

func (darwinSystem) GOOS() string { return runtime.GOOS }

func (darwinSystem) OpenReadOnly(path string) error { return openReadOnlyUnix(path) }

func (darwinSystem) OpenDir(path string) ([]string, error) { return openDirUnix(path) }

func (darwinSystem) AccessWrite(path string) error { return accessWriteUnix(path) }

func (darwinSystem) ReadFile(path string) ([]byte, error) { return readFileUnix(path) }

func (darwinSystem) Stat(path string) (FileStat, error) { return statUnix(path) }

func (darwinSystem) Lstat(path string) (FileStat, error) { return lstatUnix(path) }

func (darwinSystem) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	return runWithTimeout(ctx, CommandTimeout, name, args...)
}

func (darwinSystem) CurrentUser() (int, string, error) { return currentUserUnix() }

func (darwinSystem) EffectiveCaps() (uint64, error) { return 0, nil }

func (darwinSystem) ReadMarker() (service.Marker, error) { return readMarkerUnix() }

func (darwinSystem) Now() time.Time { return time.Now() }
