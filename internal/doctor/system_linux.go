//go:build linux

package doctor

import (
	"context"
	"os"
	"runtime"
	"time"

	"github.com/victor-akande/weistack/internal/service"
)

type linuxSystem struct{}

func newRealSystem() System { return linuxSystem{} }

func (linuxSystem) GOOS() string { return runtime.GOOS }

func (linuxSystem) OpenReadOnly(path string) error { return openReadOnlyUnix(path) }

func (linuxSystem) OpenDir(path string) ([]string, error) { return openDirUnix(path) }

func (linuxSystem) AccessWrite(path string) error { return accessWriteUnix(path) }

func (linuxSystem) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path) //nolint:gosec // doctor reads fixed system/proc paths only
}

func (linuxSystem) Stat(path string) (FileStat, error) { return statUnix(path) }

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
