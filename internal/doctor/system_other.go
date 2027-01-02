//go:build !linux && !darwin && !windows

package doctor

import (
	"context"
	"errors"
	"os"
	"os/user"
	"runtime"
	"time"

	"github.com/victor-akande/weistack/internal/service"
)

var errPlatformUnsupported = errors.New("unsupported platform")

type otherSystem struct{ hostReach }

func newRealSystem() System { return otherSystem{} }

func (otherSystem) GOOS() string { return runtime.GOOS }

func (otherSystem) OpenReadOnly(string) error { return errPlatformUnsupported }

func (otherSystem) OpenDir(string) ([]string, error) { return nil, errPlatformUnsupported }

func (otherSystem) AccessWrite(string) error { return errPlatformUnsupported }

func (otherSystem) ReadFile(string) ([]byte, error) { return nil, errPlatformUnsupported }

func (otherSystem) Stat(string) (FileStat, error) { return FileStat{}, errPlatformUnsupported }

func (otherSystem) Lstat(string) (FileStat, error) { return FileStat{}, errPlatformUnsupported }

func (otherSystem) WalkDir(string, func(string, FileStat, error) error) error {
	return errPlatformUnsupported
}

func (otherSystem) Mounts() ([]Mount, error) { return nil, nil }

func (otherSystem) GetXattr(string, string) ([]byte, error) { return nil, errPlatformUnsupported }

func (otherSystem) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	return runWithTimeout(ctx, commandTimeout(name), name, args...)
}

func (otherSystem) LookPath(string) (string, error) { return "", errPlatformUnsupported }

func (otherSystem) DialUnix(context.Context, string) error { return errPlatformUnsupported }

func (otherSystem) CurrentUser() (int, string, error) {
	uid := os.Geteuid()
	name := "unknown"
	if u, err := user.Current(); err == nil && u.Username != "" {
		name = u.Username
	}
	return uid, name, nil
}

func (otherSystem) UserHomeDir() (string, error) { return "", errPlatformUnsupported }

func (otherSystem) EffectiveGroups() ([]int, error) { return nil, errPlatformUnsupported }

func (otherSystem) LookupGroupName(int) (string, error) { return "", errPlatformUnsupported }

func (otherSystem) EffectiveCaps() (uint64, error) { return 0, nil }

func (otherSystem) PID() int { return os.Getpid() }

func (otherSystem) ReadMarker() (service.Marker, error) {
	return service.Marker{}, errPlatformUnsupported
}

func (otherSystem) Now() time.Time { return time.Now() }
