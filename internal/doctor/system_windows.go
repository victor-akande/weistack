//go:build windows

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

var errWindowsUnsupported = errors.New("not supported on Windows")

type windowsSystem struct{ hostReach }

func newRealSystem() System { return windowsSystem{} }

func (windowsSystem) GOOS() string { return runtime.GOOS }

func (windowsSystem) OpenReadOnly(path string) error {
	f, err := os.Open(path) //nolint:gosec // access probe opens then closes immediately
	if err != nil {
		return err
	}
	_ = f.Close()
	return nil
}

func (windowsSystem) OpenDir(path string) ([]string, error) {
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

func (windowsSystem) AccessWrite(string) error { return errWindowsUnsupported }

func (windowsSystem) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path) //nolint:gosec // fixed paths only
}

func (windowsSystem) Stat(path string) (FileStat, error) {
	info, err := os.Stat(path)
	if err != nil {
		return FileStat{}, err
	}
	return FileStat{
		Mode:  info.Mode(),
		IsDir: info.IsDir(),
	}, nil
}

func (windowsSystem) Lstat(path string) (FileStat, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return FileStat{}, err
	}
	return FileStat{
		Mode:  info.Mode(),
		IsDir: info.IsDir(),
	}, nil
}

func (windowsSystem) WalkDir(string, func(string, FileStat, error) error) error {
	return errWindowsUnsupported
}

func (windowsSystem) Mounts() ([]Mount, error) { return nil, nil }

func (windowsSystem) GetXattr(string, string) ([]byte, error) {
	return nil, errWindowsUnsupported
}

func (windowsSystem) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	return runWithTimeout(ctx, commandTimeout(name), name, args...)
}

func (windowsSystem) LookPath(string) (string, error) {
	return "", errWindowsUnsupported
}

func (windowsSystem) DialUnix(context.Context, string) error {
	return errWindowsUnsupported
}

func (windowsSystem) CurrentUser() (int, string, error) {
	name := "unknown"
	if u, err := user.Current(); err == nil && u.Username != "" {
		name = u.Username
	}
	return -1, name, nil
}

func (windowsSystem) UserHomeDir() (string, error) { return os.UserHomeDir() }

func (windowsSystem) EffectiveGroups() ([]int, error) { return nil, errWindowsUnsupported }

func (windowsSystem) LookupGroupName(int) (string, error) { return "", errWindowsUnsupported }

func (windowsSystem) EffectiveCaps() (uint64, error) { return 0, nil }

func (windowsSystem) PID() int { return os.Getpid() }

func (windowsSystem) ReadMarker() (service.Marker, error) {
	return service.Marker{}, errWindowsUnsupported
}

func (windowsSystem) Now() time.Time { return time.Now() }
