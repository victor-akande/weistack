// Package doctor checks whether a running WeiStack instance is isolated from
// the invoking OS user. It never requires root, never switches users, and never
// reads secret file contents.
package doctor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/service"
)

// errStateDirChanged reports that the state directory's device and inode
// changed while doctor was checking it (C-024-2).
var errStateDirChanged = errors.New("state directory was replaced during the check")

// CommandTimeout is the maximum time an external probe command may run.
const CommandTimeout = 5 * time.Second

// PackageCommandTimeout is the limit for package-manager queries (dpkg,
// rpm), which read the whole package database and can take longer than
// CommandTimeout on a large host (#311).
const PackageCommandTimeout = 60 * time.Second

// commandTimeout is the limit for running name.
func commandTimeout(name string) time.Duration {
	switch filepath.Base(name) {
	case "dpkg", "dpkg-query", "rpm":
		return PackageCommandTimeout
	}
	return CommandTimeout
}

// FileStat holds the file metadata needed by doctor probes.
type FileStat struct {
	Mode  fs.FileMode
	UID   uint32
	GID   uint32
	Dev   uint64
	Ino   uint64
	IsDir bool
}

// System abstracts every OS file, process, user, capability, marker, socket,
// group, xattr, and command access made by doctor so every probe is testable
// without root and without touching real host paths.
//
// By design, System has no ptrace or task_for_pid method: doctor never attaches
// to the server process.
type System interface {
	Reach
	GOOS() string
	OpenReadOnly(path string) error
	OpenDir(path string) ([]string, error)
	AccessWrite(path string) error
	ReadFile(path string) ([]byte, error)
	Stat(path string) (FileStat, error)
	Lstat(path string) (FileStat, error)
	WalkDir(root string, fn func(path string, st FileStat, err error) error) error
	GetXattr(path, attr string) ([]byte, error)
	// Mounts lists the mount points and whether each is mounted nosuid.
	// Platforms without that information return nil.
	Mounts() ([]Mount, error)
	Run(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)
	LookPath(file string) (string, error)
	DialUnix(ctx context.Context, socketPath string) error
	CurrentUser() (uid int, username string, err error)
	UserHomeDir() (string, error)
	EffectiveGroups() ([]int, error)
	LookupGroupName(gid int) (string, error)
	EffectiveCaps() (uint64, error)
	PID() int
	ReadMarker() (service.Marker, error)
	Now() time.Time
}

// RealSystem returns a System backed by the host operating system.
func RealSystem() System {
	return newRealSystem()
}

func runWithTimeout(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, []byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, name, args...) //nolint:gosec // probe commands and arguments are fixed by doctor checks
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	cmd.Dir = "/" // rpm fails where this user cannot read, as after sudo -u in another's home
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if runCtx.Err() != nil {
		return stdout.Bytes(), stderr.Bytes(), runCtx.Err()
	}
	return stdout.Bytes(), stderr.Bytes(), err
}

// parseProcCapEff parses the CapEff hex bitmask line from /proc/<pid>/status.
func parseProcCapEff(data []byte) (uint64, error) {
	for _, line := range strings.Split(string(data), "\n") {
		rest, ok := strings.CutPrefix(line, "CapEff:")
		if !ok {
			continue
		}
		hexStr := strings.TrimSpace(rest)
		if hexStr == "" {
			return 0, errors.New("empty CapEff in /proc/self/status")
		}
		v, err := strconv.ParseUint(hexStr, 16, 64)
		if err != nil {
			return 0, fmt.Errorf("parsing CapEff %q: %w", hexStr, err)
		}
		return v, nil
	}
	return 0, errors.New("CapEff not found in /proc/self/status")
}

// Mount is one mount point and whether it is mounted nosuid.
type Mount struct {
	Point  string
	NoSUID bool
}
