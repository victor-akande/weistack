package service

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/netx"
)

// FixedToolEnv is the sanitized environment passed to every external system
// tool run by root.
var FixedToolEnv = []string{
	"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
	"LANG=C",
	"LC_ALL=C",
}

// FileMeta holds the filesystem metadata needed for ownership, mode, and
// device/inode checks across platforms.
type FileMeta struct {
	Mode fs.FileMode
	UID  uint32
	GID  uint32
	Dev  uint64
	Ino  uint64
}

// System abstracts OS operations for installing, verifying, and removing the
// WeiStack system service so tests can inject fake roots, metadata, and
// commands cleanly.
type System struct {
	GOOS               string
	RootUID            uint32
	EUID               func() int
	Getenv             func(string) string
	Executable         func() (string, error)
	Lstat              func(path string) (FileMeta, error)
	Stat               func(path string) (FileMeta, error)
	EvalSymlinks       func(path string) (string, error)
	ReadFile           func(path string) ([]byte, error)
	ReadServiceFileFn  func(path string, uid uint32) ([]byte, error)
	WriteFile          func(path string, data []byte, perm fs.FileMode) error
	WriteExclusiveFile func(path string, data []byte, perm fs.FileMode, uid, gid int) error
	MkdirAll           func(path string, perm fs.FileMode) error
	Chown              func(path string, uid, gid int) error
	Chmod              func(path string, perm fs.FileMode) error
	Remove             func(path string) error
	RemoveAll          func(path string) error
	Rename             func(oldpath, newpath string) error
	ReadDir            func(path string) ([]fs.DirEntry, error)
	RunCmd             func(ctx context.Context, path string, args []string, env []string) (stdout, stderr []byte, err error)
	HasIPv6Loopback    func() bool
	TryListen          func(addr string) error // listens on a TCP address and stops
	ListMounts         func() ([]Mount, error)
	Now                func() time.Time
	VerifyBinary       func(resolved string, meta FileMeta) error
	ProveFn            func(ctx context.Context, t Target, readCA func() ([]byte, error)) (string, error)
}

// RealSystem returns a System wired to the real operating system.
func RealSystem() *System {
	return &System{
		GOOS:               runtime.GOOS,
		RootUID:            0,
		EUID:               euid,
		Getenv:             os.Getenv,
		Executable:         os.Executable,
		Lstat:              lstatMeta,
		Stat:               statMeta,
		EvalSymlinks:       filepath.EvalSymlinks,
		ReadFile:           os.ReadFile,
		ReadServiceFileFn:  ReadServiceFile,
		WriteFile:          os.WriteFile,
		WriteExclusiveFile: writeExclusiveFile,
		MkdirAll:           os.MkdirAll,
		Chown:              chown,
		Chmod:              os.Chmod,
		Remove:             os.Remove,
		RemoveAll:          os.RemoveAll,
		Rename:             os.Rename,
		ReadDir:            os.ReadDir,
		RunCmd:             runCmd,
		HasIPv6Loopback:    netx.HasIPv6Loopback,
		TryListen:          tryListen,
		ListMounts:         listMounts,
		Now:                time.Now,
		ProveFn:            Prove,
	}
}

// ReadServiceFile opens path without following symlinks, checks that it is
// a regular file owned by uid, and returns its contents.
func ReadServiceFile(path string, uid uint32) ([]byte, error) {
	return readServiceFile(path, uid)
}

func runCmd(ctx context.Context, path string, args, env []string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, path, args...) //nolint:gosec // path is validated absolute by System.Run
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

// Run executes an external tool at an absolute path with FixedToolEnv.
// Non-absolute paths are refused.
func (s *System) Run(ctx context.Context, path string, args ...string) ([]byte, []byte, error) {
	if !strings.HasPrefix(path, "/") || !filepath.IsAbs(path) {
		return nil, nil, &Error{
			Kind: KindInternal,
			Err:  fmt.Errorf("refusing to run external tool with non-absolute path %q", path),
		}
	}
	env := append([]string(nil), FixedToolEnv...)
	return s.RunCmd(ctx, path, args, env)
}

// CheckRootOwnedChain verifies that p is an absolute path where every
// component before and after symlink resolution is owned by s.RootUID and
// (for non-symlinks) not group- or world-writable. It returns the resolved
// path.
func (s *System) CheckRootOwnedChain(p string) (string, error) {
	if p == "" || !strings.HasPrefix(p, "/") || !filepath.IsAbs(p) {
		return "", &Error{Kind: KindData, Err: fmt.Errorf("path %q must be absolute", p)}
	}
	if err := s.checkRootOwnedComponents(p); err != nil {
		return "", err
	}
	resolved, err := s.EvalSymlinks(p)
	if err != nil {
		return "", &Error{Kind: KindData, Err: fmt.Errorf("resolving %s: %w", p, err)}
	}
	if resolved == "" || !strings.HasPrefix(resolved, "/") || !filepath.IsAbs(resolved) {
		return "", &Error{Kind: KindData, Err: fmt.Errorf("resolved path %q for %s must be absolute", resolved, p)}
	}
	if err := s.checkRootOwnedComponents(resolved); err != nil {
		return "", err
	}
	return resolved, nil
}

func (s *System) checkRootOwnedComponents(p string) error {
	for _, comp := range pathComponents(p) {
		meta, err := s.Lstat(comp)
		if err != nil {
			return &Error{Kind: KindData, Err: fmt.Errorf("cannot inspect %s: %w", comp, err)}
		}
		if meta.UID != s.RootUID {
			return &Error{
				Kind: KindData,
				Err:  fmt.Errorf("%s is owned by UID %d, must be owned by UID %d", comp, meta.UID, s.RootUID),
			}
		}
		if meta.Mode&fs.ModeSymlink == 0 && meta.Mode.Perm()&0o022 != 0 {
			return &Error{
				Kind: KindData,
				Err:  fmt.Errorf("%s has mode %04o; must not be group- or world-writable", comp, meta.Mode.Perm()),
			}
		}
	}
	return nil
}

func pathComponents(p string) []string {
	out := []string{"/"}
	trimmed := strings.TrimPrefix(p, "/")
	if trimmed == "" {
		return out
	}
	var cur string
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." {
			continue
		}
		cur += "/" + seg
		out = append(out, cur)
	}
	return out
}

func tryListen(addr string) error {
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", addr)
	if err != nil {
		return err
	}
	return l.Close()
}
