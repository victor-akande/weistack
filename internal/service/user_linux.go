//go:build linux

package service

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	linuxPasswdPath   = "/etc/passwd"
	linuxGroupPath    = "/etc/group"
	linuxDefaultShell = "/usr/sbin/nologin"
)

func linuxUserCreateArgs(useraddPath string) []string {
	return []string{
		useraddPath,
		"--system",
		"--user-group",
		"--home-dir", LinuxStateDir,
		"--no-create-home",
		"--shell", linuxDefaultShell,
		LinuxUser,
	}
}

func isNoLoginShell(shell string) bool {
	switch shell {
	case "/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/false", "/bin/false":
		return true
	default:
		return false
	}
}

func lookupServiceUser(_ context.Context, s *System) (*serviceUser, bool, error) {
	passwdData, err := s.ReadFile(linuxPasswdPath)
	if err != nil {
		return nil, false, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("reading %s: %w", linuxPasswdPath, err),
		}
	}

	var (
		found bool
		uid   uint32
		gid   uint32
		shell string
	)
	for _, line := range strings.Split(string(passwdData), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 7 || fields[0] != LinuxUser {
			continue
		}
		u, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil {
			return nil, true, &Error{
				Kind: KindData,
				Err:  fmt.Errorf("invalid UID %q for user %s in %s: %w", fields[2], LinuxUser, linuxPasswdPath, err),
			}
		}
		g, err := strconv.ParseUint(fields[3], 10, 32)
		if err != nil {
			return nil, true, &Error{
				Kind: KindData,
				Err:  fmt.Errorf("invalid GID %q for user %s in %s: %w", fields[3], LinuxUser, linuxPasswdPath, err),
			}
		}
		found = true
		uid = uint32(u)
		gid = uint32(g)
		shell = fields[6]
		break
	}
	if !found {
		return nil, false, nil
	}

	if uid == 0 {
		return nil, true, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("service user %s must not be root (UID 0)", LinuxUser),
		}
	}
	if uid >= 1000 {
		return nil, true, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("service user %s (UID %d) is not a system user (UID must be less than 1000)", LinuxUser, uid),
		}
	}
	if !isNoLoginShell(shell) {
		return nil, true, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("service user %s has login shell %q (expected nologin or false)", LinuxUser, shell),
		}
	}

	groupName, err := lookupLinuxGroupName(s, gid)
	if err != nil {
		return nil, true, err
	}
	if groupName != LinuxUser {
		return nil, true, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("service user %s primary group is %q (GID %d), want %q", LinuxUser, groupName, gid, LinuxUser),
		}
	}
	return &serviceUser{Name: LinuxUser, UID: uid, GID: gid}, true, nil
}

func lookupLinuxGroupName(s *System, targetGID uint32) (string, error) {
	groupData, err := s.ReadFile(linuxGroupPath)
	if err != nil {
		return "", &Error{
			Kind: KindData,
			Err:  fmt.Errorf("reading %s: %w", linuxGroupPath, err),
		}
	}
	for _, line := range strings.Split(string(groupData), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 3 {
			continue
		}
		g, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil {
			continue
		}
		if uint32(g) == targetGID {
			return fields[0], nil
		}
	}
	return "", &Error{
		Kind: KindData,
		Err:  fmt.Errorf("primary group GID %d for user %s not found in %s", targetGID, LinuxUser, linuxGroupPath),
	}
}

func ensureServiceUser(ctx context.Context, s *System) (serviceUser, error) {
	u, exists, err := lookupServiceUser(ctx, s)
	if err != nil {
		return serviceUser{}, err
	}
	if exists {
		return *u, nil
	}

	useradd, err := s.FindTool("useradd")
	if err != nil {
		return serviceUser{}, err
	}
	cmd := linuxUserCreateArgs(useradd)
	if _, stderr, err := s.Run(ctx, cmd[0], cmd[1:]...); err != nil {
		msg := strings.TrimSpace(string(stderr))
		if msg != "" {
			return serviceUser{}, &Error{
				Kind: KindData,
				Err:  fmt.Errorf("creating service user %s: %s: %w", LinuxUser, msg, err),
			}
		}
		return serviceUser{}, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("creating service user %s: %w", LinuxUser, err),
		}
	}

	u, exists, err = lookupServiceUser(ctx, s)
	if err != nil {
		return serviceUser{}, err
	}
	if !exists {
		return serviceUser{}, &Error{
			Kind: KindInternal,
			Err:  errors.New("service user weistack was not found after useradd"),
		}
	}
	return *u, nil
}
