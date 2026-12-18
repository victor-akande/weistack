//go:build darwin

package service

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	darwinMinUID    uint32 = 850
	darwinUserShell        = "/usr/bin/false"
	darwinUserHome         = "/var/empty"
	darwinRealName         = "WeiStack service"
)

func isNoLoginShell(shell string) bool {
	switch shell {
	case "/usr/bin/false", "/bin/false", "/usr/sbin/nologin", "/sbin/nologin":
		return true
	default:
		return false
	}
}

func parseDSCLList(out []byte) map[string]uint32 {
	result := make(map[string]uint32)
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		idx := strings.LastIndexAny(line, " \t")
		if idx <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:idx])
		idStr := strings.TrimSpace(line[idx+1:])
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil || id < 0 {
			continue
		}
		result[name] = uint32(id) //nolint:gosec // macOS UID/GID fits in uint32
	}
	return result
}

func parseDSCLReadValue(out []byte, key string) (string, error) {
	prefix := key + ":"
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(trimmed, prefix); ok {
			return strings.TrimSpace(v), nil
		}
	}
	return "", fmt.Errorf("dscl output missing %s", key)
}

func darwinUserCreateCommands(dscl string, id uint32) [][]string {
	idStr := strconv.FormatUint(uint64(id), 10)
	return [][]string{
		{dscl, ".", "-create", "/Groups/" + DarwinUser},
		{dscl, ".", "-create", "/Groups/" + DarwinUser, "PrimaryGroupID", idStr},
		{dscl, ".", "-create", "/Groups/" + DarwinUser, "RealName", darwinRealName},
		{dscl, ".", "-create", "/Users/" + DarwinUser},
		{dscl, ".", "-create", "/Users/" + DarwinUser, "UniqueID", idStr},
		{dscl, ".", "-create", "/Users/" + DarwinUser, "PrimaryGroupID", idStr},
		{dscl, ".", "-create", "/Users/" + DarwinUser, "UserShell", darwinUserShell},
		{dscl, ".", "-create", "/Users/" + DarwinUser, "NFSHomeDirectory", darwinUserHome},
		{dscl, ".", "-create", "/Users/" + DarwinUser, "IsHidden", "1"},
		{dscl, ".", "-create", "/Users/" + DarwinUser, "RealName", darwinRealName},
	}
}

func pickFreeDarwinID(ctx context.Context, s *System, dscl string) (uint32, error) {
	usersOut, stderr, err := s.Run(ctx, dscl, ".", "-list", "/Users", "UniqueID")
	if err != nil {
		return 0, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("listing macOS users with dscl: %s: %w", strings.TrimSpace(string(stderr)), err),
		}
	}
	groupsOut, stderr, err := s.Run(ctx, dscl, ".", "-list", "/Groups", "PrimaryGroupID")
	if err != nil {
		return 0, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("listing macOS groups with dscl: %s: %w", strings.TrimSpace(string(stderr)), err),
		}
	}
	users := parseDSCLList(usersOut)
	groups := parseDSCLList(groupsOut)
	used := make(map[uint32]bool, len(users)+len(groups))
	for _, id := range users {
		used[id] = true
	}
	for _, id := range groups {
		used[id] = true
	}
	for id := darwinMinUID; id < 65000; id++ {
		if !used[id] {
			return id, nil
		}
	}
	return 0, &Error{
		Kind: KindData,
		Err:  errors.New("no free UID/GID found above 850"),
	}
}

func lookupServiceUser(ctx context.Context, s *System) (*serviceUser, bool, error) {
	dscl, err := s.FindTool("dscl")
	if err != nil {
		return nil, false, err
	}
	usersOut, stderr, err := s.Run(ctx, dscl, ".", "-list", "/Users", "UniqueID")
	if err != nil {
		return nil, false, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("listing macOS users with dscl: %s: %w", strings.TrimSpace(string(stderr)), err),
		}
	}
	users := parseDSCLList(usersOut)
	uid, exists := users[DarwinUser]
	if !exists {
		return nil, false, nil
	}
	if uid == 0 {
		return nil, true, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("service user %s must not be root (UID 0)", DarwinUser),
		}
	}
	for name, otherUID := range users {
		if name != DarwinUser && otherUID == uid {
			return nil, true, &Error{
				Kind: KindData,
				Err:  fmt.Errorf("service user %s shares UID %d with %s", DarwinUser, uid, name),
			}
		}
	}

	shellOut, stderr, err := s.Run(ctx, dscl, ".", "-read", "/Users/"+DarwinUser, "UserShell")
	if err != nil {
		return nil, true, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("reading UserShell for %s: %s: %w", DarwinUser, strings.TrimSpace(string(stderr)), err),
		}
	}
	shell, err := parseDSCLReadValue(shellOut, "UserShell")
	if err != nil {
		return nil, true, &Error{Kind: KindData, Err: err}
	}
	if !isNoLoginShell(shell) {
		return nil, true, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("service user %s has login shell %q (expected /usr/bin/false or nologin)", DarwinUser, shell),
		}
	}

	userGIDOut, stderr, err := s.Run(ctx, dscl, ".", "-read", "/Users/"+DarwinUser, "PrimaryGroupID")
	if err != nil {
		return nil, true, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("reading PrimaryGroupID for %s: %s: %w", DarwinUser, strings.TrimSpace(string(stderr)), err),
		}
	}
	userGIDStr, err := parseDSCLReadValue(userGIDOut, "PrimaryGroupID")
	if err != nil {
		return nil, true, &Error{Kind: KindData, Err: err}
	}
	userGID, err := strconv.ParseUint(userGIDStr, 10, 32)
	if err != nil {
		return nil, true, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("invalid PrimaryGroupID %q for %s: %w", userGIDStr, DarwinUser, err),
		}
	}

	groupGIDOut, stderr, err := s.Run(ctx, dscl, ".", "-read", "/Groups/"+DarwinUser, "PrimaryGroupID")
	if err != nil {
		return nil, true, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("reading group %s: %s: %w", DarwinUser, strings.TrimSpace(string(stderr)), err),
		}
	}
	groupGIDStr, err := parseDSCLReadValue(groupGIDOut, "PrimaryGroupID")
	if err != nil {
		return nil, true, &Error{Kind: KindData, Err: err}
	}
	groupGID, err := strconv.ParseUint(groupGIDStr, 10, 32)
	if err != nil {
		return nil, true, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("invalid PrimaryGroupID %q for group %s: %w", groupGIDStr, DarwinUser, err),
		}
	}
	if groupGID != userGID {
		return nil, true, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("service user %s PrimaryGroupID %d does not match group %s PrimaryGroupID %d", DarwinUser, userGID, DarwinUser, groupGID),
		}
	}

	return &serviceUser{Name: DarwinUser, UID: uid, GID: uint32(userGID)}, true, nil
}

func ensureServiceUser(ctx context.Context, s *System) (serviceUser, error) {
	u, exists, err := lookupServiceUser(ctx, s)
	if err != nil {
		return serviceUser{}, err
	}
	if exists {
		return *u, nil
	}

	dscl, err := s.FindTool("dscl")
	if err != nil {
		return serviceUser{}, err
	}
	id, err := pickFreeDarwinID(ctx, s, dscl)
	if err != nil {
		return serviceUser{}, err
	}
	for _, cmd := range darwinUserCreateCommands(dscl, id) {
		if _, stderr, err := s.Run(ctx, cmd[0], cmd[1:]...); err != nil {
			return serviceUser{}, &Error{
				Kind: KindData,
				Err:  fmt.Errorf("creating macOS service account (%s): %s: %w", strings.Join(cmd, " "), strings.TrimSpace(string(stderr)), err),
			}
		}
	}

	u, exists, err = lookupServiceUser(ctx, s)
	if err != nil {
		return serviceUser{}, err
	}
	if !exists {
		return serviceUser{}, &Error{
			Kind: KindInternal,
			Err:  errors.New("service user _weistack was not found after dscl creation"),
		}
	}
	return *u, nil
}
