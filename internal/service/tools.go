package service

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

func toolCandidates(goos, name string) []string {
	switch goos {
	case "linux":
		switch name {
		case "systemctl":
			return []string{"/usr/bin/systemctl", "/bin/systemctl"}
		case "systemd-detect-virt":
			return []string{"/usr/bin/systemd-detect-virt", "/bin/systemd-detect-virt"}
		case "useradd":
			return []string{"/usr/sbin/useradd", "/sbin/useradd"}
		case "userdel":
			return []string{"/usr/sbin/userdel", "/sbin/userdel"}
		}
	case "darwin":
		switch name {
		case "launchctl":
			return []string{"/bin/launchctl"}
		case "dscl":
			return []string{"/usr/bin/dscl"}
		case "sudo":
			return []string{"/usr/bin/sudo"}
		case "getconf":
			return []string{"/usr/bin/getconf"}
		}
	}
	return nil
}

// FindTool returns the checked absolute path of an external system tool.
// Candidates are verified through CheckRootOwnedChain and must resolve to a
// regular executable file.
func (s *System) FindTool(name string) (string, error) {
	cands := toolCandidates(s.GOOS, name)
	if len(cands) == 0 {
		return "", &Error{
			Kind: KindData,
			Err:  fmt.Errorf("unknown system tool %q for %s", name, s.GOOS),
		}
	}
	var lastErr error
	for _, cand := range cands {
		resolved, err := s.CheckRootOwnedChain(cand)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				lastErr = err
			}
			continue
		}
		meta, err := s.Lstat(resolved)
		if err != nil {
			lastErr = err
			continue
		}
		if !meta.Mode.IsRegular() || meta.Mode.Perm()&0o111 == 0 {
			lastErr = fmt.Errorf("%s is not a regular executable file", resolved)
			continue
		}
		return resolved, nil
	}
	if lastErr != nil {
		return "", &Error{
			Kind: KindData,
			Err:  fmt.Errorf("cannot use system tool %s: %w", name, lastErr),
		}
	}
	return "", &Error{
		Kind: KindData,
		Err:  fmt.Errorf("system tool %s not found in %s", name, strings.Join(cands, ", ")),
	}
}
