//go:build linux

package service

import "fmt"

func verifyBinaryPlatform(s *System, resolved string, meta FileMeta) error {
	selfMeta, err := s.Stat("/proc/self/exe")
	if err != nil {
		return &Error{Kind: KindData, Err: fmt.Errorf("cannot inspect /proc/self/exe: %w", err)}
	}
	if selfMeta.Dev != meta.Dev || selfMeta.Ino != meta.Ino {
		return &Error{
			Kind: KindData,
			Err:  fmt.Errorf("binary %s does not match the running process (/proc/self/exe)", resolved),
		}
	}
	return nil
}
