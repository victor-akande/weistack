package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// CheckNotInContainer refuses installation when WeiStack appears to be
// running inside a container.
func (s *System) CheckNotInContainer(ctx context.Context) error {
	if s.Getenv != nil {
		v := strings.ToLower(strings.TrimSpace(s.Getenv("WEISTACK_IN_CONTAINER")))
		if v != "" && v != "0" && v != "false" {
			return &Error{
				Kind: KindData,
				Err:  errors.New("weistack service cannot be installed inside a container (WEISTACK_IN_CONTAINER is set)"),
			}
		}
	}
	for _, marker := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := s.Lstat(marker); err == nil {
			return &Error{
				Kind: KindData,
				Err:  fmt.Errorf("weistack service cannot be installed inside a container (%s exists)", marker),
			}
		}
	}
	if s.GOOS == "linux" {
		if tool, err := s.FindTool("systemd-detect-virt"); err == nil {
			out, _, runErr := s.Run(ctx, tool, "--container")
			if runErr == nil {
				virt := strings.TrimSpace(string(out))
				if virt != "" && virt != "none" {
					return &Error{
						Kind: KindData,
						Err:  fmt.Errorf("weistack service cannot be installed inside a container (systemd-detect-virt reported %s)", virt),
					}
				}
				return &Error{
					Kind: KindData,
					Err:  errors.New("weistack service cannot be installed inside a container (detected by systemd-detect-virt)"),
				}
			}
		}
	}
	return nil
}
