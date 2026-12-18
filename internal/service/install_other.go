//go:build !linux && !darwin

package service

import (
	"context"
	"errors"

	"github.com/victor-akande/weistack/internal/core/config"
)

func installPlatform(
	_ context.Context,
	_ *System,
	_ InstallOptions,
	_ config.Config,
	_ []string,
) (*InstallResult, *PrintPlan, error) {
	return nil, nil, &Error{
		Kind: KindData,
		Err:  errors.New("weistack service supports Linux (systemd) and macOS (launchd)"),
	}
}
