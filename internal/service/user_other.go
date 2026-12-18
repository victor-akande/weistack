//go:build !linux && !darwin

package service

import (
	"context"
	"errors"
)

func lookupServiceUser(_ context.Context, _ *System) (*serviceUser, bool, error) {
	return nil, false, &Error{
		Kind: KindData,
		Err:  errors.New("weistack service supports Linux (systemd) and macOS (launchd)"),
	}
}

func ensureServiceUser(_ context.Context, _ *System) (serviceUser, error) {
	return serviceUser{}, &Error{
		Kind: KindData,
		Err:  errors.New("weistack service supports Linux (systemd) and macOS (launchd)"),
	}
}
