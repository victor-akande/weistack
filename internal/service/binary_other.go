//go:build !linux && !darwin

package service

import "errors"

func verifyBinaryPlatform(_ *System, _ string, _ FileMeta) error {
	return &Error{
		Kind: KindData,
		Err:  errors.New("weistack service supports Linux (systemd) and macOS (launchd)"),
	}
}
