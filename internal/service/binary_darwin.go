//go:build darwin

package service

import (
	"debug/buildinfo"
	"fmt"
)

const weistackModulePath = "github.com/victor-akande/weistack"

func verifyBinaryPlatform(_ *System, resolved string, _ FileMeta) error {
	bi, err := buildinfo.ReadFile(resolved)
	if err != nil {
		return &Error{Kind: KindData, Err: fmt.Errorf("reading Go build info from %s: %w", resolved, err)}
	}
	if bi.Main.Path != weistackModulePath {
		return &Error{
			Kind: KindData,
			Err:  fmt.Errorf("binary %s has module path %q, want %q", resolved, bi.Main.Path, weistackModulePath),
		}
	}
	return nil
}
