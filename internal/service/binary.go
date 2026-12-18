package service

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode"
)

const forbiddenPathChars = "\"'\\$%;"

// checkBinaryPathChars enforces the character rule for ExecStart binary
// paths (§9.5): whitespace, control characters, quotes, backslash, '$', '%'
// and ';' are refused.
func checkBinaryPathChars(s string) error {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune(forbiddenPathChars, r) {
			return &Error{
				Kind: KindUsage,
				Err:  fmt.Errorf("contains forbidden character %q", r),
			}
		}
	}
	return nil
}

func binaryInstallHint(goos string) string {
	switch goos {
	case "linux":
		return "sudo install -m 0755 weistack /usr/local/bin/weistack, then sudo /usr/local/bin/weistack service install"
	case "darwin":
		return "sudo install -d -o root -g wheel -m 0755 /usr/local/libexec/weistack && sudo install -o root -g wheel -m 0755 weistack /usr/local/libexec/weistack/weistack, then sudo /usr/local/libexec/weistack/weistack service install"
	default:
		return ""
	}
}

func withBinaryHint(err error, goos string) error {
	hint := binaryInstallHint(goos)
	var se *Error
	if errors.As(err, &se) {
		if se.Hint != "" || hint == "" {
			return err
		}
		return &Error{Kind: se.Kind, Hint: hint, Err: se.Err}
	}
	return &Error{Kind: KindData, Hint: hint, Err: err}
}

// CheckBinary validates the currently running WeiStack binary against P3,
// the character rule, and platform identity checks, returning its resolved
// path and SHA-256 hex digest.
func (s *System) CheckBinary() (resolvedPath, sha256Hex string, err error) {
	exe, err := s.Executable()
	if err != nil {
		return "", "", &Error{
			Kind: KindData,
			Hint: binaryInstallHint(s.GOOS),
			Err:  fmt.Errorf("cannot locate running binary: %w", err),
		}
	}
	if err := checkBinaryPathChars(exe); err != nil {
		return "", "", &Error{
			Kind: KindUsage,
			Hint: binaryInstallHint(s.GOOS),
			Err:  fmt.Errorf("binary path %q: %w", exe, err),
		}
	}
	resolved, err := s.CheckRootOwnedChain(exe)
	if err != nil {
		return "", "", withBinaryHint(err, s.GOOS)
	}
	if err := checkBinaryPathChars(resolved); err != nil {
		return "", "", &Error{
			Kind: KindUsage,
			Hint: binaryInstallHint(s.GOOS),
			Err:  fmt.Errorf("resolved binary path %q: %w", resolved, err),
		}
	}
	meta, err := s.Lstat(resolved)
	if err != nil {
		return "", "", withBinaryHint(&Error{
			Kind: KindData,
			Err:  fmt.Errorf("cannot inspect binary %s: %w", resolved, err),
		}, s.GOOS)
	}
	if !meta.Mode.IsRegular() {
		return "", "", &Error{
			Kind: KindData,
			Hint: binaryInstallHint(s.GOOS),
			Err:  fmt.Errorf("binary %s is not a regular file", resolved),
		}
	}
	if s.VerifyBinary != nil {
		if err := s.VerifyBinary(resolved, meta); err != nil {
			return "", "", withBinaryHint(err, s.GOOS)
		}
	} else if err := verifyBinaryPlatform(s, resolved, meta); err != nil {
		return "", "", withBinaryHint(err, s.GOOS)
	}
	data, err := s.ReadFile(resolved)
	if err != nil {
		return "", "", withBinaryHint(&Error{
			Kind: KindData,
			Err:  fmt.Errorf("reading binary %s: %w", resolved, err),
		}, s.GOOS)
	}
	sum := sha256.Sum256(data)
	return resolved, hex.EncodeToString(sum[:]), nil
}
