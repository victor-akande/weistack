package doctor

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

const (
	removeSudoFix = "remove sudo rules for the invoking user"
)

// exitCoder is implemented by *exec.ExitError as well as test fake exit errors.
type exitCoder interface {
	ExitCode() int
}

func isExitError(err error) bool {
	if err == nil {
		return false
	}
	var ec exitCoder
	return errors.As(err, &ec)
}

func summarizeCmdErr(stderr, stdout []byte, err error) string {
	for _, b := range [][]byte{stderr, stdout} {
		if msg := strings.TrimSpace(string(b)); msg != "" {
			if nl := strings.IndexByte(msg, '\n'); nl >= 0 {
				msg = strings.TrimSpace(msg[:nl])
			}
			if msg != "" {
				return msg
			}
		}
	}
	if err != nil {
		return err.Error()
	}
	return "unknown error"
}

func isSudoPasswordPrompt(lower string) bool {
	return strings.Contains(lower, "password is required") ||
		strings.Contains(lower, "password:") ||
		strings.Contains(lower, "askpass") ||
		strings.Contains(lower, "terminal is required")
}

func isSudoNoRules(lower string) bool {
	return strings.Contains(lower, "may not run sudo") ||
		strings.Contains(lower, "not allowed to run sudo") ||
		strings.Contains(lower, "not in the sudoers")
}

func checkSudo(ctx context.Context, sys System) Check {
	const id = "sudo"
	switch sys.GOOS() {
	case "linux", "darwin":
	default:
		return cannotRunCheck(id, fmt.Sprintf("unsupported OS %s", sys.GOOS()), "")
	}

	_, _, err := sys.Run(ctx, "sudo", "-n", "true")
	if err == nil {
		return failCheck(id, "sudo -n true succeeded", removeSudoFix)
	}
	if !isExitError(err) {
		return cannotRunCheck(id, fmt.Sprintf("sudo -n true: %v", err), "")
	}

	stdout, stderr, err := sys.Run(ctx, "sudo", "-n", "-l")
	if err == nil {
		return failCheck(id, "sudo -n -l succeeded and listed sudo rules", removeSudoFix)
	}
	if !isExitError(err) {
		return cannotRunCheck(id, fmt.Sprintf("sudo -n -l: %v", err), "")
	}

	lower := strings.ToLower(string(stdout) + "\n" + string(stderr))
	if isSudoPasswordPrompt(lower) {
		return failCheck(id, "sudo -n -l prompted for a password (counts as a rule)", removeSudoFix)
	}
	if isSudoNoRules(lower) {
		return passCheck(id, "sudo -n true refused; sudo -n -l lists no rules")
	}
	return cannotRunCheck(id, fmt.Sprintf("sudo -n -l failed unexpectedly: %s", summarizeCmdErr(stderr, stdout, err)), "")
}
