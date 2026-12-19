package doctor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"strconv"
	"strings"
	"syscall"
)

const (
	removeSudoFix             = "remove sudo rules for the invoking user"
	removeDoasFix             = "remove doas rules for the invoking user"
	removePolkitFix           = "remove polkit rules granting elevated actions to the invoking user"
	removeContainerSocketsFix = "restrict access to container runtime sockets or remove the invoking user from container groups"
)

var (
	linuxDoasPaths = []string{
		"/usr/bin/doas",
		"/usr/local/bin/doas",
		"/bin/doas",
	}
	linuxPolkitActions = []string{
		"org.freedesktop.policykit.exec",
		"org.freedesktop.systemd1.manage-units",
	}
	linuxContainerSockets = []string{
		"/var/run/docker.sock",
		"/run/podman/podman.sock",
		"/run/containerd/containerd.sock",
		"/var/run/crio/crio.sock",
		"/var/snap/lxd/common/lxd/unix.socket",
		"/var/lib/incus/unix.socket",
	}
	darwinContainerSockets = []string{
		"/var/run/docker.sock",
	}
)

// exitCoder is implemented by *exec.ExitError as well as test fake exit errors.
type exitCoder interface {
	ExitCode() int
}

func isExitError(err error) bool {
	_, ok := exitCodeOf(err)
	return ok
}

func exitCodeOf(err error) (int, bool) {
	if err == nil {
		return 0, false
	}
	var ec exitCoder
	if !errors.As(err, &ec) {
		return 0, false
	}
	return ec.ExitCode(), true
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

func checkDoas(ctx context.Context, sys System) Check {
	const id = "doas"
	switch sys.GOOS() {
	case "darwin":
		return passCheck(id, "not applicable on macOS")
	case "linux":
	default:
		return cannotRunCheck(id, fmt.Sprintf("unsupported OS %s", sys.GOOS()), "")
	}

	seen := make(map[string]bool, len(linuxDoasPaths)+1)
	var refused []string

	probe := func(bin string, allowAbsent bool) (Check, bool) {
		if bin == "" {
			return Check{}, false
		}
		clean := path.Clean(bin)
		if seen[clean] {
			return Check{}, false
		}
		seen[clean] = true
		_, _, err := sys.Run(ctx, bin, "-n", "true")
		if err == nil {
			return failCheck(id, fmt.Sprintf("%s -n true succeeded", bin), removeDoasFix), true
		}
		if allowAbsent && (errors.Is(err, os.ErrNotExist) || errors.Is(err, exec.ErrNotFound)) {
			return Check{}, false
		}
		if isExitError(err) {
			refused = append(refused, bin)
			return Check{}, false
		}
		return cannotRunCheck(id, fmt.Sprintf("%s -n true: %v", bin, err), ""), true
	}

	for _, p := range linuxDoasPaths {
		if chk, done := probe(p, true); done {
			return chk
		}
	}

	lp, err := sys.LookPath("doas")
	if err != nil {
		if !errors.Is(err, exec.ErrNotFound) && !errors.Is(err, os.ErrNotExist) {
			return cannotRunCheck(id, fmt.Sprintf("looking up doas in PATH: %v", err), "")
		}
	} else if chk, done := probe(lp, false); done {
		return chk
	}

	if len(refused) == 0 {
		return passCheck(id, "doas not found")
	}
	return passCheck(id, fmt.Sprintf("doas -n true refused (%s)", strings.Join(refused, ", ")))
}

func isPolkitAllowedOutput(lower string) bool {
	return strings.Contains(lower, "auth_self") ||
		strings.Contains(lower, "auth-allowed") ||
		strings.Contains(lower, "auth_allowed")
}

func isPolkitCmdError(lower string) bool {
	return strings.Contains(lower, "error getting authority") ||
		strings.Contains(lower, "error checking for authorization") ||
		strings.Contains(lower, "error initializing authority") ||
		strings.Contains(lower, "could not connect") ||
		strings.Contains(lower, "cannot connect") ||
		strings.Contains(lower, "remote exception") ||
		strings.Contains(lower, "unknown option") ||
		strings.Contains(lower, "usage:")
}

func checkPolkit(ctx context.Context, sys System) Check {
	const id = "polkit"
	switch sys.GOOS() {
	case "darwin":
		return passCheck(id, "not applicable on macOS")
	case "linux":
	default:
		return cannotRunCheck(id, fmt.Sprintf("unsupported OS %s", sys.GOOS()), "")
	}

	pid := sys.PID()
	if pid <= 0 {
		return cannotRunCheck(id, fmt.Sprintf("invalid process ID %d", pid), "")
	}
	pidStr := strconv.Itoa(pid)

	for _, action := range linuxPolkitActions {
		stdout, stderr, err := sys.Run(ctx, "pkcheck", "--action-id", action, "--process", pidStr)
		if err == nil {
			return failCheck(id, fmt.Sprintf("pkcheck allowed %s", action), removePolkitFix)
		}
		code, ok := exitCodeOf(err)
		if !ok {
			return cannotRunCheck(id, fmt.Sprintf("pkcheck %s: %v", action, err), "")
		}

		lower := strings.ToLower(string(stdout) + "\n" + string(stderr))
		if isPolkitAllowedOutput(lower) {
			return failCheck(id, fmt.Sprintf("pkcheck %s permits auth_self or auth-allowed (%s)", action, summarizeCmdErr(stderr, stdout, err)), removePolkitFix)
		}
		if (code != 1 && code != 2) || isPolkitCmdError(lower) {
			return cannotRunCheck(id, fmt.Sprintf("pkcheck %s failed unexpectedly (exit %d): %s", action, code, summarizeCmdErr(stderr, stdout, err)), "")
		}
	}

	return passCheck(id, "pkcheck refused org.freedesktop.policykit.exec and org.freedesktop.systemd1.manage-units")
}

func checkContainerSockets(ctx context.Context, sys System) Check {
	const id = "container-sockets"
	var sockets []string
	switch sys.GOOS() {
	case "linux":
		sockets = linuxContainerSockets
	case "darwin":
		sockets = darwinContainerSockets
	default:
		return cannotRunCheck(id, fmt.Sprintf("unsupported OS %s", sys.GOOS()), "")
	}

	var (
		refused  []string
		firstErr string
	)
	for _, sock := range sockets {
		err := sys.DialUnix(ctx, sock)
		if err == nil {
			return failCheck(id, fmt.Sprintf("connected to %s", sock), removeContainerSocketsFix)
		}
		switch {
		case isPermissionDenied(err), errors.Is(err, syscall.ECONNREFUSED):
			refused = append(refused, sock)
		case errors.Is(err, os.ErrNotExist), errors.Is(err, syscall.ENOENT):
			// Absent socket counts as pass.
		default:
			if firstErr == "" {
				firstErr = fmt.Sprintf("dial %s: %v", sock, err)
			}
		}
	}
	if firstErr != "" {
		return cannotRunCheck(id, firstErr, "")
	}
	if len(refused) == 0 {
		return passCheck(id, "no container runtime sockets present")
	}
	return passCheck(id, fmt.Sprintf("container socket connect refused (%s)", strings.Join(refused, ", ")))
}
