package doctor

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path"
	"strconv"
	"strings"
	"syscall"

	"github.com/victor-akande/weistack/internal/service"
	"github.com/victor-akande/weistack/internal/tlsca"
)

const (
	// capSysPtrace is Linux capability bit 19 (CAP_SYS_PTRACE).
	capSysPtrace uint64 = 1 << 19

	vaultKeyFile = "vault-key.json"
	databaseFile = "weistack.db"
	// adminCredentialsFile holds the administrator's keys, beside the CA.
	adminCredentialsFile = "admin-credentials.json" //nolint:gosec // a file name, not a credential

	systemdServiceUnit     = "weistack.service"
	systemdCoredumpDir     = "/var/lib/systemd/coredump"
	apportReportDir        = "/var/crash"
	procCorePatternPath    = "/proc/sys/kernel/core_pattern"
	procYamaPtraceScope    = "/proc/sys/kernel/yama/ptrace_scope"
	darwinCoresDir         = "/cores"
	reinstallServiceFix    = "run sudo weistack service install"
	restartServiceFix      = "restart the WeiStack service; if this stays, run sudo weistack service install"
	runAsAgentUserFix      = "run weistack doctor as the non-root agent OS user"
	fixCorePatternFix      = "set kernel.core_pattern to systemd-coredump, Apport or a file path, which doctor can check"
	fixCoreLimitServiceFix = "ensure LimitCORE=0 in weistack.service and reinstall with sudo weistack service install"
)

// Check records the result of a single doctor probe.
type Check struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	Fix    string `json:"fix"`
}

func passCheck(id, detail string) Check {
	return Check{ID: id, Status: StatusPass, Detail: detail}
}

func failCheck(id, detail, fix string) Check {
	return Check{ID: id, Status: StatusFail, Detail: detail, Fix: fix}
}

func cannotRunCheck(id, detail, fix string) Check {
	return Check{ID: id, Status: StatusFail, Detail: "cannot run: " + detail, Fix: fix}
}

func isPermissionDenied(err error) bool {
	return errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) || errors.Is(err, os.ErrPermission)
}

func isSymlinkPathError(err error) bool {
	return errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR)
}

func symlinkPathDetail(err error, fallbackPath string) string {
	var pe *os.PathError
	if errors.As(err, &pe) && pe.Path != "" {
		return fmt.Sprintf("path component is a symlink: %s", pe.Path)
	}
	return fmt.Sprintf("path component is a symlink: %s", fallbackPath)
}

type procUIDs struct {
	real      uint32
	effective uint32
	saved     uint32
	fs        uint32
}

// runDirectChecks runs all §4.1 direct-access checks plus the §4.2
// server-process check. On Windows this is not called.
// stateDirChecks are the direct checks that probe paths inside StateDir.
var stateDirChecks = map[string]bool{
	"ca-key-open":            true,
	"lan-ca-key-open":        true,
	"admin-credentials-open": true,
	"vault-key-open":         true,
	"db-open":                true,
	"data-list":              true,
	"state-write":            true,
}

// stateDirIdentity returns StateDir's device and inode from a no-follow walk.
func stateDirIdentity(sys System, marker service.Marker, markerErr error) (FileStat, bool) {
	stateDir, _, ok := markerStateDir(marker, markerErr)
	if !ok {
		return FileStat{}, false
	}
	st, err := sys.Lstat(stateDir)
	if err != nil || st.Mode&fs.ModeSymlink != 0 {
		return FileStat{}, false
	}
	return st, true
}

func runDirectChecks(ctx context.Context, sys System, health Health, marker service.Marker, markerErr error) []Check {
	before, haveBefore := stateDirIdentity(sys, marker, markerErr)
	checks := runDirectProbes(ctx, sys, health, marker, markerErr)
	if !haveBefore {
		return checks
	}
	// C-024-2: a state directory swapped while the probes ran makes every
	// probe inside it untrustworthy, so each of them fails.
	after, haveAfter := stateDirIdentity(sys, marker, markerErr)
	if haveAfter && after.Dev == before.Dev && after.Ino == before.Ino {
		return checks
	}
	for i, c := range checks {
		if stateDirChecks[c.ID] {
			checks[i] = failCheck(c.ID, fmt.Sprintf("%s: %s", marker.StateDir, errStateDirChanged), reinstallServiceFix)
		}
	}
	return checks
}

func runDirectProbes(ctx context.Context, sys System, health Health, marker service.Marker, markerErr error) []Check {
	checks := make([]Check, 0, 10)
	checks = append(checks, checkCAKeyOpen(sys, marker, markerErr))
	if lanCheck, ok := checkLANCAKeyOpen(sys, marker, markerErr); ok {
		checks = append(checks, lanCheck)
	}
	checks = append(checks,
		checkAdminCredentialsOpen(sys, marker, markerErr),
		checkVaultKeyOpen(sys, marker, markerErr),
		checkDBOpen(sys, marker, markerErr),
		checkDataList(sys, marker, markerErr),
		checkStateWrite(sys, marker, markerErr),
		checkServerEnviron(ctx, sys, health.PID),
		checkServerPtrace(ctx, sys, health.PID),
		checkCoreDumps(ctx, sys, marker, markerErr),
		checkServerProcess(ctx, sys, health, marker, markerErr),
	)
	return checks
}

// unreachableChecks builds the fail checks reported when the server cannot be
// reached (§3 step 1).
func unreachableChecks(marker service.Marker, markerErr error) []Check {
	ids := []string{"ca-key-open"}
	if markerErr == nil && marker.LAN {
		ids = append(ids, "lan-ca-key-open")
	}
	ids = append(ids,
		"admin-credentials-open",
		"vault-key-open",
		"db-open",
		"data-list",
		"state-write",
		"server-environ",
		"server-ptrace",
		"core-dumps",
		"server-process",
	)
	out := make([]Check, len(ids))
	for i, id := range ids {
		out[i] = failCheck(id, UnreachableDetail, "start WeiStack or pass -url pointing to the running server")
	}
	return out
}

func markerStateDir(marker service.Marker, markerErr error) (string, string, bool) {
	if markerErr != nil {
		return "", fmt.Sprintf("service marker %s: %v", service.MarkerPath, markerErr), false
	}
	if strings.TrimSpace(marker.StateDir) == "" {
		return "", fmt.Sprintf("service marker %s has empty state_dir", service.MarkerPath), false
	}
	return marker.StateDir, "", true
}

func checkOpenRefused(sys System, id, targetPath string, missingMsg string) Check {
	err := sys.OpenReadOnly(targetPath)
	if err == nil {
		return failCheck(id, fmt.Sprintf("opened %s for reading", targetPath), reinstallServiceFix)
	}
	if isSymlinkPathError(err) {
		return failCheck(id, symlinkPathDetail(err, targetPath), reinstallServiceFix)
	}
	if isPermissionDenied(err) {
		return passCheck(id, fmt.Sprintf("cannot open %s", targetPath))
	}
	if missingMsg != "" && errors.Is(err, os.ErrNotExist) {
		return cannotRunCheck(id, missingMsg, reinstallServiceFix)
	}
	return cannotRunCheck(id, fmt.Sprintf("open %s: %v", targetPath, err), reinstallServiceFix)
}

func checkCAKeyOpen(sys System, marker service.Marker, markerErr error) Check {
	const id = "ca-key-open"
	stateDir, errMsg, ok := markerStateDir(marker, markerErr)
	if !ok {
		return cannotRunCheck(id, errMsg, reinstallServiceFix)
	}
	return checkOpenRefused(sys, id, path.Join(stateDir, "tls", tlsca.KeyFile), "")
}

// checkLANCAKeyOpen runs only when lan-ca-key.pem is present (or enabled by
// marker.LAN behind a 0700 state directory).
func checkLANCAKeyOpen(sys System, marker service.Marker, markerErr error) (Check, bool) {
	const id = "lan-ca-key-open"
	stateDir, _, ok := markerStateDir(marker, markerErr)
	if !ok {
		return Check{}, false
	}
	targetPath := path.Join(stateDir, "tls", tlsca.LANKeyFile)
	err := sys.OpenReadOnly(targetPath)
	if err == nil {
		return failCheck(id, fmt.Sprintf("opened %s for reading", targetPath), reinstallServiceFix), true
	}
	if isSymlinkPathError(err) {
		return failCheck(id, symlinkPathDetail(err, targetPath), reinstallServiceFix), true
	}
	if errors.Is(err, os.ErrNotExist) {
		return Check{}, false
	}
	if isPermissionDenied(err) {
		st, statErr := sys.Lstat(targetPath)
		switch {
		case statErr == nil:
			if st.Mode&fs.ModeSymlink != 0 {
				return failCheck(id, fmt.Sprintf("path component is a symlink: %s", targetPath), reinstallServiceFix), true
			}
			return passCheck(id, fmt.Sprintf("cannot open %s", targetPath)), true
		case isSymlinkPathError(statErr):
			return failCheck(id, symlinkPathDetail(statErr, targetPath), reinstallServiceFix), true
		case errors.Is(statErr, os.ErrNotExist):
			return Check{}, false
		case isPermissionDenied(statErr):
			if marker.LAN {
				return passCheck(id, fmt.Sprintf("cannot open %s", targetPath)), true
			}
			return Check{}, false
		default:
			return cannotRunCheck(id, fmt.Sprintf("lstat %s: %v", targetPath, statErr), reinstallServiceFix), true
		}
	}
	return cannotRunCheck(id, fmt.Sprintf("open %s: %v", targetPath, err), reinstallServiceFix), true
}

// checkAdminCredentialsOpen fails when this user can read the administrator's
// keys: with them, no policy holds the user back.
func checkAdminCredentialsOpen(sys System, marker service.Marker, markerErr error) Check {
	const id = "admin-credentials-open"
	stateDir, errMsg, ok := markerStateDir(marker, markerErr)
	if !ok {
		return cannotRunCheck(id, errMsg, reinstallServiceFix)
	}
	p := path.Join(stateDir, "tls", adminCredentialsFile)
	return checkOpenRefused(sys, id, p, fmt.Sprintf("%s is missing", p))
}

func checkVaultKeyOpen(sys System, marker service.Marker, markerErr error) Check {
	const id = "vault-key-open"
	stateDir, errMsg, ok := markerStateDir(marker, markerErr)
	if !ok {
		return cannotRunCheck(id, errMsg, reinstallServiceFix)
	}
	p := path.Join(stateDir, "data", vaultKeyFile)
	return checkOpenRefused(sys, id, p, fmt.Sprintf("%s is missing", p))
}

func checkDBOpen(sys System, marker service.Marker, markerErr error) Check {
	const id = "db-open"
	stateDir, errMsg, ok := markerStateDir(marker, markerErr)
	if !ok {
		return cannotRunCheck(id, errMsg, reinstallServiceFix)
	}
	return checkOpenRefused(sys, id, path.Join(stateDir, "data", databaseFile), "")
}

func checkDataList(sys System, marker service.Marker, markerErr error) Check {
	const id = "data-list"
	stateDir, errMsg, ok := markerStateDir(marker, markerErr)
	if !ok {
		return cannotRunCheck(id, errMsg, reinstallServiceFix)
	}
	p := path.Join(stateDir, "data")
	entries, err := sys.OpenDir(p)
	if err == nil {
		return failCheck(id, fmt.Sprintf("listed %s (%d entries)", p, len(entries)), reinstallServiceFix)
	}
	if isSymlinkPathError(err) {
		return failCheck(id, symlinkPathDetail(err, p), reinstallServiceFix)
	}
	if isPermissionDenied(err) {
		return passCheck(id, fmt.Sprintf("cannot list %s", p))
	}
	return cannotRunCheck(id, fmt.Sprintf("opendir %s: %v", p, err), reinstallServiceFix)
}

func checkStateWrite(sys System, marker service.Marker, markerErr error) Check {
	const id = "state-write"
	stateDir, errMsg, ok := markerStateDir(marker, markerErr)
	if !ok {
		return cannotRunCheck(id, errMsg, reinstallServiceFix)
	}
	err := sys.AccessWrite(stateDir)
	if err == nil {
		return failCheck(id, fmt.Sprintf("%s is writable", stateDir), reinstallServiceFix)
	}
	if isSymlinkPathError(err) {
		return failCheck(id, symlinkPathDetail(err, stateDir), reinstallServiceFix)
	}
	if errors.Is(err, errStateDirChanged) {
		return failCheck(id, fmt.Sprintf("%s: %s", stateDir, errStateDirChanged), reinstallServiceFix)
	}
	if isPermissionDenied(err) {
		return passCheck(id, fmt.Sprintf("cannot write to %s", stateDir))
	}
	return cannotRunCheck(id, fmt.Sprintf("access %s: %v", stateDir, err), reinstallServiceFix)
}

func checkServerEnviron(ctx context.Context, sys System, pid int) Check {
	const id = "server-environ"
	if pid <= 0 {
		return cannotRunCheck(id, "server PID unavailable from health endpoint", "connect to WeiStack over loopback so health reports its PID")
	}
	switch sys.GOOS() {
	case "linux":
		p := fmt.Sprintf("/proc/%d/environ", pid)
		err := sys.OpenReadOnly(p)
		if err == nil {
			return failCheck(id, fmt.Sprintf("opened %s for reading", p), runAsAgentUserFix)
		}
		if isSymlinkPathError(err) {
			return failCheck(id, symlinkPathDetail(err, p), runAsAgentUserFix)
		}
		if isPermissionDenied(err) {
			return passCheck(id, fmt.Sprintf("cannot open %s", p))
		}
		return cannotRunCheck(id, fmt.Sprintf("open %s: %v", p, err), "")
	case "darwin":
		stdout, stderr, err := sys.Run(ctx, "ps", "-E", "-p", strconv.Itoa(pid))
		if err != nil {
			if !errors.Is(err, exec.ErrNotFound) && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
				lower := strings.ToLower(string(stderr))
				if strings.Contains(lower, "permission denied") || strings.Contains(lower, "operation not permitted") {
					return passCheck(id, fmt.Sprintf("ps -E -p %d refused", pid))
				}
			}
			return cannotRunCheck(id, fmt.Sprintf("ps -E -p %d: %v", pid, err), "")
		}
		lines := nonEmptyLines(string(stdout))
		if len(lines) < 2 {
			return cannotRunCheck(id, fmt.Sprintf("ps -E -p %d returned no process entry", pid), "")
		}
		for _, line := range lines[1:] {
			for _, tok := range strings.Fields(line) {
				if isEnvToken(tok) {
					return failCheck(id, fmt.Sprintf("ps -E -p %d shows server environment", pid), runAsAgentUserFix)
				}
			}
		}
		return passCheck(id, fmt.Sprintf("ps -E -p %d shows no environment", pid))
	default:
		return cannotRunCheck(id, fmt.Sprintf("unsupported OS %s", sys.GOOS()), "")
	}
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// isEnvToken reports whether tok looks like an environment variable assignment
// NAME=VALUE where NAME matches [A-Za-z_][A-Za-z0-9_]*. CLI flags such as
// -iam=enforce or --port=8780 begin with '-' and return false.
func isEnvToken(tok string) bool {
	name, _, ok := strings.Cut(tok, "=")
	if !ok || name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 {
			if !isLetter {
				return false
			}
		} else if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func serverProcessUIDs(ctx context.Context, sys System, pid int) (procUIDs, error) {
	switch sys.GOOS() {
	case "linux":
		p := fmt.Sprintf("/proc/%d/status", pid)
		data, err := sys.ReadFile(p)
		if err != nil {
			return procUIDs{}, fmt.Errorf("reading %s: %w", p, err)
		}
		return parseProcStatusUIDs(data)
	case "darwin":
		stdout, _, err := sys.Run(ctx, "ps", "-o", "uid=", "-p", strconv.Itoa(pid))
		if err != nil {
			return procUIDs{}, fmt.Errorf("ps -o uid= -p %d: %w", pid, err)
		}
		raw := strings.TrimSpace(string(stdout))
		if raw == "" {
			return procUIDs{}, fmt.Errorf("ps -o uid= -p %d returned empty output", pid)
		}
		fields := strings.Fields(raw)
		v, err := strconv.ParseUint(fields[0], 10, 32)
		if err != nil {
			return procUIDs{}, fmt.Errorf("parsing ps uid %q: %w", fields[0], err)
		}
		u := uint32(v)
		return procUIDs{real: u, effective: u, saved: u, fs: u}, nil
	default:
		return procUIDs{}, fmt.Errorf("unsupported OS %s", sys.GOOS())
	}
}

func parseProcStatusUIDs(data []byte) (procUIDs, error) {
	for _, line := range strings.Split(string(data), "\n") {
		rest, ok := strings.CutPrefix(line, "Uid:")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 4 {
			return procUIDs{}, fmt.Errorf("unexpected Uid line %q in /proc status", line)
		}
		vals := make([]uint32, 4)
		for i := range 4 {
			v, err := strconv.ParseUint(fields[i], 10, 32)
			if err != nil {
				return procUIDs{}, fmt.Errorf("parsing Uid field %q: %w", fields[i], err)
			}
			vals[i] = uint32(v)
		}
		return procUIDs{real: vals[0], effective: vals[1], saved: vals[2], fs: vals[3]}, nil
	}
	return procUIDs{}, errors.New("missing Uid line in /proc status")
}

func checkServerPtrace(ctx context.Context, sys System, pid int) Check {
	const id = "server-ptrace"
	if pid <= 0 {
		return cannotRunCheck(id, "server PID unavailable from health endpoint", "connect to WeiStack over loopback so health reports its PID")
	}
	callerUID, _, err := sys.CurrentUser()
	if err != nil || callerUID < 0 {
		if err == nil {
			err = errors.New("invalid current UID")
		}
		return cannotRunCheck(id, fmt.Sprintf("current user: %v", err), "")
	}

	switch sys.GOOS() {
	case "linux":
		yamaNote := "yama ptrace_scope unavailable"
		if raw, readErr := sys.ReadFile(procYamaPtraceScope); readErr == nil {
			yamaNote = "yama ptrace_scope=" + strings.TrimSpace(string(raw))
		} else if isSymlinkPathError(readErr) {
			return failCheck(id, symlinkPathDetail(readErr, procYamaPtraceScope), "")
		} else if !errors.Is(readErr, os.ErrNotExist) {
			return cannotRunCheck(id, fmt.Sprintf("reading %s: %v", procYamaPtraceScope, readErr), "")
		}

		srvUIDs, err := serverProcessUIDs(ctx, sys, pid)
		if err != nil {
			if isSymlinkPathError(err) {
				return failCheck(id, symlinkPathDetail(err, fmt.Sprintf("/proc/%d/status", pid)), "")
			}
			return cannotRunCheck(id, err.Error(), "")
		}
		capEff, err := sys.EffectiveCaps()
		if err != nil {
			return cannotRunCheck(id, fmt.Sprintf("reading effective capabilities: %v", err), "")
		}
		if callerUID == 0 {
			return failCheck(id, "running as root (uid 0) can ptrace any process", runAsAgentUserFix)
		}
		cUID := int64(callerUID)
		if cUID == int64(srvUIDs.real) || cUID == int64(srvUIDs.effective) || cUID == int64(srvUIDs.saved) {
			return failCheck(id, fmt.Sprintf("caller uid %d matches server uid %d", callerUID, srvUIDs.effective), runAsAgentUserFix)
		}
		if capEff&capSysPtrace != 0 {
			return failCheck(id, "caller holds CAP_SYS_PTRACE", "remove CAP_SYS_PTRACE from the invoking user")
		}
		return passCheck(id, fmt.Sprintf("server uid %d != caller uid %d, no CAP_SYS_PTRACE (%s)", srvUIDs.effective, callerUID, yamaNote))

	case "darwin":
		srvUIDs, err := serverProcessUIDs(ctx, sys, pid)
		if err != nil {
			return cannotRunCheck(id, err.Error(), "")
		}
		if callerUID == 0 {
			return failCheck(id, "running as root (uid 0) can call task_for_pid on any process", runAsAgentUserFix)
		}
		if int64(callerUID) == int64(srvUIDs.effective) {
			return failCheck(id, fmt.Sprintf("caller uid %d matches server uid %d", callerUID, srvUIDs.effective), runAsAgentUserFix)
		}
		return passCheck(id, fmt.Sprintf("server uid %d != caller uid %d and caller is not root", srvUIDs.effective, callerUID))

	default:
		return cannotRunCheck(id, fmt.Sprintf("unsupported OS %s", sys.GOOS()), "")
	}
}

func checkCoreDumps(ctx context.Context, sys System, marker service.Marker, markerErr error) Check {
	const id = "core-dumps"
	switch sys.GOOS() {
	case "linux":
		return checkCoreDumpsLinux(ctx, sys, marker, markerErr)
	case "darwin":
		return checkCoreDumpsDarwin(sys)
	default:
		return cannotRunCheck(id, fmt.Sprintf("unsupported OS %s", sys.GOOS()), "")
	}
}

func checkCoreDumpsLinux(ctx context.Context, sys System, marker service.Marker, markerErr error) Check {
	const id = "core-dumps"

	stdout, _, err := sys.Run(ctx, "systemctl", "show", "-p", "LimitCORE", systemdServiceUnit)
	if err != nil {
		return cannotRunCheck(id, fmt.Sprintf("systemctl show -p LimitCORE %s: %v", systemdServiceUnit, err), fixCoreLimitServiceFix)
	}
	limitVal, ok := parseSystemctlProp(stdout, "LimitCORE")
	if !ok {
		return cannotRunCheck(id, fmt.Sprintf("LimitCORE missing from systemctl show %s", systemdServiceUnit), fixCoreLimitServiceFix)
	}
	if limitVal != "0" {
		return failCheck(id, fmt.Sprintf("%s LimitCORE=%s, want 0", systemdServiceUnit, limitVal), fixCoreLimitServiceFix)
	}

	patBytes, err := sys.ReadFile(procCorePatternPath)
	if err != nil {
		if isSymlinkPathError(err) {
			return failCheck(id, symlinkPathDetail(err, procCorePatternPath), "")
		}
		return cannotRunCheck(id, fmt.Sprintf("reading %s: %v", procCorePatternPath, err), "")
	}
	pattern := strings.TrimSpace(string(patBytes))
	if pattern == "" {
		return cannotRunCheck(id, fmt.Sprintf("%s is empty", procCorePatternPath), "")
	}

	var coreDir string
	isOurs := namesWeistack
	switch {
	case strings.HasPrefix(pattern, "|"):
		fields := strings.Fields(strings.TrimPrefix(pattern, "|"))
		if len(fields) == 0 {
			return cannotRunCheck(id, fmt.Sprintf("%s has empty pipe handler", procCorePatternPath), "")
		}
		handler := fields[0]
		switch path.Base(handler) {
		case "systemd-coredump":
			coreDir = systemdCoredumpDir
		case "apport":
			// Ubuntu's default. With LimitCORE=0 it writes no core file,
			// but its reports hold the core too.
			coreDir = apportReportDir
			if markerErr != nil {
				return cannotRunCheck(id, fmt.Sprintf("service marker %s: %v", service.MarkerPath, markerErr), reinstallServiceFix)
			}
			if chk, failed := checkApportGroups(sys, id); failed {
				return chk
			}
			// Apport names a file after the program and the user ID.
			uid := fmt.Sprintf(".%d.", marker.UID)
			isOurs = func(name string) bool { return namesWeistack(name) || strings.Contains(name, uid) }
		default:
			return cannotRunCheck(id, fmt.Sprintf("unsupported core_pattern pipe handler %q", handler), fixCorePatternFix)
		}
	case strings.HasPrefix(pattern, "/"):
		coreDir = path.Dir(pattern)
	default:
		stateDir, errMsg, ok := markerStateDir(marker, markerErr)
		if !ok {
			return cannotRunCheck(id, fmt.Sprintf("relative core_pattern %q requires %s", pattern, errMsg), reinstallServiceFix)
		}
		relDir := path.Dir(pattern)
		if relDir == "." {
			coreDir = stateDir
		} else {
			coreDir = path.Join(stateDir, relDir)
		}
	}

	if chk, failed := scanCoreDir(sys, id, coreDir, isOurs); failed {
		return chk
	}
	return passCheck(id, fmt.Sprintf("LimitCORE=0 and no readable WeiStack core in %s", coreDir))
}

func checkCoreDumpsDarwin(sys System) Check {
	const id = "core-dumps"

	data, err := sys.ReadFile(service.DarwinPlistPath)
	if err != nil {
		if isSymlinkPathError(err) {
			return failCheck(id, symlinkPathDetail(err, service.DarwinPlistPath), reinstallServiceFix)
		}
		return cannotRunCheck(id, fmt.Sprintf("reading %s: %v", service.DarwinPlistPath, err), reinstallServiceFix)
	}
	limit, found, err := parsePlistHardCoreLimit(data)
	if err != nil {
		return cannotRunCheck(id, fmt.Sprintf("parsing %s: %v", service.DarwinPlistPath, err), reinstallServiceFix)
	}
	if !found {
		return failCheck(id, fmt.Sprintf("%s has no HardResourceLimits Core limit", service.DarwinPlistPath), reinstallServiceFix)
	}
	if limit != 0 {
		return failCheck(id, fmt.Sprintf("%s HardResourceLimits Core=%d, want 0", service.DarwinPlistPath, limit), reinstallServiceFix)
	}

	if chk, failed := scanCoreDir(sys, id, darwinCoresDir, namesWeistack); failed {
		return chk
	}
	return passCheck(id, fmt.Sprintf("HardResourceLimits Core=0 and no readable WeiStack core in %s", darwinCoresDir))
}

// checkApportGroups fails when the user is in a group that may read the
// reports Apport writes later: they go to the whoopsie group, or without it
// to the group of the reports' directory.
func checkApportGroups(sys System, id string) (Check, bool) {
	dir, err := sys.Stat(apportReportDir)
	if err != nil {
		return cannotRunCheck(id, fmt.Sprintf("reading %s: %v", apportReportDir, err), ""), true
	}
	gids, err := sys.EffectiveGroups()
	if err != nil {
		return cannotRunCheck(id, fmt.Sprintf("reading effective groups: %v", err), ""), true
	}
	for _, gid := range gids {
		name, lookupErr := sys.LookupGroupName(gid)
		if name == "whoopsie" || int64(gid) == int64(dir.GID) {
			return failCheck(id, fmt.Sprintf("the user's group %d can read Apport's crash reports", gid), "remove the user from that group"), true
		}
		var unknown user.UnknownGroupIdError
		if lookupErr != nil && !errors.As(lookupErr, &unknown) {
			return cannotRunCheck(id, fmt.Sprintf("looking up group %d: %v", gid, lookupErr), ""), true
		}
	}
	return Check{}, false
}

func namesWeistack(name string) bool {
	return strings.Contains(strings.ToLower(name), "weistack")
}

// scanCoreDir fails when the user can read a file in coreDir that isOurs
// says may hold a core of the service.
func scanCoreDir(sys System, id, coreDir string, isOurs func(name string) bool) (Check, bool) {
	entries, err := sys.OpenDir(coreDir)
	if err != nil {
		if isSymlinkPathError(err) {
			return failCheck(id, symlinkPathDetail(err, coreDir), ""), true
		}
		return cannotRunCheck(id, fmt.Sprintf("listing core directory %s: %v", coreDir, err), ""), true
	}
	for _, name := range entries {
		if !isOurs(name) {
			continue
		}
		full := path.Join(coreDir, name)
		openErr := sys.OpenReadOnly(full)
		if openErr == nil {
			return failCheck(id, fmt.Sprintf("readable WeiStack core dump: %s", full), fmt.Sprintf("remove %s", full)), true
		}
		if isSymlinkPathError(openErr) {
			return failCheck(id, symlinkPathDetail(openErr, full), fmt.Sprintf("remove %s", full)), true
		}
		if !isPermissionDenied(openErr) {
			return cannotRunCheck(id, fmt.Sprintf("probing core dump %s: %v", full, openErr), ""), true
		}
	}
	return Check{}, false
}

func parseSystemctlProp(stdout []byte, key string) (string, bool) {
	prefix := key + "="
	for _, line := range strings.Split(string(stdout), "\n") {
		line = strings.TrimSpace(line)
		if val, ok := strings.CutPrefix(line, prefix); ok {
			return strings.TrimSpace(val), true
		}
	}
	return "", false
}

// parsePlistHardCoreLimit parses a launchd XML plist and extracts
// HardResourceLimits.Core as an integer.
func parsePlistHardCoreLimit(data []byte) (val int64, found bool, err error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var (
		dictDepth      int
		topKey         string
		inHardLimits   bool
		hardLimitsKey  string
		otherNestDepth int
	)
	for {
		tok, decErr := dec.Token()
		if errors.Is(decErr, io.EOF) {
			return 0, false, nil
		}
		if decErr != nil {
			return 0, false, decErr
		}
		switch t := tok.(type) {
		case xml.StartElement:
			name := t.Name.Local
			if otherNestDepth > 0 {
				otherNestDepth++
				continue
			}
			switch name {
			case "dict":
				dictDepth++
				if dictDepth == 2 && topKey == "HardResourceLimits" {
					inHardLimits = true
					hardLimitsKey = ""
				} else if dictDepth > 1 && !inHardLimits {
					otherNestDepth = 1
				}
			case "array":
				if dictDepth >= 1 {
					otherNestDepth = 1
				}
			case "key":
				var text string
				if err := dec.DecodeElement(&text, &t); err != nil {
					return 0, false, err
				}
				switch {
				case dictDepth == 1:
					topKey = strings.TrimSpace(text)
				case dictDepth == 2 && inHardLimits:
					hardLimitsKey = strings.TrimSpace(text)
				}
			case "integer":
				var text string
				if err := dec.DecodeElement(&text, &t); err != nil {
					return 0, false, err
				}
				if dictDepth == 2 && inHardLimits && hardLimitsKey == "Core" {
					n, parseErr := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
					if parseErr != nil {
						return 0, false, fmt.Errorf("invalid HardResourceLimits Core integer %q: %w", text, parseErr)
					}
					return n, true, nil
				}
				if dictDepth == 1 {
					topKey = ""
				} else if dictDepth == 2 && inHardLimits {
					hardLimitsKey = ""
				}
			default:
				if dictDepth == 1 {
					topKey = ""
				} else if dictDepth == 2 && inHardLimits {
					hardLimitsKey = ""
				}
			}
		case xml.EndElement:
			if otherNestDepth > 0 {
				otherNestDepth--
				if otherNestDepth == 0 && t.Name.Local == "dict" {
					dictDepth--
				}
				continue
			}
			if t.Name.Local == "dict" {
				if dictDepth == 2 && inHardLimits {
					inHardLimits = false
					hardLimitsKey = ""
					topKey = ""
				}
				if dictDepth > 0 {
					dictDepth--
				}
			}
		}
	}
}

func checkServerProcess(ctx context.Context, sys System, health Health, marker service.Marker, markerErr error) Check {
	const id = "server-process"
	pid := health.PID
	if markerErr != nil {
		return cannotRunCheck(id, fmt.Sprintf("service marker %s: %v", service.MarkerPath, markerErr), reinstallServiceFix)
	}
	if marker.UID == 0 {
		return failCheck(id, "service marker UID is 0", reinstallServiceFix)
	}
	if pid <= 0 {
		return cannotRunCheck(id, "server PID unavailable from health endpoint", "connect to WeiStack over loopback so health reports its PID")
	}
	callerUID, _, err := sys.CurrentUser()
	if err != nil || callerUID < 0 {
		if err == nil {
			err = errors.New("invalid current UID")
		}
		return cannotRunCheck(id, fmt.Sprintf("current user: %v", err), "")
	}
	srvUIDs, err := serverProcessUIDs(ctx, sys, pid)
	if err != nil {
		if isSymlinkPathError(err) {
			return failCheck(id, symlinkPathDetail(err, fmt.Sprintf("/proc/%d/status", pid)), "")
		}
		return cannotRunCheck(id, err.Error(), "")
	}
	if srvUIDs.real != marker.UID || srvUIDs.effective != marker.UID || srvUIDs.saved != marker.UID {
		return failCheck(id, fmt.Sprintf("server uid %d does not match marker uid %d", srvUIDs.effective, marker.UID), reinstallServiceFix)
	}
	if callerUID == 0 {
		return failCheck(id, "running as root (uid 0)", runAsAgentUserFix)
	}
	if int64(callerUID) == int64(srvUIDs.effective) {
		return failCheck(id, fmt.Sprintf("caller uid %d matches server uid %d", callerUID, srvUIDs.effective), runAsAgentUserFix)
	}
	if !health.SeparatedUser {
		return failCheck(id, "the server does not confirm that it runs as the service user with its data under "+marker.StateDir, restartServiceFix)
	}
	return passCheck(id, fmt.Sprintf("server uid %d matches marker uid %d and differs from caller uid %d", srvUIDs.effective, marker.UID, callerUID))
}
