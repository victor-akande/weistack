package doctor

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/victor-akande/weistack/internal/service"
)

const (
	removeSudoFix             = "remove sudo rules for the invoking user"
	removeDoasFix             = "remove doas rules for the invoking user"
	removePolkitFix           = "remove polkit rules granting elevated actions to the invoking user"
	removeContainerSocketsFix = "restrict access to container runtime sockets or remove the invoking user from container groups"
	removeGroupsFix           = "remove the invoking user from privileged groups"
	devKVMPath                = "/dev/kvm"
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
	linuxPrivilegedGroups = []string{
		"docker",
		"lxd",
		"incus",
		"disk",
		"wheel",
		"sudo",
		"admin",
	}
	darwinPrivilegedGroups = []string{
		"admin",
		"wheel",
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
		return sudoPromptCheck(ctx, sys)
	}
	if isSudoNoRules(lower) {
		return passCheck(id, "sudo -n true refused; sudo -n -l lists no rules")
	}
	return cannotRunCheck(id, fmt.Sprintf("sudo -n -l failed unexpectedly: %s", summarizeCmdErr(stderr, stdout, err)), "")
}

// sudoPromptCheck decides a password prompt from sudo -n -l (D1, checked
// by Copilot 041). Older sudo (Ubuntu 22.04) and macOS ask a user for a
// password before saying it has no rules, so a prompt alone proves
// nothing either way. It passes only when both premises hold: the user is
// in no privileged group, and the user's own password is unusable, so no
// password-guarded rule can be satisfied. Anything unreadable is
// "cannot run", never a pass.
func sudoPromptCheck(ctx context.Context, sys System) Check {
	const id = "sudo"
	const prompt = "sudo -n -l prompted for a password"
	if g := checkGroups(sys); g.Status != StatusPass {
		return failCheck(id, prompt+" and the user is in a privileged group (counts as a rule)", removeSudoFix)
	}
	state, detail := passwordState(ctx, sys)
	switch state {
	case passwordUnusable:
		return passCheck(id, prompt+"; no privileged group and "+detail+", so no rule can be satisfied (rerun doctor after giving the user a password or a sudo rule)")
	case passwordUsable:
		return failCheck(id, prompt+" and "+detail+" (counts as a rule)", removeSudoFix+", or lock the user's password")
	default:
		return cannotRunCheck(id, prompt+"; cannot tell whether the user's password is usable: "+detail,
			"let sudo answer without a password: as root, put \"Defaults:"+userName(sys)+" listpw=never\" in a file in /etc/sudoers.d, and run doctor again")
	}
}

// userName is the invoking user's name for a command to copy.
func userName(sys System) string {
	if _, name, err := sys.CurrentUser(); err == nil && name != "" {
		return name
	}
	return "USER"
}

type pwState int

const (
	passwordUnknown pwState = iota
	passwordUnusable
	passwordUsable
)

// passwordState reports whether the invoking user has a password sudo
// could accept, without root: passwd -S on Linux (status L is locked, NP
// empty, P set), the account record's AuthenticationAuthority on macOS
// (no ShadowHash or Kerberos entry means no password to authenticate).
func passwordState(ctx context.Context, sys System) (pwState, string) {
	_, name, err := sys.CurrentUser()
	if err != nil {
		return passwordUnknown, fmt.Sprintf("reading current user: %v", err)
	}
	switch sys.GOOS() {
	case "linux":
		stdout, stderr, err := sys.Run(ctx, "passwd", "-S")
		if err != nil {
			return passwordUnknown, "passwd -S: " + summarizeCmdErr(stderr, stdout, err)
		}
		fields := strings.Fields(string(stdout))
		if len(fields) < 2 || fields[0] != name {
			return passwordUnknown, fmt.Sprintf("passwd -S answered %q", strings.TrimSpace(string(stdout)))
		}
		switch fields[1] {
		case "L", "LK":
			return passwordUnusable, "its password is locked (passwd -S)"
		case "P", "PS":
			return passwordUsable, "it has a password (passwd -S)"
		case "NP":
			return passwordUsable, "it has an empty password (passwd -S)"
		}
		return passwordUnknown, fmt.Sprintf("passwd -S status %q", fields[1])
	case "darwin":
		stdout, stderr, err := sys.Run(ctx, "dscl", ".", "-read", "/Users/"+name, "AuthenticationAuthority")
		out := string(stdout) + string(stderr)
		// dscl reports a missing key on either stream, with exit 0 or not.
		if strings.Contains(out, "No such key: AuthenticationAuthority") {
			return passwordUnusable, "it has no password (no AuthenticationAuthority)"
		}
		if err != nil {
			return passwordUnknown, "dscl: " + summarizeCmdErr(stderr, stdout, err)
		}
		if strings.Contains(out, ";DisabledUser;") {
			return passwordUnusable, "the account is disabled (DisabledUser)"
		}
		if strings.Contains(out, ";ShadowHash;") || strings.Contains(out, ";Kerberosv5;") {
			return passwordUsable, "it has a password (AuthenticationAuthority)"
		}
		return passwordUnknown, fmt.Sprintf("AuthenticationAuthority %q", strings.TrimSpace(out))
	}
	return passwordUnknown, "unsupported OS " + sys.GOOS()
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

// linuxPolkitDaemons are where distributions install the polkit daemon.
var linuxPolkitDaemons = []string{
	"/usr/lib/polkit-1/polkitd",
	"/usr/libexec/polkitd",
	"/usr/libexec/polkit-1/polkitd",
	"/usr/lib/policykit-1/polkitd",
}

// polkitAbsent decides the polkit route when pkcheck is not installed.
// pkcheck ships with the daemon, so with no daemon either there is no
// polkit route at all: pass, as doas and container sockets treat absence.
// A daemon without pkcheck cannot be checked: fail (cannot run).
func polkitAbsent(sys System, id string) Check {
	for _, p := range linuxPolkitDaemons {
		_, err := sys.Lstat(p)
		switch {
		case err == nil:
			return cannotRunCheck(id, fmt.Sprintf("pkcheck is not installed but the polkit daemon %s is", p), "")
		case errors.Is(err, os.ErrNotExist), errors.Is(err, syscall.ENOENT), errors.Is(err, syscall.ENOTDIR):
		default:
			return cannotRunCheck(id, fmt.Sprintf("lstat %s: %v", p, err), "")
		}
	}
	return passCheck(id, "polkit is not installed (no pkcheck, no polkitd)")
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
		if errors.Is(err, exec.ErrNotFound) {
			return polkitAbsent(sys, id)
		}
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

func resolveEffectiveGroupNames(sys System) (names []string, firstLookupErr string, err error) {
	gids, err := sys.EffectiveGroups()
	if err != nil {
		return nil, "", fmt.Errorf("reading effective groups: %w", err)
	}
	seenGID := make(map[int]bool, len(gids))
	seenName := make(map[string]bool, len(gids))
	for _, gid := range gids {
		if seenGID[gid] {
			continue
		}
		seenGID[gid] = true
		name, lookupErr := sys.LookupGroupName(gid)
		if lookupErr != nil {
			var unknown user.UnknownGroupIdError
			if errors.As(lookupErr, &unknown) {
				continue
			}
			if firstLookupErr == "" {
				firstLookupErr = fmt.Sprintf("looking up group %d: %v", gid, lookupErr)
			}
			continue
		}
		if name != "" && !seenName[name] {
			seenName[name] = true
			names = append(names, name)
		}
	}
	return names, firstLookupErr, nil
}

func checkGroups(sys System) Check {
	const id = "groups"
	var privileged []string
	switch sys.GOOS() {
	case "linux":
		privileged = linuxPrivilegedGroups
	case "darwin":
		privileged = darwinPrivilegedGroups
	default:
		return cannotRunCheck(id, fmt.Sprintf("unsupported OS %s", sys.GOOS()), "")
	}

	names, firstLookupErr, err := resolveEffectiveGroupNames(sys)
	if err != nil {
		return cannotRunCheck(id, err.Error(), "")
	}

	var matched []string
	for _, name := range names {
		if slices.Contains(privileged, name) {
			matched = append(matched, name)
		}
	}
	if len(matched) > 0 {
		sort.Strings(matched)
		return failCheck(id, fmt.Sprintf("member of privileged groups: %s", strings.Join(matched, ", ")), removeGroupsFix)
	}
	if firstLookupErr != "" {
		return cannotRunCheck(id, firstLookupErr, "")
	}
	return passCheck(id, fmt.Sprintf("not a member of privileged groups (%s)", strings.Join(privileged, ", ")))
}

func checkGroupsNote(sys System) Check {
	const id = "groups-note"
	switch sys.GOOS() {
	case "darwin":
		return passCheck(id, "not applicable on macOS")
	case "linux":
	default:
		return passCheck(id, fmt.Sprintf("not applicable on %s", sys.GOOS()))
	}

	names, firstLookupErr, err := resolveEffectiveGroupNames(sys)
	if err != nil {
		return passCheck(id, fmt.Sprintf("note unavailable: %v", err))
	}

	var inJournal, inAdm, inKVM bool
	for _, name := range names {
		switch name {
		case "systemd-journal":
			inJournal = true
		case "adm":
			inAdm = true
		case "kvm":
			inKVM = true
		}
	}

	var notes []string
	if inAdm {
		notes = append(notes, "adm")
	}
	if inKVM {
		kvmErr := sys.AccessWrite(devKVMPath)
		switch {
		case kvmErr == nil:
			notes = append(notes, "kvm (writable /dev/kvm)")
		case isPermissionDenied(kvmErr), errors.Is(kvmErr, os.ErrNotExist), errors.Is(kvmErr, syscall.ENOENT):
			// /dev/kvm is absent or not writable; do not emit kvm note.
		default:
			notes = append(notes, fmt.Sprintf("kvm (/dev/kvm check failed: %v)", kvmErr))
		}
	}
	if inJournal {
		notes = append(notes, "systemd-journal")
	}

	if len(notes) > 0 {
		if firstLookupErr != "" {
			return passCheck(id, fmt.Sprintf("note: member of %s (group lookup warning: %s)", strings.Join(notes, ", "), firstLookupErr))
		}
		return passCheck(id, fmt.Sprintf("note: member of %s", strings.Join(notes, ", ")))
	}
	if firstLookupErr != "" {
		return passCheck(id, fmt.Sprintf("note unavailable: %s", firstLookupErr))
	}
	return passCheck(id, "no notable supplementary groups (systemd-journal, adm, kvm)")
}

const (
	removeFileCapsFix     = "remove the file capability (setcap -r) or make the file non-executable for the invoking user"
	removeSetIDFix        = "remove the setuid/setgid bit from files no package owns (chmod u-s,g-s)"
	lockServiceAccountFix = "reinstall the service so its account has a nologin shell and no readable authorized_keys"
	capabilityXattr       = "security.capability"
)

var (
	linuxCapRoots    = []string{"/usr", "/bin", "/sbin", "/opt", "/usr/local"}
	linuxSetIDRoots  = []string{"/usr", "/bin", "/sbin", "/opt", "/usr/local"}
	darwinSetIDRoots = []string{"/usr/local", "/opt", "/Applications"}

	// dangerousCaps are the capability bits that reach the service's files or
	// process (§4.2 file-capabilities): chown, dac_override, dac_read_search,
	// fowner, setgid, setuid, sys_ptrace and sys_admin.
	dangerousCaps = map[uint]string{
		0:  "cap_chown",
		1:  "cap_dac_override",
		2:  "cap_dac_read_search",
		3:  "cap_fowner",
		6:  "cap_setgid",
		7:  "cap_setuid",
		19: "cap_sys_ptrace",
		21: "cap_sys_admin",
	}
)

// parseFileCaps decodes a security.capability xattr (VFS_CAP revisions 1-3)
// and returns the union of the permitted and inheritable sets of the low 32
// capabilities; every capability doctor looks for is below 32.
func parseFileCaps(data []byte) (uint32, error) {
	if len(data) < 4 {
		return 0, fmt.Errorf("capability xattr too short (%d bytes)", len(data))
	}
	le := func(b []byte) uint32 { return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24 }
	magic := le(data[0:4])
	switch magic & 0xFF000000 {
	case 0x01000000, 0x02000000, 0x03000000:
	default:
		return 0, fmt.Errorf("unknown capability xattr revision 0x%08x", magic)
	}
	if len(data) < 12 {
		return 0, fmt.Errorf("capability xattr too short (%d bytes)", len(data))
	}
	return le(data[4:8]) | le(data[8:12]), nil
}

// canExecute reports whether the invoking user may execute a file with st,
// from the mode bits alone (the kernel's rule for a non-root caller).
func canExecute(st FileStat, uid int, gids []int) bool {
	perm := st.Mode.Perm()
	if uid == 0 {
		return perm&0o111 != 0
	}
	if int64(uid) == int64(st.UID) {
		return perm&0o100 != 0
	}
	if slices.Contains(gids, int(st.GID)) {
		return perm&0o010 != 0
	}
	return perm&0o001 != 0
}

// walkSkippable reports whether a walk error only means the invoking user
// cannot reach that subtree (so it cannot reach the files inside it either),
// or that an entry vanished during the walk.
// noSUIDSkipper returns a test for directories the capability and set-ID
// walks need not enter: mount points mounted nosuid, where the kernel
// honours neither set-ID bits nor file capabilities (mount(8)). A nosuid
// mount with a mount beneath it that is not nosuid is still entered. On
// WSL this skips /usr/lib/wsl/drivers, a 9p mount of Windows's drivers
// whose attributes are slow to read. When mounts cannot be listed,
// nothing is skipped.
func noSUIDSkipper(sys System) func(dir string) bool {
	mounts, err := sys.Mounts()
	if err != nil || len(mounts) == 0 {
		return func(string) bool { return false }
	}
	skip := map[string]bool{}
	for _, m := range mounts {
		if !m.NoSUID || m.Point == "/" {
			continue
		}
		nested := false
		for _, o := range mounts {
			if !o.NoSUID && strings.HasPrefix(o.Point, m.Point+"/") {
				nested = true
				break
			}
		}
		if !nested {
			skip[m.Point] = true
		}
	}
	return func(dir string) bool { return skip[dir] }
}

// parseMountinfo reads /proc/self/mountinfo lines: field 5 is the mount
// point (octal-escaped) and field 6 the per-mount options.
func parseMountinfo(data string) []Mount {
	var out []Mount
	for _, line := range strings.Split(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 {
			continue
		}
		noSUID := false
		for _, o := range strings.Split(f[5], ",") {
			if o == "nosuid" {
				noSUID = true
			}
		}
		out = append(out, Mount{Point: unescapeMount(f[4]), NoSUID: noSUID})
	}
	return out
}

func unescapeMount(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func walkSkippable(err error) bool {
	return isPermissionDenied(err) || errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT)
}

func checkFileCapabilities(ctx context.Context, sys System) Check {
	const id = "file-capabilities"
	switch sys.GOOS() {
	case "darwin":
		return passCheck(id, "not applicable on macOS (no file capabilities)")
	case "linux":
	default:
		return cannotRunCheck(id, fmt.Sprintf("unsupported OS %s", sys.GOOS()), "")
	}

	uid, _, err := sys.CurrentUser()
	if err != nil {
		return cannotRunCheck(id, fmt.Sprintf("reading current user: %v", err), "")
	}
	gids, err := sys.EffectiveGroups()
	if err != nil {
		return cannotRunCheck(id, fmt.Sprintf("reading effective groups: %v", err), "")
	}
	roots := append([]string(nil), linuxCapRoots...)
	if home, homeErr := sys.UserHomeDir(); homeErr == nil && home != "" {
		roots = append(roots, home)
	}

	var (
		found    []string
		helpers  []capHelper
		firstErr string
		files    int
		readable int
	)
	seen := map[string]bool{}
	noSUID := noSUIDSkipper(sys)
	for _, root := range roots {
		walkErr := sys.WalkDir(root, func(p string, st FileStat, err error) error {
			if err != nil {
				if walkSkippable(err) {
					if st.IsDir || p == root {
						return fs.SkipDir
					}
					return nil
				}
				if firstErr == "" {
					firstErr = fmt.Sprintf("walking %s: %v", p, err)
				}
				return nil
			}
			if st.IsDir {
				if noSUID(p) {
					return fs.SkipDir
				}
				if seen[p] {
					return fs.SkipDir
				}
				seen[p] = true
				return nil
			}
			if !st.Mode.IsRegular() || seen[p] {
				return nil
			}
			seen[p] = true
			// A capability on a file this user cannot execute is never a
			// route, so its attribute is not read: most files under /usr
			// and the home directory are not executable, and reading each
			// one's attribute made doctor take minutes.
			if !canExecute(st, uid, gids) {
				return nil
			}
			files++
			data, xerr := sys.GetXattr(p, capabilityXattr)
			switch {
			case xerr == nil:
				readable++
			case errors.Is(xerr, syscall.ENODATA):
				readable++
				return nil
			case errors.Is(xerr, syscall.ENOTSUP), errors.Is(xerr, syscall.EOPNOTSUPP):
				// Unreadable is not proof of absence (C-032-1).
				if firstErr == "" {
					firstErr = fmt.Sprintf("%s unreadable on %s: %v", capabilityXattr, p, xerr)
				}
				return nil
			case walkSkippable(xerr):
				readable++
				return nil
			default:
				if firstErr == "" {
					firstErr = fmt.Sprintf("reading %s on %s: %v", capabilityXattr, p, xerr)
				}
				return nil
			}
			set, perr := parseFileCaps(data)
			if perr != nil {
				if firstErr == "" {
					firstErr = fmt.Sprintf("%s: %v", p, perr)
				}
				return nil
			}
			var caps []string
			for bit, name := range dangerousCaps {
				if set&(1<<bit) != 0 {
					caps = append(caps, name)
				}
			}
			if len(caps) > 0 {
				sort.Strings(caps)
				if h, ok := knownCapHelper(p, set); ok {
					helpers = append(helpers, h)
					return nil
				}
				found = append(found, fmt.Sprintf("%s (%s)", p, strings.Join(caps, ",")))
			}
			return nil
		})
		if walkErr != nil && !errors.Is(walkErr, fs.SkipDir) && !walkSkippable(walkErr) && firstErr == "" {
			firstErr = fmt.Sprintf("walking %s: %v", root, walkErr)
		}
	}

	var verified []string
	for _, h := range helpers {
		ok, detail := verifyCapHelper(ctx, sys, h)
		switch {
		case ok:
			verified = append(verified, h.Path)
		case detail == "":
			found = append(found, h.Path+" (not as its package installed it)")
		default:
			if firstErr == "" {
				firstErr = detail
			}
		}
	}
	if len(found) > 0 {
		sort.Strings(found)
		return failCheck(id, "executable files with file capabilities: "+strings.Join(found, "; "), removeFileCapsFix)
	}
	if firstErr != "" {
		return cannotRunCheck(id, firstErr, "")
	}
	if files > 0 && readable == 0 {
		return cannotRunCheck(id, fmt.Sprintf("%s xattrs unreadable on every file checked", capabilityXattr), "")
	}
	detail := fmt.Sprintf("no executable file grants a dangerous capability (%d executable files checked)", files)
	if len(verified) > 0 {
		detail = fmt.Sprintf("no executable file grants a dangerous capability, apart from %s, verified as its package installed it (%d executable files checked)",
			strings.Join(verified, ", "), files)
	}
	return passCheck(id, detail)
}

// capHelper is a distribution helper that ships with dangerous file
// capabilities by design (D2, Copilot 041's alternative). It passes only
// at its exact path, owned by its package, unmodified by the package
// manager's verification, and with no capability beyond those listed.
type capHelper struct {
	Path, Manager, Package string
	Caps                   uint32
}

// snapConfineCaps is the dangerous capability set snapd gives
// snap-confine (seen on Ubuntu 22.04 and 24.04). A file with fewer of
// these, or with capabilities outside dangerousCaps, passes the same
// gate: neither reaches the service beyond what this set already does,
// by the route's own definition (C-043-3). The package verification is
// what proves the file is snapd's.
const snapConfineCaps = 1<<0 | 1<<1 | 1<<2 | 1<<3 | 1<<6 | 1<<7 | 1<<19 | 1<<21

// newroleCaps is what openEuler gives newrole, which asks for the caller's
// password and starts a shell as the same user in another SELinux role. A
// setuid-root program of a package, such as su, passes in the same way.
const newroleCaps = 1<<0 | 1<<1 | 1<<2 | 1<<3 | 1<<21

var knownCapHelpers = []capHelper{
	{Path: "/usr/lib/snapd/snap-confine", Manager: "dpkg", Package: "snapd", Caps: snapConfineCaps},
	{Path: "/usr/libexec/snapd/snap-confine", Manager: "rpm", Package: "snap-confine", Caps: snapConfineCaps},
	{Path: "/usr/bin/newrole", Manager: "rpm", Package: "policycoreutils", Caps: newroleCaps},
	{Path: "/usr/bin/newrole", Manager: "rpm", Package: "policycoreutils-newrole", Caps: newroleCaps},
}

// knownCapHelper finds p among the known helpers, if its dangerous
// capabilities stay within the helper's set. Where distributions have it
// in different packages, verifyCapHelper finds which one it is.
func knownCapHelper(p string, set uint32) (capHelper, bool) {
	var dangerous uint32
	for bit := range dangerousCaps {
		dangerous |= 1 << bit
	}
	for _, h := range knownCapHelpers {
		if h.Path == p && set&dangerous&^h.Caps == 0 {
			return h, true
		}
	}
	return capHelper{}, false
}

// verifyCapHelper checks that h's package owns it and that the package
// manager finds it unmodified. ok false with an empty detail is a
// failure; a detail says why the check could not run.
func verifyCapHelper(ctx context.Context, sys System, h capHelper) (ok bool, detail string) {
	manager, err := sys.LookPath(h.Manager)
	if err != nil {
		return false, fmt.Sprintf("%s has file capabilities and %s is not available to verify it", h.Path, h.Manager)
	}
	owner, verify := []string{"-qf", "--queryformat", "%{NAME}", h.Path}, "-V"
	if h.Manager == "dpkg" {
		owner, verify = []string{"-S", h.Path}, "--verify"
	}
	stdout, stderr, err := sys.Run(ctx, manager, owner...)
	if err != nil {
		if isExitError(err) {
			return false, "" // in no package: not the helper it looks like
		}
		return false, fmt.Sprintf("%s %s: %s", h.Manager, strings.Join(owner, " "), summarizeCmdErr(stderr, stdout, err))
	}
	pkg := strings.TrimSpace(string(stdout))
	if h.Manager == "dpkg" {
		pkg, _, _ = strings.Cut(pkg, ":")
	}
	if !slices.ContainsFunc(knownCapHelpers, func(k capHelper) bool {
		return k.Path == h.Path && k.Manager == h.Manager && k.Package == pkg
	}) {
		return false, ""
	}
	// Both verifiers print one line per changed file and exit non-zero
	// when anything in the package changed. Every line must be one of
	// those, and nothing may go to stderr (a file it could not read, a
	// localized message): otherwise the helper is not proven untouched,
	// and the check cannot run (C-043-2).
	stdout, stderr, err = sys.Run(ctx, manager, verify, pkg)
	cmd := h.Manager + " " + verify + " " + pkg
	if err != nil && !isExitError(err) {
		return false, fmt.Sprintf("%s: %s", cmd, summarizeCmdErr(stderr, stdout, err))
	}
	if msg := strings.TrimSpace(string(stderr)); msg != "" {
		return false, fmt.Sprintf("%s reported: %s", cmd, firstLine(msg))
	}
	for _, line := range strings.Split(string(stdout), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		m := verifyLine.FindStringSubmatch(line)
		if m == nil {
			return false, fmt.Sprintf("%s printed a line doctor cannot read: %q", cmd, firstLine(line))
		}
		if m[1] == h.Path {
			return false, ""
		}
	}
	return true, ""
}

// verifyLine is one changed-file line of dpkg --verify or rpm -V: a
// result field ("??5??????", "S.5....T.", or "missing"), an optional
// attribute letter (c for a configuration file), and the absolute path.
var verifyLine = regexp.MustCompile(`^(?:[.?A-Za-z0-9]{8,9}|missing)\s+(?:[a-z]\s+)?(/.*)$`)

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}

// collectSetID walks roots and returns every regular file with the setuid or
// setgid bit, deduplicated and sorted.
func collectSetID(sys System, roots []string) ([]string, string) {
	var (
		out      []string
		firstErr string
	)
	seen := map[string]bool{}
	noSUID := noSUIDSkipper(sys)
	for _, root := range roots {
		walkErr := sys.WalkDir(root, func(p string, st FileStat, err error) error {
			if err != nil {
				if walkSkippable(err) {
					if st.IsDir || p == root {
						return fs.SkipDir
					}
					return nil
				}
				if firstErr == "" {
					firstErr = fmt.Sprintf("walking %s: %v", p, err)
				}
				return nil
			}
			if st.IsDir {
				if noSUID(p) {
					return fs.SkipDir
				}
				if seen[p] {
					return fs.SkipDir
				}
				seen[p] = true
				return nil
			}
			if !st.Mode.IsRegular() || seen[p] {
				return nil
			}
			seen[p] = true
			if st.Mode&(fs.ModeSetuid|fs.ModeSetgid) != 0 {
				out = append(out, p)
			}
			return nil
		})
		if walkErr != nil && !errors.Is(walkErr, fs.SkipDir) && !walkSkippable(walkErr) && firstErr == "" {
			firstErr = fmt.Sprintf("walking %s: %v", root, walkErr)
		}
	}
	sort.Strings(out)
	return out, firstErr
}

// usrMergeAlias returns the other spelling of p on a merged-/usr system
// (/usr/bin/x <-> /bin/x, /usr/sbin/x <-> /sbin/x), or "".
func usrMergeAlias(p string) string {
	for _, d := range []string{"/bin/", "/sbin/"} {
		if rest, ok := strings.CutPrefix(p, "/usr"+d); ok {
			return d + rest
		}
		if rest, ok := strings.CutPrefix(p, d); ok {
			return "/usr" + d + rest
		}
	}
	return ""
}

// packageOwned asks the package manager whether p belongs to a package.
// It returns (owned, error text); a non-exit error is a cannot-run.
func packageOwned(ctx context.Context, sys System, manager, p string) (bool, string) {
	candidates := []string{p}
	if alias := usrMergeAlias(p); alias != "" {
		candidates = append(candidates, alias)
	}
	for _, c := range candidates {
		var args []string
		if path.Base(manager) == "dpkg" {
			args = []string{"-S", c}
		} else {
			args = []string{"-qf", c}
		}
		_, stderr, err := sys.Run(ctx, manager, args...)
		if err == nil {
			return true, ""
		}
		if !isExitError(err) {
			return false, fmt.Sprintf("%s %s: %s", path.Base(manager), c, summarizeCmdErr(stderr, nil, err))
		}
	}
	return false, ""
}

func checkSetIDBinaries(ctx context.Context, sys System) Check {
	const id = "setid-binaries"
	switch sys.GOOS() {
	case "darwin":
		files, firstErr := collectSetID(sys, darwinSetIDRoots)
		if len(files) > 0 {
			return failCheck(id, "setuid/setgid files outside the sealed system volume: "+strings.Join(files, ", "), removeSetIDFix)
		}
		if firstErr != "" {
			return cannotRunCheck(id, firstErr, "")
		}
		return passCheck(id, "no setuid/setgid files in /usr/local, /opt or /Applications")
	case "linux":
	default:
		return cannotRunCheck(id, fmt.Sprintf("unsupported OS %s", sys.GOOS()), "")
	}

	files, firstErr := collectSetID(sys, linuxSetIDRoots)
	if firstErr != "" {
		return cannotRunCheck(id, firstErr, "")
	}
	if len(files) == 0 {
		return passCheck(id, "no setuid/setgid files found")
	}

	var manager string
	for _, m := range []string{"dpkg", "rpm"} {
		if p, err := sys.LookPath(m); err == nil {
			manager = p
			break
		}
	}
	if manager == "" {
		return cannotRunCheck(id, fmt.Sprintf("%d setuid/setgid files found but neither dpkg nor rpm is available to check ownership", len(files)), "")
	}

	var unowned []string
	for _, f := range files {
		owned, errText := packageOwned(ctx, sys, manager, f)
		if errText != "" {
			return cannotRunCheck(id, errText, "")
		}
		if !owned {
			unowned = append(unowned, f)
		}
	}
	if len(unowned) > 0 {
		return failCheck(id, "setuid/setgid files in no package: "+strings.Join(unowned, ", "), removeSetIDFix)
	}
	return passCheck(id, fmt.Sprintf("all %d setuid/setgid files belong to packages", len(files)))
}

func isLockedShell(shell string) bool {
	switch path.Base(strings.TrimSpace(shell)) {
	case "nologin", "false":
		return true
	}
	return false
}

func checkServiceAccount(ctx context.Context, sys System, marker service.Marker, markerErr error) Check {
	const id = "service-account"
	if markerErr != nil {
		return cannotRunCheck(id, fmt.Sprintf("service marker %s: %v", service.MarkerPath, markerErr), reinstallServiceFix)
	}
	account := strings.TrimSpace(marker.User)
	if account == "" {
		return cannotRunCheck(id, fmt.Sprintf("service marker %s has empty user", service.MarkerPath), reinstallServiceFix)
	}

	switch sys.GOOS() {
	case "darwin":
		stdout, stderr, err := sys.Run(ctx, "/usr/bin/dscl", ".", "-read", "/Users/"+account, "UserShell")
		if err != nil {
			return cannotRunCheck(id, "dscl: "+summarizeCmdErr(stderr, stdout, err), "")
		}
		shell, ok := strings.CutPrefix(strings.TrimSpace(string(stdout)), "UserShell:")
		if !ok {
			return cannotRunCheck(id, fmt.Sprintf("unexpected dscl output %q", strings.TrimSpace(string(stdout))), "")
		}
		if !isLockedShell(shell) {
			return failCheck(id, fmt.Sprintf("%s has login shell %s", account, strings.TrimSpace(shell)), lockServiceAccountFix)
		}
		return passCheck(id, fmt.Sprintf("%s has shell %s", account, strings.TrimSpace(shell)))
	case "linux":
	default:
		return cannotRunCheck(id, fmt.Sprintf("unsupported OS %s", sys.GOOS()), "")
	}

	stdout, stderr, err := sys.Run(ctx, "getent", "passwd", account)
	if err != nil {
		return cannotRunCheck(id, "getent passwd: "+summarizeCmdErr(stderr, stdout, err), "")
	}
	line := strings.TrimSpace(strings.SplitN(string(stdout), "\n", 2)[0])
	fields := strings.Split(line, ":")
	if len(fields) != 7 || fields[0] != account {
		return cannotRunCheck(id, fmt.Sprintf("unexpected getent passwd output %q", line), "")
	}
	home, shell := fields[5], fields[6]
	if !isLockedShell(shell) {
		return failCheck(id, fmt.Sprintf("%s has login shell %s", account, shell), lockServiceAccountFix)
	}
	if home == "" || !strings.HasPrefix(home, "/") {
		return passCheck(id, fmt.Sprintf("%s has shell %s and no home directory", account, shell))
	}
	keys := path.Join(home, ".ssh", "authorized_keys")
	openErr := sys.OpenReadOnly(keys)
	switch {
	case openErr == nil:
		return failCheck(id, fmt.Sprintf("%s is readable", keys), lockServiceAccountFix)
	case isSymlinkPathError(openErr):
		return failCheck(id, symlinkPathDetail(openErr, keys), lockServiceAccountFix)
	case isPermissionDenied(openErr), errors.Is(openErr, os.ErrNotExist), errors.Is(openErr, syscall.ENOENT), errors.Is(openErr, syscall.ENOTDIR):
		return passCheck(id, fmt.Sprintf("%s has shell %s; authorized_keys not readable", account, shell))
	default:
		return cannotRunCheck(id, fmt.Sprintf("open %s: %v", keys, openErr), "")
	}
}

// runRouteChecks runs the §4.2 privilege-route checks in Routes order
// (groups-note follows groups; server-process is a direct check).
func runRouteChecks(ctx context.Context, sys System, marker service.Marker, markerErr error) []Check {
	return []Check{
		checkSudo(ctx, sys),
		checkDoas(ctx, sys),
		checkPolkit(ctx, sys),
		checkContainerSockets(ctx, sys),
		checkGroups(sys),
		checkGroupsNote(sys),
		checkFileCapabilities(ctx, sys),
		checkSetIDBinaries(ctx, sys),
		checkServiceAccount(ctx, sys, marker, markerErr),
	}
}
