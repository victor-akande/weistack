package service

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"sort"
	"strings"
)

const (
	defaultUserdelPath = "/usr/sbin/userdel"
	systemdLaunchCtl   = "/bin/launchctl"
	darwinDSCLDefault  = "/usr/bin/dscl"
	linuxSystemctlDef  = "/usr/bin/systemctl"
)

// UninstallOptions controls service removal.
type UninstallOptions struct {
	Purge         bool
	Yes           bool
	PurgeUnreadOK bool
	Print         bool
}

// UninstallResult is the structured result of a completed uninstall.
type UninstallResult struct {
	Stopped     bool     `json:"stopped"`
	Removed     []string `json:"removed"`
	Kept        []string `json:"kept"`
	UserDeleted bool     `json:"user_deleted"`
	BinaryLeft  string   `json:"binary_left"`
	Unread      []string `json:"unread"`
	Unscanned   []string `json:"unscanned"`
}

// Uninstall stops, disables, and removes the installed WeiStack system service
// using /etc/weistack/service.json. When opts.Print is true it runs without
// requiring root and changes nothing.
func Uninstall(ctx context.Context, s *System, opts UninstallOptions) (*UninstallResult, *PrintPlan, error) {
	if s == nil {
		s = RealSystem()
	}

	m, err := s.ReadMarker(MarkerPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, &Error{
				Kind: KindData,
				Err:  fmt.Errorf("no WeiStack service is installed (no %s)", MarkerPath),
			}
		}
		return nil, nil, err
	}

	if err := validateUninstallMarker(m); err != nil {
		return nil, nil, err
	}

	removePaths := append([]string(nil), m.Files...)
	keptPaths := []string{}
	if opts.Purge {
		if m.StateDir != "" {
			removePaths = append(removePaths, m.StateDir)
		}
		if m.LogDir != "" {
			removePaths = append(removePaths, m.LogDir)
		}
		removePaths = append(removePaths, MarkerPath)
	} else {
		if m.StateDir != "" {
			keptPaths = append(keptPaths, m.StateDir)
		}
		if m.LogDir != "" {
			keptPaths = append(keptPaths, m.LogDir)
		}
		keptPaths = append(keptPaths, MarkerPath)
	}

	if !opts.Print && opts.Purge && !opts.Yes {
		return nil, nil, &Error{
			Kind: KindUsage,
			Err:  fmt.Errorf("-purge requires -yes; paths that would be removed:\n  %s", strings.Join(removePaths, "\n  ")),
		}
	}

	var checks []CheckResult
	if opts.Print {
		checks = append(checks, CheckResult{
			Name:   "marker",
			OK:     true,
			Detail: fmt.Sprintf("%s (%s, user %s)", MarkerPath, m.Platform, m.User),
		})
	}

	// Root check (skipped for -print, which only records the check).
	exeForHint, _ := s.Executable()
	if exeForHint == "" {
		exeForHint = m.Binary
	}
	rootHint := fmt.Sprintf("run it as root: sudo %s service uninstall", exeForHint)
	isRoot := s.EUID() == int(s.RootUID)
	if !isRoot {
		if !opts.Print {
			return nil, nil, &Error{
				Kind: KindData,
				Hint: rootHint,
				Err:  errors.New("weistack service uninstall must run as root"),
			}
		}
		checks = append(checks, CheckResult{
			Name:   "root",
			OK:     false,
			Detail: fmt.Sprintf("not running as root (%s)", rootHint),
		})
	} else if opts.Print {
		checks = append(checks, CheckResult{Name: "root", OK: true, Detail: "running as root"})
	}

	// Resolve platform tools.
	var (
		systemctlPath string
		userdelPath   string
		launchctlPath string
		dsclPath      string
	)
	recordTool := func(name, fallback string) (string, error) {
		p, toolErr := s.FindTool(name)
		if toolErr != nil {
			if opts.Print {
				checks = append(checks, CheckResult{Name: name, OK: false, Detail: toolErr.Error()})
				return fallback, nil
			}
			return "", toolErr
		}
		if opts.Print {
			checks = append(checks, CheckResult{Name: name, OK: true, Detail: p})
		}
		return p, nil
	}

	hasLANSocket := m.LAN || slices.Contains(m.Files, LinuxLANSocketPath)
	var cmds [][]string

	switch m.Platform {
	case PlatformSystemd:
		systemctlPath, err = recordTool("systemctl", linuxSystemctlDef)
		if err != nil {
			return nil, nil, err
		}
		cmds = append(cmds,
			[]string{systemctlPath, "disable", "--now", "weistack.service"},
			[]string{systemctlPath, "disable", "--now", "weistack.socket"},
		)
		if hasLANSocket {
			cmds = append(cmds, []string{systemctlPath, "disable", "--now", "weistack-lan.socket"})
		}
		cmds = append(cmds, []string{systemctlPath, "daemon-reload"})
		if opts.Purge {
			userdelPath, err = recordTool("userdel", defaultUserdelPath)
			if err != nil {
				return nil, nil, err
			}
			cmds = append(cmds, []string{userdelPath, m.User})
		}

	case PlatformLaunchd:
		launchctlPath, err = recordTool("launchctl", systemdLaunchCtl)
		if err != nil {
			return nil, nil, err
		}
		jobTarget := "system/" + DarwinLabel
		cmds = append(cmds,
			[]string{launchctlPath, "bootout", jobTarget},
			[]string{launchctlPath, "disable", jobTarget},
		)
		if opts.Purge {
			dsclPath, err = recordTool("dscl", darwinDSCLDefault)
			if err != nil {
				return nil, nil, err
			}
			cmds = append(cmds,
				[]string{dsclPath, ".", "-delete", "/Users/" + m.User},
				[]string{dsclPath, ".", "-delete", "/Groups/" + m.User},
			)
		}
	}

	if opts.Print {
		if removePaths == nil {
			removePaths = []string{}
		}
		if cmds == nil {
			cmds = [][]string{}
		}
		if checks == nil {
			checks = []CheckResult{}
		}
		return nil, &PrintPlan{
			Files:    []PlannedFile{},
			Remove:   removePaths,
			Commands: cmds,
			Checks:   checks,
		}, nil
	}

	// Real uninstall: if -purge, run the UID scan FIRST before stopping or
	// deleting anything so a refused purge changes nothing.
	unread := []string{}
	unscanned := []string{}
	if opts.Purge {
		scanRoots, skippedMounts, unscannedMounts, err := purgeMountTargets(s)
		if err != nil {
			return nil, nil, err
		}
		unscanned = unscannedMounts
		skipDirs := make(map[string]bool)
		if m.StateDir != "" {
			skipDirs[path.Clean(m.StateDir)] = true
		}
		if m.LogDir != "" {
			skipDirs[path.Clean(m.LogDir)] = true
		}
		for _, p := range skippedMounts {
			skipDirs[p] = true
		}
		for _, p := range unscanned {
			skipDirs[p] = true
		}
		var found []string
		found, unread = scanUIDFiles(s, m.UID, scanRoots, skipDirs)
		if len(found) > 0 {
			return nil, nil, &Error{
				Kind: KindData,
				Err: fmt.Errorf(
					"refusing to purge: user %s (UID %d) owns files outside %s:\n  %s",
					m.User, m.UID, m.StateDir, strings.Join(found, "\n  "),
				),
			}
		}
		if (len(unread) > 0 || len(unscanned) > 0) && !opts.PurgeUnreadOK {
			var parts []string
			if len(unread) > 0 {
				parts = append(parts, fmt.Sprintf("unreadable directories:\n  %s", strings.Join(unread, "\n  ")))
			}
			if len(unscanned) > 0 {
				parts = append(parts, fmt.Sprintf("unscanned network filesystems:\n  %s", strings.Join(unscanned, "\n  ")))
			}
			return nil, nil, &Error{
				Kind: KindData,
				Hint: "pass -purge-unread-ok to proceed despite unreadable directories or unscanned network filesystems",
				Err:  fmt.Errorf("refusing to purge: scan could not cover every location:\n%s", strings.Join(parts, "\n")),
			}
		}
	}

	res := &UninstallResult{
		Removed:    []string{},
		Kept:       keptPaths,
		BinaryLeft: m.Binary,
		Unread:     unread,
		Unscanned:  unscanned,
	}

	// Stop and disable service/sockets or launchd daemon.
	switch m.Platform {
	case PlatformSystemd:
		units := []string{"weistack.service", "weistack.socket"}
		if hasLANSocket {
			units = append(units, "weistack-lan.socket")
		}
		for _, unit := range units {
			if _, stderr, runErr := s.Run(ctx, systemctlPath, "disable", "--now", unit); runErr != nil {
				if !isSystemdUnitMissing(stderr) {
					return nil, nil, &Error{
						Kind: KindData,
						Err:  fmt.Errorf("%s disable --now %s failed: %s: %w", systemctlPath, unit, strings.TrimSpace(string(stderr)), runErr),
					}
				}
			}
		}
		res.Stopped = true

		for _, p := range m.Files {
			if err := s.Remove(p); err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return nil, nil, &Error{
					Kind: KindData,
					Err:  fmt.Errorf("removing %s: %w", p, err),
				}
			}
			res.Removed = append(res.Removed, p)
		}

		if err := runTool(ctx, s, systemctlPath, "daemon-reload"); err != nil {
			return nil, nil, err
		}

	case PlatformLaunchd:
		jobTarget := "system/" + DarwinLabel
		// bootout returns an error when the job is already unloaded; ignore it.
		_, _, _ = s.Run(ctx, launchctlPath, "bootout", jobTarget)
		if err := runTool(ctx, s, launchctlPath, "disable", jobTarget); err != nil {
			return nil, nil, err
		}
		res.Stopped = true

		for _, p := range m.Files {
			if err := s.Remove(p); err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return nil, nil, &Error{
					Kind: KindData,
					Err:  fmt.Errorf("removing %s: %w", p, err),
				}
			}
			res.Removed = append(res.Removed, p)
		}
	}

	if opts.Purge {
		if m.StateDir != "" {
			existed, err := removeTreeNoFollow(s, m.StateDir)
			if err != nil {
				return nil, nil, err
			}
			if existed {
				res.Removed = append(res.Removed, m.StateDir)
			}
		}
		if m.LogDir != "" {
			existed, err := removeTreeNoFollow(s, m.LogDir)
			if err != nil {
				return nil, nil, err
			}
			if existed {
				res.Removed = append(res.Removed, m.LogDir)
			}
		}

		switch m.Platform {
		case PlatformSystemd:
			if err := runTool(ctx, s, userdelPath, m.User); err != nil {
				return nil, nil, err
			}
			res.UserDeleted = true
		case PlatformLaunchd:
			if err := runTool(ctx, s, dsclPath, ".", "-delete", "/Users/"+m.User); err != nil {
				return nil, nil, err
			}
			if err := runTool(ctx, s, dsclPath, ".", "-delete", "/Groups/"+m.User); err != nil {
				return nil, nil, err
			}
			res.UserDeleted = true
		}

		// Remove the marker last.
		if err := s.Remove(MarkerPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, nil, &Error{
				Kind: KindData,
				Err:  fmt.Errorf("removing %s: %w", MarkerPath, err),
			}
		}
		res.Removed = append(res.Removed, MarkerPath)
	}

	return res, nil, nil
}

func validateUninstallMarker(m Marker) error {
	var (
		wantUser     string
		wantStateDir string
		wantLogDir   string
		allowedFiles []string
	)
	switch m.Platform {
	case PlatformSystemd:
		wantUser = LinuxUser
		wantStateDir = LinuxStateDir
		wantLogDir = ""
		allowedFiles = []string{LinuxUnitPath, LinuxSocketPath, LinuxLANSocketPath}
	case PlatformLaunchd:
		wantUser = DarwinUser
		wantStateDir = DarwinStateDir
		wantLogDir = DarwinLogDir
		allowedFiles = []string{DarwinPlistPath}
	default:
		return &Error{
			Kind: KindData,
			Err:  fmt.Errorf("unsupported service platform %q in %s", m.Platform, MarkerPath),
		}
	}

	if m.User != wantUser {
		return &Error{
			Kind: KindData,
			Err:  fmt.Errorf("the service marker %s cannot be trusted: user %q does not match expected %q", MarkerPath, m.User, wantUser),
		}
	}
	if m.StateDir != wantStateDir {
		return &Error{
			Kind: KindData,
			Err:  fmt.Errorf("the service marker %s cannot be trusted: state_dir %q does not match expected %q", MarkerPath, m.StateDir, wantStateDir),
		}
	}
	if m.LogDir != wantLogDir {
		return &Error{
			Kind: KindData,
			Err:  fmt.Errorf("the service marker %s cannot be trusted: log_dir %q does not match expected %q", MarkerPath, m.LogDir, wantLogDir),
		}
	}
	for _, f := range m.Files {
		if !slices.Contains(allowedFiles, f) {
			return &Error{
				Kind: KindData,
				Err:  fmt.Errorf("the service marker %s cannot be trusted: file %q is not a managed %s path", MarkerPath, f, m.Platform),
			}
		}
	}
	return nil
}

func isSystemdUnitMissing(stderr []byte) bool {
	s := strings.ToLower(string(stderr))
	return strings.Contains(s, "does not exist") ||
		strings.Contains(s, "no such file") ||
		strings.Contains(s, "not loaded") ||
		strings.Contains(s, "not found")
}

func purgeMountTargets(s *System) (scanRoots, skippedMounts, unscanned []string, err error) {
	if s.ListMounts == nil {
		return nil, nil, nil, &Error{
			Kind: KindData,
			Err:  errors.New("cannot enumerate mounted filesystems for purge scan"),
		}
	}
	mounts, err := s.ListMounts()
	if err != nil {
		return nil, nil, nil, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("listing mounted filesystems: %w", err),
		}
	}

	seenScan := make(map[string]bool)
	seenSkipped := make(map[string]bool)
	seenUnscanned := make(map[string]bool)

	for _, m := range mounts {
		mp := path.Clean(m.MountPoint)
		if mp == "" || mp == "." {
			continue
		}
		if isSkippedMount(m) {
			if !seenSkipped[mp] {
				seenSkipped[mp] = true
				skippedMounts = append(skippedMounts, mp)
			}
			continue
		}
		if !m.Local || isNetworkFSType(m.FSType) {
			if !seenUnscanned[mp] {
				seenUnscanned[mp] = true
				unscanned = append(unscanned, mp)
			}
			continue
		}
		if !seenScan[mp] {
			seenScan[mp] = true
			scanRoots = append(scanRoots, mp)
		}
	}

	sort.Strings(scanRoots)
	sort.Strings(skippedMounts)
	sort.Strings(unscanned)
	if unscanned == nil {
		unscanned = []string{}
	}
	return scanRoots, skippedMounts, unscanned, nil
}

func scanUIDFiles(s *System, targetUID uint32, roots []string, skipDirs map[string]bool) (found, unread []string) {
	visited := make(map[string]bool)
	unreadSet := make(map[string]bool)
	foundSet := make(map[string]bool)

	addUnread := func(p string) {
		if !unreadSet[p] {
			unreadSet[p] = true
			unread = append(unread, p)
		}
	}
	addFound := func(p string) {
		if !foundSet[p] {
			foundSet[p] = true
			found = append(found, p)
		}
	}

	var walk func(dir string, rootDev uint64)
	walk = func(dir string, rootDev uint64) {
		cleanDir := path.Clean(dir)
		if skipDirs[cleanDir] || visited[cleanDir] {
			return
		}
		visited[cleanDir] = true

		entries, err := s.ReadDir(cleanDir)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				addUnread(cleanDir)
			}
			return
		}
		for _, entry := range entries {
			child := path.Join(cleanDir, entry.Name())
			if skipDirs[child] {
				continue
			}
			meta, err := s.Lstat(child)
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					addUnread(child)
				}
				continue
			}
			if meta.UID == targetUID {
				addFound(child)
			}
			// Never follow symlinks.
			if meta.Mode&fs.ModeSymlink != 0 {
				continue
			}
			if meta.Mode.IsDir() {
				// Stay on the same filesystem (-xdev semantics).
				if meta.Dev != rootDev {
					continue
				}
				walk(child, rootDev)
			}
		}
	}

	for _, root := range roots {
		cleanRoot := path.Clean(root)
		if skipDirs[cleanRoot] || visited[cleanRoot] {
			continue
		}
		meta, err := s.Lstat(cleanRoot)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				addUnread(cleanRoot)
			}
			continue
		}
		// Never follow a symlinked root.
		if meta.Mode&fs.ModeSymlink != 0 {
			continue
		}
		if meta.UID == targetUID {
			addFound(cleanRoot)
		}
		if !meta.Mode.IsDir() {
			continue
		}
		walk(cleanRoot, meta.Dev)
	}

	sort.Strings(found)
	sort.Strings(unread)
	if unread == nil {
		unread = []string{}
	}
	return found, unread
}

// removeTreeNoFollow removes target and its contents without following any
// symbolic links. It reports whether target existed.
func removeTreeNoFollow(s *System, target string) (bool, error) {
	meta, err := s.Lstat(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("inspecting %s: %w", target, err),
		}
	}
	// If it is a symlink or non-directory, remove the entry itself without
	// descending into any symlink target.
	if meta.Mode&fs.ModeSymlink != 0 || !meta.Mode.IsDir() {
		if err := s.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
			return true, &Error{
				Kind: KindData,
				Err:  fmt.Errorf("removing %s: %w", target, err),
			}
		}
		return true, nil
	}

	entries, err := s.ReadDir(target)
	if err != nil {
		return true, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("reading directory %s: %w", target, err),
		}
	}
	for _, entry := range entries {
		child := path.Join(target, entry.Name())
		if _, err := removeTreeNoFollow(s, child); err != nil {
			return true, err
		}
	}
	if err := s.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
		return true, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("removing directory %s: %w", target, err),
		}
	}
	return true, nil
}

// FormatUninstallText formats an UninstallResult for human-readable stdout.
func FormatUninstallText(r *UninstallResult) string {
	var b strings.Builder
	for _, p := range r.Removed {
		fmt.Fprintf(&b, "removed: %s\n", p)
	}
	for _, p := range r.Kept {
		fmt.Fprintf(&b, "kept: %s\n", p)
	}
	if r.UserDeleted {
		b.WriteString("deleted service user\n")
	}
	for _, d := range r.Unread {
		fmt.Fprintf(&b, "unread: %s\n", d)
	}
	for _, d := range r.Unscanned {
		fmt.Fprintf(&b, "unscanned: %s\n", d)
	}
	fmt.Fprintf(&b, "the binary %s was left in place\n", r.BinaryLeft)
	return b.String()
}
