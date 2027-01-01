//go:build linux

package service

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/version"
)

const (
	systemdBootedDir     = "/run/systemd/system"
	systemdMinVersion    = 247
	systemdUnitDir       = "/etc/systemd/system"
	defaultSystemctlPath = "/usr/bin/systemctl"
	defaultUseraddPath   = "/usr/sbin/useradd"
	defaultLinuxBinary   = "/usr/local/bin/weistack"
)

func parseSystemdVersion(out []byte) (int, error) {
	first, _, _ := strings.Cut(string(out), "\n")
	fields := strings.Fields(first)
	if len(fields) < 2 || fields[0] != "systemd" {
		return 0, fmt.Errorf("unexpected systemctl --version output %q", strings.TrimSpace(first))
	}
	numStr := fields[1]
	end := 0
	for end < len(numStr) && numStr[end] >= '0' && numStr[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0, fmt.Errorf("cannot parse systemd version from %q", fields[1])
	}
	v, err := strconv.Atoi(numStr[:end])
	if err != nil {
		return 0, fmt.Errorf("cannot parse systemd version from %q: %w", fields[1], err)
	}
	return v, nil
}

func checkSystemd(ctx context.Context, s *System) (string, int, error) {
	meta, err := s.Stat(systemdBootedDir)
	if err != nil || !meta.Mode.IsDir() {
		return "", 0, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("systemd is not PID 1 (%s is missing or not a directory)", systemdBootedDir),
		}
	}
	systemctl, err := s.FindTool("systemctl")
	if err != nil {
		return "", 0, err
	}
	out, stderr, err := s.Run(ctx, systemctl, "--version")
	if err != nil {
		return "", 0, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("running %s --version: %s: %w", systemctl, strings.TrimSpace(string(stderr)), err),
		}
	}
	ver, err := parseSystemdVersion(out)
	if err != nil {
		return "", 0, &Error{Kind: KindData, Err: err}
	}
	if ver < systemdMinVersion {
		return "", ver, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("systemd %d is too old (need %d or later for ProtectProc=invisible)", ver, systemdMinVersion),
		}
	}
	return systemctl, ver, nil
}

// plannedSocket is a socket unit that the install writes.
type plannedSocket struct {
	unit, path string
	content    []byte
}

// socketsDiffer reports whether a socket unit on disk is missing or not the
// one planned, or systemd does not hold its port.
func socketsDiffer(ctx context.Context, s *System, systemctl string, sockets []plannedSocket) bool {
	for _, sock := range sockets {
		if data, err := s.ReadFile(sock.path); err != nil || !bytes.Equal(data, sock.content) {
			return true
		}
		if _, _, err := s.Run(ctx, systemctl, "is-active", "--quiet", sock.unit); err != nil {
			return true
		}
	}
	return false
}

// newPortsFree tries the ports that the service does not hold. It
// comes before anything stops: a port that is taken would leave the service
// down, and its old ports free for anybody.
func newPortsFree(ctx context.Context, s *System, systemctl string, cfg config.Config, ipv6 bool) error {
	active := func(unit string) bool {
		_, _, err := s.Run(ctx, systemctl, "is-active", "--quiet", unit)
		return err == nil
	}
	var units []byte
	for _, sock := range []plannedSocket{
		{unit: "weistack.socket", path: LinuxSocketPath}, {unit: "weistack-lan.socket", path: LinuxLANSocketPath}, {unit: LinuxApprovalsSocket, path: LinuxApprovalsSocketPath},
	} {
		if !active(sock.unit) && !active("weistack.service") { // the service keeps the ports of a socket that stopped
			continue
		}
		if data, err := s.ReadFile(sock.path); err == nil {
			units = append(units, data...)
		}
	}
	try := func(flag string, port int, hosts ...string) error {
		if bytes.Contains(units, fmt.Appendf(nil, ":%d\n", port)) || bytes.Contains(units, fmt.Appendf(nil, "=%d\n", port)) {
			return nil // the service has it already
		}
		for _, host := range hosts {
			if err := s.TryListen(net.JoinHostPort(host, strconv.Itoa(port))); err != nil {
				return &Error{Kind: KindData, Err: fmt.Errorf("port %d cannot be used, and nothing was changed: free it, or give another one with %s: %w", port, flag, err)}
			}
		}
		return nil
	}
	hosts := []string{"127.0.0.1"}
	if ipv6 {
		hosts = append(hosts, "::1")
	}
	if err := try("-port", cfg.Port, hosts...); err != nil {
		return err
	}
	if cfg.LAN {
		return try("-lan-port", cfg.LANPort, "")
	}
	return nil
}

// startSocket enables and starts unit. It takes two calls, because systemctl
// enable --now succeeds even when the start fails.
func startSocket(ctx context.Context, s *System, systemctl, unit string) error {
	if err := runTool(ctx, s, systemctl, "enable", unit); err != nil {
		return err
	}
	return runTool(ctx, s, systemctl, "start", unit)
}

func installPlatform(
	ctx context.Context,
	s *System,
	opts InstallOptions,
	cfg config.Config,
	normFlags []string,
) (*InstallResult, *PrintPlan, error) {
	var checks []CheckResult
	addCheck := func(name string, err error, okDetail string) error {
		if err != nil {
			if opts.Print {
				checks = append(checks, CheckResult{Name: name, OK: false, Detail: err.Error()})
				return nil
			}
			return err
		}
		if opts.Print {
			checks = append(checks, CheckResult{Name: name, OK: true, Detail: okDetail})
		}
		return nil
	}

	// 1. Root check.
	exeForHint, _ := s.Executable()
	if exeForHint == "" {
		exeForHint = defaultLinuxBinary
	}
	rootHint := fmt.Sprintf("run it as root: sudo %s service install", exeForHint)
	isRoot := s.EUID() == int(s.RootUID)
	if !isRoot {
		if !opts.Print {
			return nil, nil, &Error{
				Kind: KindData,
				Hint: rootHint,
				Err:  errors.New("weistack service install must run as root"),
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

	// 2. systemd PID 1 and version >= 247.
	systemctlPath, sdVer, sdErr := checkSystemd(ctx, s)
	if err := addCheck("systemd", sdErr, fmt.Sprintf("systemd %d (%s)", sdVer, systemctlPath)); err != nil {
		return nil, nil, err
	}
	if systemctlPath == "" {
		systemctlPath = defaultSystemctlPath
	}

	// 3. Container check.
	if err := addCheck("container", s.CheckNotInContainer(ctx), "not running in a container"); err != nil {
		return nil, nil, err
	}

	// 4. Binary check.
	binaryPath, binarySHA, binErr := s.CheckBinary()
	if err := addCheck("binary", binErr, binaryPath); err != nil {
		return nil, nil, err
	}
	if binaryPath == "" {
		binaryPath = exeForHint
		if CheckWord(binaryPath) != nil {
			binaryPath = defaultLinuxBinary
		}
	}

	// 5. Inspect existing unit for managed/adoption/unmanaged before finalizing flags.
	var (
		adopting     bool
		keptFlags    []string
		forceBackups []string
		unitErr      error
		unitDetail   = "no existing unit"
	)
	unitData, readUnitErr := s.ReadFile(LinuxUnitPath)
	switch {
	case readUnitErr == nil:
		switch {
		case IsManagedUnit(unitData):
			unitDetail = "managed unit will be updated in place"
		case IsPublishedExample(unitData):
			adopting = true
			unitDetail = "published example unit will be adopted"
			if len(opts.ServerFlags) == 0 {
				extras, extErr := ExtractExampleExtras(unitData)
				if extErr != nil {
					unitErr = extErr
				} else {
					adoptedCfg, adoptedFlags, parseErr := ParseServerFlags(extras)
					if parseErr != nil {
						unitErr = parseErr
					} else {
						cfg = adoptedCfg
						normFlags = adoptedFlags
						keptFlags = append([]string(nil), adoptedFlags...)
					}
				}
			}
		default:
			if opts.Force {
				forceBackups = append(forceBackups, LinuxUnitPath)
				unitDetail = "unmanaged unit will be backed up and replaced (-force)"
			} else {
				unitErr = &Error{
					Kind: KindData,
					Err:  fmt.Errorf("existing unit %s was not written by weistack service install; pass -force to back it up and replace it", LinuxUnitPath),
				}
			}
		}
	case errors.Is(readUnitErr, os.ErrNotExist):
		// Fresh unit.
	default:
		unitErr = &Error{Kind: KindData, Err: fmt.Errorf("reading %s: %w", LinuxUnitPath, readUnitErr)}
	}
	if err := addCheck("unit", unitErr, unitDetail); err != nil {
		return nil, nil, err
	}

	// 6. Existing socket files check.
	socketPaths := []string{LinuxSocketPath}
	if cfg.LAN {
		socketPaths = append(socketPaths, LinuxLANSocketPath)
	}
	hasPage := cfg.Approvals != config.ApprovalsDeny
	if hasPage {
		socketPaths = append(socketPaths, LinuxApprovalsSocketPath)
	}
	var sockErr error
	for _, sp := range socketPaths {
		data, err := s.ReadFile(sp)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			sockErr = &Error{Kind: KindData, Err: fmt.Errorf("reading %s: %w", sp, err)}
			break
		}
		if !IsManagedUnit(data) {
			if opts.Force {
				forceBackups = append(forceBackups, sp)
			} else {
				sockErr = &Error{
					Kind: KindData,
					Err:  fmt.Errorf("existing socket %s was not written by weistack service install; pass -force to back it up and replace it", sp),
				}
				break
			}
		}
	}
	if err := addCheck("sockets", sockErr, "socket units ready"); err != nil {
		return nil, nil, err
	}

	// 7. Proof host domain availability check.
	bypass, bypassErr := compileBypassPatterns(cfg.ProxyBypass)
	var proofHost string
	var proofErr error
	if bypassErr != nil {
		proofErr = bypassErr
	} else {
		proofHost, proofErr = checkProofDomainAvailable(cfg.ProxyDomains, bypass)
	}
	if err := addCheck("proof-host", proofErr, proofHost); err != nil {
		return nil, nil, err
	}

	// 8. Existing service user check.
	existingUser, userExists, userErr := lookupServiceUser(ctx, s)
	userDetail := fmt.Sprintf("user %s will be created", LinuxUser)
	if userExists && existingUser != nil {
		userDetail = fmt.Sprintf("user %s (uid %d, gid %d) exists", existingUser.Name, existingUser.UID, existingUser.GID)
	}
	if err := addCheck("user", userErr, userDetail); err != nil {
		return nil, nil, err
	}

	// Check useradd tool if user does not exist yet.
	var useraddPath string
	if !userExists {
		var uaErr error
		useraddPath, uaErr = s.FindTool("useradd")
		if err := addCheck("useradd", uaErr, useraddPath); err != nil {
			return nil, nil, err
		}
		if useraddPath == "" {
			useraddPath = defaultUseraddPath
		}
	}

	// 9. Existing marker check.
	var (
		existingMarker    Marker
		hasExistingMarker bool
	)
	m, markerErr := s.ReadMarker(MarkerPath)
	switch {
	case markerErr == nil:
		existingMarker = m
		hasExistingMarker = true
		if err := addCheck("marker", nil, fmt.Sprintf("existing marker at %s", MarkerPath)); err != nil {
			return nil, nil, err
		}
	case errors.Is(markerErr, os.ErrNotExist):
		if err := addCheck("marker", nil, "no existing marker (fresh install)"); err != nil {
			return nil, nil, err
		}
	default:
		if err := addCheck("marker", markerErr, ""); err != nil {
			return nil, nil, err
		}
	}

	// Determine whether approvals are in use: root's witness exists, or the
	// service has a record that root does not know of, or a drop-in is there,
	// which would otherwise go on naming an older binary. Without any of them
	// nothing approvals-related is written or added to the printed plan.
	hasApprovalsWitness := false
	if _, lerr := s.Lstat(ApprovalsPath); lerr == nil {
		hasApprovalsWitness = true
	} else if !errors.Is(lerr, os.ErrNotExist) {
		if err := addCheck("approvals", &Error{Kind: KindData, Err: fmt.Errorf("inspecting %s: %w", ApprovalsPath, lerr)}, ""); err != nil {
			return nil, nil, err
		}
	}

	addApprovalsWitness := !hasApprovalsWitness && s.approvalsRecordIn(LinuxStateDir)
	writeDropIn := hasApprovalsWitness || addApprovalsWitness
	if !writeDropIn {
		switch _, lerr := s.Lstat(LinuxApprovalsDropIn); {
		case lerr == nil:
			writeDropIn = true
		case errors.Is(lerr, os.ErrNotExist), errors.Is(lerr, syscall.ENOTDIR), opts.Print:
			// A preview by another user may not be able to look.
		default:
			return nil, nil, &Error{Kind: KindData, Err: fmt.Errorf("inspecting %s: %w", LinuxApprovalsDropIn, lerr)}
		}
	}

	// Determine which sockets are being dropped (step 7a).
	var drop []plannedSocket
	if hasExistingMarker && !cfg.LAN &&
		(existingMarker.LAN || slices.Contains(existingMarker.Files, LinuxLANSocketPath)) {
		drop = append(drop, plannedSocket{unit: "weistack-lan.socket", path: LinuxLANSocketPath})
	}
	if hasExistingMarker && !hasPage && existingMarker.HasApprovalsSocket() {
		drop = append(drop, plannedSocket{unit: LinuxApprovalsSocket, path: LinuxApprovalsSocketPath})
	}

	// Build candidate marker and rendered files.
	now := s.Now().UTC().Truncate(time.Second)
	stamp := now.Format("20060102T150405Z")
	ipv6 := s.HasIPv6Loopback()

	managedFiles := []string{LinuxUnitPath, LinuxSocketPath}
	if cfg.LAN {
		managedFiles = append(managedFiles, LinuxLANSocketPath)
	}
	if hasPage {
		managedFiles = append(managedFiles, LinuxApprovalsSocketPath)
	}

	buildMarker := func(uid, gid uint32) Marker {
		mk := Marker{
			Format:       MarkerFormat,
			Version:      version.Version,
			Platform:     PlatformSystemd,
			User:         LinuxUser,
			UID:          uid,
			GID:          gid,
			StateDir:     LinuxStateDir,
			Binary:       binaryPath,
			BinarySHA256: binarySHA,
			Files:        managedFiles,
			Port:         cfg.Port,
			LAN:          cfg.LAN,
			LANPort:      cfg.LANPort,
			IPv6Loopback: ipv6,
			Region:       cfg.Region,
			ProxyDomains: cfg.ProxyDomains,
			ProxyBypass:  cfg.ProxyBypass,
			ServerFlags:  normFlags,
			Installed:    now,
			Updated:      now,
		}
		if hasExistingMarker {
			mk.Installed = existingMarker.Installed
			if mk.EqualContent(existingMarker) {
				mk.Updated = existingMarker.Updated
			}
		}
		return mk
	}

	var initUID, initGID uint32
	if userExists && existingUser != nil {
		initUID = existingUser.UID
		initGID = existingUser.GID
	}
	plannedMarker := buildMarker(initUID, initGID)

	socketBytes, err := RenderSystemdSocket(cfg.Port, ipv6)
	if err != nil {
		return nil, nil, err
	}
	var lanSocketBytes []byte
	if cfg.LAN {
		lanSocketBytes, err = RenderSystemdLANSocket(cfg.LANPort)
		if err != nil {
			return nil, nil, err
		}
	}
	var pageSocketBytes []byte
	if hasPage {
		pageSocketBytes, err = RenderSystemdApprovalsSocket(cfg.ApprovalsPort, ipv6)
		if err != nil {
			return nil, nil, err
		}
	}
	serviceBytes, err := RenderSystemdService(plannedMarker)
	if err != nil {
		return nil, nil, err
	}
	var dropInBytes []byte
	if writeDropIn {
		dropInBytes, err = RenderSystemdApprovalsDropIn(binaryPath)
		if err != nil {
			return nil, nil, err
		}
	}
	markerBytes, err := plannedMarker.Marshal()
	if err != nil {
		return nil, nil, err
	}

	// systemd starts no socket while its service runs, and an active socket
	// keeps the port it was started with. So the service and its sockets stop
	// first when a socket is new, changed or down.
	// The one of the page comes first: a client on another port can start
	// the service, and then it would be too late for it.
	var sockets []plannedSocket
	if hasPage {
		sockets = append(sockets, plannedSocket{LinuxApprovalsSocket, LinuxApprovalsSocketPath, pageSocketBytes})
	}
	sockets = append(sockets, plannedSocket{"weistack.socket", LinuxSocketPath, socketBytes})
	if cfg.LAN {
		sockets = append(sockets, plannedSocket{"weistack-lan.socket", LinuxLANSocketPath, lanSocketBytes})
	}
	stopFirst := hasExistingMarker && !adopting && socketsDiffer(ctx, s, systemctlPath, sockets)
	if stopFirst {
		if err := addCheck("ports", newPortsFree(ctx, s, systemctlPath, cfg, ipv6), "no other program has them"); err != nil {
			return nil, nil, err
		}
	}
	stopArgs := []string{"stop", "weistack.service"}
	for _, sock := range sockets {
		stopArgs = append(stopArgs, sock.unit)
	}

	// Build -print plan and return without mutating anything.
	if opts.Print {
		var planned []PlannedFile
		for _, sock := range sockets {
			planned = append(planned, PlannedFile{Path: sock.path, Owner: "root", Group: "root", Mode: "0644", Content: string(sock.content)})
		}
		planned = append(planned,
			PlannedFile{Path: LinuxUnitPath, Owner: "root", Group: "root", Mode: "0644", Content: string(serviceBytes)},
			PlannedFile{Path: MarkerPath, Owner: "root", Group: "root", Mode: "0644", Content: string(markerBytes)},
		)
		if addApprovalsWitness {
			planned = append(planned, PlannedFile{
				Path: ApprovalsPath, Owner: "root", Group: "root", Mode: "0644", Content: approvalsWitnessContent,
			})
		}
		if writeDropIn {
			planned = append(planned, PlannedFile{
				Path: LinuxApprovalsDropIn, Owner: "root", Group: "root", Mode: "0644", Content: string(dropInBytes),
			})
		}

		removeList := []string{}
		for _, sock := range drop {
			removeList = append(removeList, sock.path)
		}

		cmds := [][]string{}
		if !userExists {
			cmds = append(cmds, linuxUserCreateArgs(useraddPath))
		}
		if adopting {
			cmds = append(cmds, []string{systemctlPath, "stop", "weistack.service"})
		}
		for _, sock := range drop {
			cmds = append(cmds,
				[]string{systemctlPath, "disable", "--now", sock.unit},
				[]string{systemctlPath, "daemon-reload"},
			)
		}
		cmds = append(cmds, []string{systemctlPath, "daemon-reload"})
		if stopFirst {
			cmds = append(cmds, append([]string{systemctlPath}, stopArgs...))
		}
		for _, sock := range sockets {
			cmds = append(cmds, []string{systemctlPath, "enable", sock.unit}, []string{systemctlPath, "start", sock.unit})
		}
		cmds = append(cmds, []string{systemctlPath, "enable", "weistack.service"})
		if hasExistingMarker && !adopting && !stopFirst {
			cmds = append(cmds, []string{systemctlPath, "restart", "weistack.service"})
		} else {
			cmds = append(cmds, []string{systemctlPath, "start", "weistack.service"})
		}

		if checks == nil {
			checks = []CheckResult{}
		}
		return nil, &PrintPlan{
			Files:    planned,
			Remove:   removeList,
			Commands: cmds,
			Checks:   checks,
		}, nil
	}

	// Real install execution.
	// Step 2: Ensure service user exists.
	svcUser, err := ensureServiceUser(ctx, s)
	if err != nil {
		return nil, nil, err
	}

	// Rebuild marker with actual UID/GID.
	finalMarker := buildMarker(svcUser.UID, svcUser.GID)
	markerBytes, err = finalMarker.Marshal()
	if err != nil {
		return nil, nil, err
	}

	// Adoption: stop existing example service and back up unit.
	var adoptedBackup string
	if adopting {
		if err := runTool(ctx, s, systemctlPath, "stop", "weistack.service"); err != nil {
			return nil, nil, err
		}
		adoptedBackup = LinuxUnitPath + ".bak." + stamp
		if err := s.Rename(LinuxUnitPath, adoptedBackup); err != nil {
			return nil, nil, &Error{
				Kind: KindData,
				Err:  fmt.Errorf("backing up %s to %s: %w", LinuxUnitPath, adoptedBackup, err),
			}
		}
	}

	// Back up any unmanaged unit/socket files when -force is set.
	for _, p := range forceBackups {
		bak := p + ".bak." + stamp
		if err := s.Rename(p, bak); err != nil {
			return nil, nil, &Error{
				Kind: KindData,
				Err:  fmt.Errorf("backing up %s to %s: %w", p, bak, err),
			}
		}
	}

	// Step 7a: Drop the sockets that the flags no longer ask for.
	var removed []string
	for _, sock := range drop {
		if err := runTool(ctx, s, systemctlPath, "disable", "--now", sock.unit); err != nil {
			return nil, nil, err
		}
		if err := s.Remove(sock.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, nil, &Error{
				Kind: KindData,
				Err:  fmt.Errorf("removing %s: %w", sock.path, err),
			}
		}
		removed = append(removed, sock.path)
		if err := runTool(ctx, s, systemctlPath, "daemon-reload"); err != nil {
			return nil, nil, err
		}
	}

	rootUID := int(s.RootUID)
	rootGID := 0
	if s.RootUID != 0 {
		rootGID = rootUID
	}

	// Ensure unit and marker directories exist with root ownership.
	if err := ensureRootDir(s, systemdUnitDir, rootUID, rootGID); err != nil {
		return nil, nil, err
	}
	if err := ensureRootDir(s, path.Dir(MarkerPath), rootUID, rootGID); err != nil {
		return nil, nil, err
	}

	// Steps 3, 4, 6: Write sockets, service unit, and marker (marker before start).
	var fileChanges []FileChange
	writeFile := func(p string, data []byte) error {
		change, err := writeManagedFile(s, p, data, rootUID, rootGID)
		if err != nil {
			return err
		}
		fileChanges = append(fileChanges, FileChange{Path: p, Change: change})
		return nil
	}

	for _, sock := range sockets {
		if err := writeFile(sock.path, sock.content); err != nil {
			return nil, nil, err
		}
	}
	if err := writeFile(LinuxUnitPath, serviceBytes); err != nil {
		return nil, nil, err
	}
	if err := writeFile(MarkerPath, markerBytes); err != nil {
		return nil, nil, err
	}
	if addApprovalsWitness {
		if err := writeFile(ApprovalsPath, []byte(approvalsWitnessContent)); err != nil {
			return nil, nil, err
		}
	}
	if writeDropIn {
		if _, err := ensureDropInDir(s, rootUID, rootGID); err != nil {
			return nil, nil, err
		}
		if err := writeFile(LinuxApprovalsDropIn, dropInBytes); err != nil {
			return nil, nil, err
		}
	}

	// Step 7: Reload, enable, and start/restart. Marker is kept if any step fails.
	if err := runTool(ctx, s, systemctlPath, "daemon-reload"); err != nil {
		return nil, nil, err
	}
	if stopFirst {
		if err := runTool(ctx, s, append([]string{systemctlPath}, stopArgs...)...); err != nil {
			return nil, nil, err
		}
	}
	// Without the port of the approval page the rest still works, so the
	// service starts before that is reported.
	var pageErr, socketErr error
	for _, sock := range sockets {
		err := startSocket(ctx, s, systemctlPath, sock.unit)
		switch {
		case err == nil:
		case sock.path == LinuxApprovalsSocketPath:
			pageErr = &Error{
				Kind: KindData,
				Err:  fmt.Errorf("the service runs, but without its approval page, so no passkey can approve: is port %d in use? Free it, or give another port with -approvals-port, and install again: %w", cfg.ApprovalsPort, err),
			}
		default: // the others start, so that nobody else takes their ports
			socketErr = cmp.Or(socketErr, err)
		}
	}
	if socketErr != nil {
		return nil, nil, socketErr
	}
	if err := runTool(ctx, s, systemctlPath, "enable", "weistack.service"); err != nil {
		return nil, nil, err
	}
	if hasExistingMarker && !adopting && !stopFirst {
		if err := runTool(ctx, s, systemctlPath, "restart", "weistack.service"); err != nil {
			return nil, nil, err
		}
	} else {
		if err := runTool(ctx, s, systemctlPath, "start", "weistack.service"); err != nil {
			return nil, nil, err
		}
	}

	// Steps 8 & 9: Proof and report.
	res, err := proveAndCollectResult(ctx, s, finalMarker, cfg, fileChanges, adoptedBackup, removed, keptFlags)
	if err := cmp.Or(err, pageErr); err != nil {
		return nil, nil, err
	}
	return res, nil, nil
}
