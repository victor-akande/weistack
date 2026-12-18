//go:build darwin

package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"time"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/version"
)

const (
	defaultLaunchctlPath = "/bin/launchctl"
	defaultDSCLPath      = "/usr/bin/dscl"
	defaultDarwinBinary  = "/usr/local/libexec/weistack/weistack"
)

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
		exeForHint = defaultDarwinBinary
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

	// 2. Tools check (launchctl, dscl).
	launchctlPath, lcErr := s.FindTool("launchctl")
	if err := addCheck("launchctl", lcErr, launchctlPath); err != nil {
		return nil, nil, err
	}
	if launchctlPath == "" {
		launchctlPath = defaultLaunchctlPath
	}

	dsclPath, dsclErr := s.FindTool("dscl")
	if err := addCheck("dscl", dsclErr, dsclPath); err != nil {
		return nil, nil, err
	}
	if dsclPath == "" {
		dsclPath = defaultDSCLPath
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
			binaryPath = defaultDarwinBinary
		}
	}

	// 5. Proof host domain availability check.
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

	// 6. Existing user check.
	existingUser, userExists, userErr := lookupServiceUser(ctx, s)
	userDetail := fmt.Sprintf("user %s will be created", DarwinUser)
	if userExists && existingUser != nil {
		userDetail = fmt.Sprintf("user %s (uid %d, gid %d) exists", existingUser.Name, existingUser.UID, existingUser.GID)
	}
	if err := addCheck("user", userErr, userDetail); err != nil {
		return nil, nil, err
	}

	// 7. Existing marker check.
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

	// 8. Existing plist check.
	var (
		plistExisted bool
		backupPlist  bool
		plistErr     error
		plistDetail  = "no existing plist"
	)
	plistData, readPlistErr := s.ReadFile(DarwinPlistPath)
	switch {
	case readPlistErr == nil:
		plistExisted = true
		switch {
		case IsManagedPlist(plistData):
			plistDetail = "managed plist will be updated in place"
		case opts.Force:
			backupPlist = true
			plistDetail = "unmanaged plist will be backed up and replaced (-force)"
		default:
			plistErr = &Error{
				Kind: KindData,
				Err:  fmt.Errorf("existing plist %s was not written by weistack service install; pass -force to back it up and replace it", DarwinPlistPath),
			}
		}
	case errors.Is(readPlistErr, os.ErrNotExist):
		// Fresh plist.
	default:
		plistErr = &Error{Kind: KindData, Err: fmt.Errorf("reading %s: %w", DarwinPlistPath, readPlistErr)}
	}
	if err := addCheck("plist", plistErr, plistDetail); err != nil {
		return nil, nil, err
	}

	// Build candidate marker and rendered files.
	now := s.Now().UTC().Truncate(time.Second)
	stamp := now.Format("20060102T150405Z")
	ipv6 := s.HasIPv6Loopback()

	buildMarker := func(uid, gid uint32) Marker {
		mk := Marker{
			Format:       MarkerFormat,
			Version:      version.Version,
			Platform:     PlatformLaunchd,
			User:         DarwinUser,
			UID:          uid,
			GID:          gid,
			StateDir:     DarwinStateDir,
			LogDir:       DarwinLogDir,
			Binary:       binaryPath,
			BinarySHA256: binarySHA,
			Files:        []string{DarwinPlistPath},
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

	plistBytes, err := RenderLaunchdPlist(plannedMarker)
	if err != nil {
		return nil, nil, err
	}
	markerBytes, err := plannedMarker.Marshal()
	if err != nil {
		return nil, nil, err
	}

	jobTarget := "system/" + DarwinLabel

	if opts.Print {
		planned := []PlannedFile{
			{Path: DarwinPlistPath, Owner: "root", Group: "wheel", Mode: "0644", Content: string(plistBytes)},
			{Path: MarkerPath, Owner: "root", Group: "wheel", Mode: "0644", Content: string(markerBytes)},
		}
		cmds := [][]string{}
		if !userExists {
			plannedID := darwinMinUID
			if dsclErr == nil {
				if freeID, err := pickFreeDarwinID(ctx, s, dsclPath); err == nil {
					plannedID = freeID
				}
			}
			cmds = append(cmds, darwinUserCreateCommands(dsclPath, plannedID)...)
		}
		if hasExistingMarker || plistExisted {
			cmds = append(cmds, []string{launchctlPath, "bootout", jobTarget})
		}
		cmds = append(cmds,
			[]string{launchctlPath, "enable", jobTarget},
			[]string{launchctlPath, "bootstrap", "system", DarwinPlistPath},
		)
		if checks == nil {
			checks = []CheckResult{}
		}
		return nil, &PrintPlan{
			Files:    planned,
			Remove:   []string{},
			Commands: cmds,
			Checks:   checks,
		}, nil
	}

	// Real install execution.
	svcUser, err := ensureServiceUser(ctx, s)
	if err != nil {
		return nil, nil, err
	}

	finalMarker := buildMarker(svcUser.UID, svcUser.GID)
	markerBytes, err = finalMarker.Marshal()
	if err != nil {
		return nil, nil, err
	}

	if backupPlist {
		bak := DarwinPlistPath + ".bak." + stamp
		if err := s.Rename(DarwinPlistPath, bak); err != nil {
			return nil, nil, &Error{
				Kind: KindData,
				Err:  fmt.Errorf("backing up %s to %s: %w", DarwinPlistPath, bak, err),
			}
		}
	}

	// Create state and log directories owned by _weistack, mode 0700.
	for _, dir := range []string{DarwinStateDir, DarwinLogDir} {
		if err := s.MkdirAll(dir, 0o700); err != nil {
			return nil, nil, &Error{Kind: KindData, Err: fmt.Errorf("creating %s: %w", dir, err)}
		}
		if err := s.Chown(dir, int(svcUser.UID), int(svcUser.GID)); err != nil {
			return nil, nil, &Error{Kind: KindData, Err: fmt.Errorf("setting owner on %s: %w", dir, err)}
		}
		if err := s.Chmod(dir, 0o700); err != nil {
			return nil, nil, &Error{Kind: KindData, Err: fmt.Errorf("setting mode on %s: %w", dir, err)}
		}
	}

	rootUID := int(s.RootUID)
	rootGID := 0
	if s.RootUID != 0 {
		rootGID = rootUID
	}

	if err := ensureRootDir(s, path.Dir(DarwinPlistPath), 0o755, rootUID, rootGID); err != nil {
		return nil, nil, err
	}
	if err := ensureRootDir(s, path.Dir(MarkerPath), 0o755, rootUID, rootGID); err != nil {
		return nil, nil, err
	}

	var fileChanges []FileChange
	plistChange, err := writeManagedFile(s, DarwinPlistPath, plistBytes, 0o644, rootUID, rootGID)
	if err != nil {
		return nil, nil, err
	}
	fileChanges = append(fileChanges, FileChange{Path: DarwinPlistPath, Change: plistChange})

	markerChange, err := writeManagedFile(s, MarkerPath, markerBytes, 0o644, rootUID, rootGID)
	if err != nil {
		return nil, nil, err
	}
	fileChanges = append(fileChanges, FileChange{Path: MarkerPath, Change: markerChange})

	// On upgrade, bootout first; ignore error when the job is not loaded.
	if hasExistingMarker || plistExisted {
		_, _, _ = s.Run(ctx, launchctlPath, "bootout", jobTarget)
	}
	if err := runTool(ctx, s, launchctlPath, "enable", jobTarget); err != nil {
		return nil, nil, err
	}
	if err := runTool(ctx, s, launchctlPath, "bootstrap", "system", DarwinPlistPath); err != nil {
		return nil, nil, err
	}

	res, err := proveAndCollectResult(ctx, s, finalMarker, cfg, fileChanges, "", nil, nil)
	if err != nil {
		return nil, nil, err
	}
	return res, nil, nil
}
