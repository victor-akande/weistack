package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/hostpattern"
	"github.com/victor-akande/weistack/internal/server"
)

const (
	installProofTimeout                    = 60 * time.Second
	launchdBootoutTimeout                  = 10 * time.Second
	launchdBootoutPollInterval             = 100 * time.Millisecond
	defaultDarwinBinary                    = "/usr/local/libexec/weistack/weistack"
	darwinJobTarget                        = "system/" + DarwinLabel
	darwinLogPath                          = DarwinLogDir + "/weistack.log"
	darwinLogHint                          = "check " + darwinLogPath + " for details"
	managedDirMode             fs.FileMode = 0o755
	managedFileMode            fs.FileMode = 0o644
)

type serviceUser struct {
	Name string
	UID  uint32
	GID  uint32
}

// InstallOptions controls service installation and upgrade.
type InstallOptions struct {
	Force       bool
	Print       bool
	ServerFlags []string
}

// FileChange records how install affected a managed file.
type FileChange struct {
	Path   string `json:"path"`
	Change string `json:"change"`
}

// ListenSummary describes where the installed service listens.
type ListenSummary struct {
	Loopback []string `json:"loopback"`
	LAN      string   `json:"lan,omitempty"`
	// Approvals is the address of the approval page.
	Approvals string `json:"approvals,omitempty"`
}

// InstallResult is the structured result of a completed install.
type InstallResult struct {
	Platform       string        `json:"platform"`
	User           string        `json:"user"`
	UID            uint32        `json:"uid"`
	GID            uint32        `json:"gid"`
	StateDir       string        `json:"state_dir"`
	Binary         string        `json:"binary"`
	BinarySHA256   string        `json:"binary_sha256"`
	Files          []FileChange  `json:"files"`
	Listen         ListenSummary `json:"listen"`
	ProxyCASHA256  string        `json:"proxy_ca_sha256"`
	LANCASHA256    string        `json:"lan_ca_sha256,omitempty"`
	LANCAIsProxyCA *bool         `json:"lan_ca_is_proxy_ca,omitempty"`
	Adopted        string        `json:"adopted"`
	Removed        []string      `json:"removed,omitempty"`
	KeptFlags      []string      `json:"-"`
}

// PlannedFile describes a file that -print would write.
type PlannedFile struct {
	Path    string `json:"path"`
	Owner   string `json:"owner"`
	Group   string `json:"group"`
	Mode    string `json:"mode"`
	Content string `json:"content"`
}

// CheckResult describes a preflight check evaluated during -print.
type CheckResult struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// PrintPlan is the dry-run output returned by Install and Uninstall when Print
// is set.
type PrintPlan struct {
	Files    []PlannedFile `json:"files"`
	Remove   []string      `json:"remove"`
	Commands [][]string    `json:"commands"`
	Checks   []CheckResult `json:"checks"`
}

// Install validates server flags and installs or upgrades the WeiStack system
// service for the current platform. When opts.Print is true it makes no
// changes and returns a PrintPlan.
func Install(ctx context.Context, s *System, opts InstallOptions) (*InstallResult, *PrintPlan, error) {
	if s == nil {
		s = RealSystem()
	}
	cfg, normFlags, err := ParseServerFlags(opts.ServerFlags)
	if err != nil {
		return nil, nil, err
	}
	return installPlatform(ctx, s, opts, cfg, normFlags)
}

func compileBypassPatterns(patterns []string) ([]*hostpattern.Pattern, error) {
	out := make([]*hostpattern.Pattern, 0, len(patterns))
	for _, p := range patterns {
		c, err := hostpattern.Compile(p)
		if err != nil {
			return nil, &Error{
				Kind: KindUsage,
				Err:  fmt.Errorf("compiling proxy bypass pattern %q: %w", p, err),
			}
		}
		out = append(out, c)
	}
	return out, nil
}

func checkProofDomainAvailable(domains []string, bypass []*hostpattern.Pattern) (string, error) {
	for _, d := range domains {
		d = strings.Trim(strings.TrimSpace(d), ".")
		if d == "" {
			continue
		}
		host := "weistack." + d
		if server.Intercepts(domains, bypass, host) {
			return host, nil
		}
	}
	return "", &Error{
		Kind: KindData,
		Err:  errors.New("no domain the proxy intercepts is left to prove the server's identity (-proxy-domains, -proxy-bypass)"),
	}
}

func ensureRootDir(s *System, dir string, uid, gid int) error {
	cleanDir := path.Clean(dir)
	if cleanDir == "" || !strings.HasPrefix(cleanDir, "/") {
		return &Error{Kind: KindData, Err: fmt.Errorf("directory path %q must be absolute", dir)}
	}

	meta, err := s.Lstat(cleanDir)
	switch {
	case err == nil:
		if meta.Mode&fs.ModeSymlink != 0 {
			return &Error{Kind: KindData, Err: fmt.Errorf("%s is a symlink; refusing to use it as a managed directory", cleanDir)}
		}
		if !meta.Mode.IsDir() {
			return &Error{Kind: KindData, Err: fmt.Errorf("%s is not a directory", cleanDir)}
		}
		if _, err := s.CheckRootOwnedChain(cleanDir); err != nil {
			return err
		}
	case errors.Is(err, os.ErrNotExist):
		ancestor := path.Dir(cleanDir)
		for {
			_, aErr := s.Lstat(ancestor)
			if aErr == nil {
				break
			}
			if !errors.Is(aErr, os.ErrNotExist) {
				return &Error{Kind: KindData, Err: fmt.Errorf("inspecting %s: %w", ancestor, aErr)}
			}
			parent := path.Dir(ancestor)
			if parent == ancestor {
				return &Error{Kind: KindData, Err: fmt.Errorf("inspecting %s: %w", ancestor, aErr)}
			}
			ancestor = parent
		}
		if _, err := s.CheckRootOwnedChain(ancestor); err != nil {
			return err
		}
		if err := s.MkdirAll(cleanDir, managedDirMode); err != nil {
			return &Error{Kind: KindData, Err: fmt.Errorf("creating directory %s: %w", cleanDir, err)}
		}
		meta, err = s.Lstat(cleanDir)
		if err != nil {
			return &Error{Kind: KindData, Err: fmt.Errorf("inspecting %s: %w", cleanDir, err)}
		}
		if meta.Mode&fs.ModeSymlink != 0 {
			return &Error{Kind: KindData, Err: fmt.Errorf("%s is a symlink; refusing to use it as a managed directory", cleanDir)}
		}
		if !meta.Mode.IsDir() {
			return &Error{Kind: KindData, Err: fmt.Errorf("%s is not a directory", cleanDir)}
		}
		if _, err := s.CheckRootOwnedChain(cleanDir); err != nil {
			return err
		}
	default:
		return &Error{Kind: KindData, Err: fmt.Errorf("inspecting %s: %w", cleanDir, err)}
	}

	if err := s.Chown(cleanDir, uid, gid); err != nil {
		return &Error{Kind: KindData, Err: fmt.Errorf("setting owner on %s: %w", cleanDir, err)}
	}
	if err := s.Chmod(cleanDir, managedDirMode); err != nil {
		return &Error{Kind: KindData, Err: fmt.Errorf("setting mode on %s: %w", cleanDir, err)}
	}
	return nil
}

func writeManagedFile(s *System, filePath string, content []byte, uid, gid int) (string, error) {
	cleanPath := path.Clean(filePath)
	if cleanPath == "" || !strings.HasPrefix(cleanPath, "/") {
		return "", &Error{Kind: KindData, Err: fmt.Errorf("file path %q must be absolute", filePath)}
	}

	dir := path.Dir(cleanPath)
	base := path.Base(cleanPath)
	dirMeta, err := s.Lstat(dir)
	if err != nil {
		return "", &Error{Kind: KindData, Err: fmt.Errorf("inspecting directory %s: %w", dir, err)}
	}
	if dirMeta.Mode&fs.ModeSymlink != 0 {
		return "", &Error{Kind: KindData, Err: fmt.Errorf("%s is a symlink; refusing to write %s", dir, cleanPath)}
	}
	if !dirMeta.Mode.IsDir() {
		return "", &Error{Kind: KindData, Err: fmt.Errorf("%s is not a directory", dir)}
	}
	resolvedDir, err := s.CheckRootOwnedChain(dir)
	if err != nil {
		return "", err
	}

	target := path.Join(resolvedDir, base)
	meta, err := s.Lstat(target)
	existed := false
	switch {
	case err == nil:
		if meta.Mode&fs.ModeSymlink != 0 {
			return "", &Error{Kind: KindData, Err: fmt.Errorf("%s is a symlink; refusing to overwrite", cleanPath)}
		}
		if !meta.Mode.IsRegular() {
			return "", &Error{Kind: KindData, Err: fmt.Errorf("%s is not a regular file", cleanPath)}
		}
		existed = true
		existing, readErr := s.ReadFile(target)
		if readErr != nil {
			return "", &Error{Kind: KindData, Err: fmt.Errorf("reading %s: %w", cleanPath, readErr)}
		}
		if bytes.Equal(existing, content) &&
			meta.UID == s.RootUID &&
			(s.RootUID != 0 || meta.GID == uint32(gid)) && //nolint:gosec // root GID is 0
			meta.Mode.Perm() == managedFileMode {
			return "unchanged", nil
		}
	case errors.Is(err, os.ErrNotExist):
		// Fresh file.
	default:
		return "", &Error{Kind: KindData, Err: fmt.Errorf("inspecting %s: %w", cleanPath, err)}
	}

	if s.WriteExclusiveFile == nil {
		return "", &Error{Kind: KindInternal, Err: errors.New("WriteExclusiveFile is not configured")}
	}
	var tmpPath string
	var writeErr error
	for range 8 {
		var rnd [8]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return "", &Error{Kind: KindInternal, Err: fmt.Errorf("generating temporary filename for %s: %w", cleanPath, err)}
		}
		tmpPath = path.Join(resolvedDir, "."+base+".tmp."+hex.EncodeToString(rnd[:]))
		writeErr = s.WriteExclusiveFile(tmpPath, content, managedFileMode, uid, gid)
		if writeErr == nil {
			break
		}
		if !errors.Is(writeErr, os.ErrExist) {
			return "", &Error{Kind: KindData, Err: fmt.Errorf("writing %s: %w", cleanPath, writeErr)}
		}
	}
	if writeErr != nil {
		return "", &Error{Kind: KindData, Err: fmt.Errorf("writing %s: %w", cleanPath, writeErr)}
	}

	if err := s.Rename(tmpPath, target); err != nil {
		_ = s.Remove(tmpPath)
		return "", &Error{Kind: KindData, Err: fmt.Errorf("installing %s: %w", cleanPath, err)}
	}
	if existed {
		return "updated", nil
	}
	return "created", nil
}

func runTool(ctx context.Context, s *System, cmd ...string) error {
	if len(cmd) == 0 {
		return &Error{Kind: KindInternal, Err: errors.New("empty command")}
	}
	_, stderr, err := s.Run(ctx, cmd[0], cmd[1:]...)
	if err != nil {
		return toolError(cmd, stderr, err)
	}
	return nil
}

func toolError(cmd []string, stderr []byte, err error) error {
	if msg := strings.TrimSpace(string(stderr)); msg != "" {
		err = fmt.Errorf("%s: %w", msg, err)
	}
	return &Error{
		Kind: KindData,
		Err:  fmt.Errorf("%s failed: %w", strings.Join(cmd, " "), err),
	}
}

// applyLaunchdInstall writes the launchd plist and marker, synchronizes the
// launchd job idempotently, and proves the service. It lives in install.go so
// fake-System tests exercise the launchd idempotence and bootout-wait logic on
// non-macOS hosts as well as macOS.
func applyLaunchdInstall(
	ctx context.Context,
	s *System,
	launchctlPath string,
	cfg config.Config,
	existingMarker Marker,
	hasExistingMarker bool,
	finalMarker Marker,
	plistBytes []byte,
	markerBytes []byte,
	rootUID, rootGID int,
) (*InstallResult, error) {
	var fileChanges []FileChange
	plistChange, err := writeManagedFile(s, DarwinPlistPath, plistBytes, rootUID, rootGID)
	if err != nil {
		return nil, err
	}
	fileChanges = append(fileChanges, FileChange{Path: DarwinPlistPath, Change: plistChange})

	markerChange, err := writeManagedFile(s, MarkerPath, markerBytes, rootUID, rootGID)
	if err != nil {
		return nil, err
	}
	fileChanges = append(fileChanges, FileChange{Path: MarkerPath, Change: markerChange})

	// A record that root does not know of gets root's witness.
	if !s.HasApprovalsWitness() && s.approvalsRecordIn(finalMarker.StateDir) {
		change, err := writeManagedFile(s, ApprovalsPath, []byte(approvalsWitnessContent), rootUID, rootGID)
		if err != nil {
			return nil, err
		}
		fileChanges = append(fileChanges, FileChange{Path: ApprovalsPath, Change: change})
	}

	_, _, printErr := s.Run(ctx, launchctlPath, "print", darwinJobTarget)
	loaded := printErr == nil

	binaryUnchanged := hasExistingMarker &&
		existingMarker.Binary == finalMarker.Binary &&
		existingMarker.BinarySHA256 == finalMarker.BinarySHA256
	unchanged := plistChange == "unchanged" && binaryUnchanged

	if !loaded || !unchanged {
		if loaded {
			_, _, _ = s.Run(ctx, launchctlPath, "bootout", darwinJobTarget)
			if err := waitForLaunchdUnload(ctx, s, launchctlPath); err != nil {
				return nil, err
			}
		}
		if err := runTool(ctx, s, launchctlPath, "enable", darwinJobTarget); err != nil {
			return nil, err
		}
		if err := runLaunchdBootstrap(ctx, s, launchctlPath); err != nil {
			return nil, err
		}
	}

	return proveAndCollectResult(ctx, s, finalMarker, cfg, fileChanges, "", nil, nil)
}

func waitForLaunchdUnload(ctx context.Context, s *System, launchctlPath string) error {
	waitCtx, cancel := context.WithTimeout(ctx, launchdBootoutTimeout)
	defer cancel()

	for {
		_, _, err := s.Run(waitCtx, launchctlPath, "print", darwinJobTarget)
		if err != nil {
			if waitCtx.Err() != nil {
				return &Error{
					Kind: KindInternal,
					Hint: darwinLogHint,
					Err:  fmt.Errorf("timed out waiting for %s to unload after %s bootout %s: %w", darwinJobTarget, launchctlPath, darwinJobTarget, waitCtx.Err()),
				}
			}
			return nil
		}
		if waitCtx.Err() != nil {
			return &Error{
				Kind: KindInternal,
				Hint: darwinLogHint,
				Err:  fmt.Errorf("timed out waiting for %s to unload after %s bootout %s: %w", darwinJobTarget, launchctlPath, darwinJobTarget, waitCtx.Err()),
			}
		}
		timer := time.NewTimer(launchdBootoutPollInterval)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			return &Error{
				Kind: KindInternal,
				Hint: darwinLogHint,
				Err:  fmt.Errorf("timed out waiting for %s to unload after %s bootout %s: %w", darwinJobTarget, launchctlPath, darwinJobTarget, waitCtx.Err()),
			}
		case <-timer.C:
		}
	}
}

func runLaunchdBootstrap(ctx context.Context, s *System, launchctlPath string) error {
	cmd := []string{launchctlPath, "bootstrap", "system", DarwinPlistPath}
	_, stderr, err := s.Run(ctx, cmd[0], cmd[1:]...)
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if msg != "" {
			return &Error{
				Kind: KindInternal,
				Hint: darwinLogHint,
				Err:  fmt.Errorf("%s failed: %s: %w", strings.Join(cmd, " "), msg, err),
			}
		}
		return &Error{
			Kind: KindInternal,
			Hint: darwinLogHint,
			Err:  fmt.Errorf("%s failed: %w", strings.Join(cmd, " "), err),
		}
	}
	return nil
}

func proveAndCollectResult(
	ctx context.Context,
	s *System,
	m Marker,
	cfg config.Config,
	files []FileChange,
	adopted string,
	removed []string,
	keptFlags []string,
) (*InstallResult, error) {
	bypass, err := compileBypassPatterns(cfg.ProxyBypass)
	if err != nil {
		return nil, err
	}

	caPath := path.Join(m.StateDir, "tls", "ca.pem")
	readCA := func() ([]byte, error) {
		return s.ReadServiceFileFn(caPath, m.UID)
	}

	proofCtx, cancel := context.WithTimeout(ctx, installProofTimeout)
	defer cancel()

	loopback := []string{fmt.Sprintf("127.0.0.1:%d", m.Port)}
	if m.IPv6Loopback {
		loopback = append(loopback, fmt.Sprintf("[::1]:%d", m.Port))
	}
	for _, addr := range loopback {
		target := Target{
			Addr:    addr,
			Domains: m.ProxyDomains,
			Bypass:  bypass,
		}
		if _, err := s.ProveFn(proofCtx, target, readCA); err != nil {
			return nil, err
		}
	}

	caPEM, err := s.ReadServiceFileFn(caPath, m.UID)
	if err != nil {
		return nil, err
	}
	proxyFP, err := CertFingerprint(caPEM)
	if err != nil {
		return nil, err
	}

	if files == nil {
		files = []FileChange{}
	}
	res := &InstallResult{
		Platform:      m.Platform,
		User:          m.User,
		UID:           m.UID,
		GID:           m.GID,
		StateDir:      m.StateDir,
		Binary:        m.Binary,
		BinarySHA256:  m.BinarySHA256,
		Files:         files,
		Listen:        ListenSummary{Loopback: loopback},
		ProxyCASHA256: proxyFP,
		Adopted:       adopted,
		Removed:       removed,
		KeptFlags:     keptFlags,
	}

	if cfg.Approvals != config.ApprovalsDeny {
		res.Listen.Approvals = fmt.Sprintf("localhost:%d", cfg.ApprovalsPort)
	}

	if m.LAN {
		res.Listen.LAN = fmt.Sprintf(":%d", m.LANPort)
		lanCAPath := path.Join(m.StateDir, "tls", "lan-ca.pem")
		lanCAPEM, err := s.ReadServiceFileFn(lanCAPath, m.UID)
		switch {
		case errors.Is(err, os.ErrNotExist):
			isProxy := true
			res.LANCAIsProxyCA = &isProxy
			res.LANCASHA256 = proxyFP
		case err != nil:
			return nil, err
		default:
			lanFP, err := CertFingerprint(lanCAPEM)
			if err != nil {
				return nil, err
			}
			isProxy := false
			res.LANCAIsProxyCA = &isProxy
			res.LANCASHA256 = lanFP
		}
	}

	return res, nil
}

// FormatInstallText formats an InstallResult for human-readable stdout.
func FormatInstallText(r *InstallResult) string {
	var b strings.Builder
	for _, f := range r.Files {
		fmt.Fprintf(&b, "%s: %s\n", f.Path, f.Change)
	}
	for _, p := range r.Removed {
		fmt.Fprintf(&b, "%s: removed\n", p)
	}
	if r.Adopted != "" {
		fmt.Fprintf(&b, "adopted example unit, backup at %s\n", r.Adopted)
	}
	if len(r.KeptFlags) > 0 {
		fmt.Fprintf(&b, "kept the example's flags: %s\n", strings.Join(r.KeptFlags, " "))
	}
	if len(r.Listen.Loopback) > 0 {
		fmt.Fprintf(&b, "listening on %s\n", strings.Join(r.Listen.Loopback, " and "))
	}
	if r.Listen.Approvals != "" {
		fmt.Fprintf(&b, "approval page: %s\n", r.Listen.Approvals)
	}
	if r.Listen.LAN != "" {
		fmt.Fprintf(&b, "lan: port %s\n", strings.TrimPrefix(r.Listen.LAN, ":"))
	}
	fmt.Fprintf(&b, "proxy CA SHA-256: %s\n", r.ProxyCASHA256)
	if r.LANCAIsProxyCA != nil {
		if *r.LANCAIsProxyCA {
			fmt.Fprintf(&b, "LAN: the proxy CA (made before v0.7); run sudo %s ca rotate -service\n", r.Binary)
		} else {
			fmt.Fprintf(&b, "LAN CA SHA-256: %s\n", r.LANCASHA256)
		}
	}
	fmt.Fprintf(&b, "operator commands: sudo %s credentials -service, sudo %s ca -service, sudo %s agent create NAME -service\n", r.Binary, r.Binary, r.Binary)
	return b.String()
}

// FormatPrintText formats a PrintPlan (from install -print or uninstall -print)
// for human-readable stdout.
func FormatPrintText(p *PrintPlan) string {
	var b strings.Builder
	if len(p.Checks) > 0 {
		b.WriteString("checks:\n")
		for _, c := range p.Checks {
			status := "FAIL"
			if c.OK {
				status = "ok"
			}
			fmt.Fprintf(&b, "  [%s] %s: %s\n", status, c.Name, c.Detail)
		}
	}
	if len(p.Files) > 0 {
		b.WriteString("files:\n")
		for _, f := range p.Files {
			fmt.Fprintf(&b, "--- %s (%s:%s %s) ---\n", f.Path, f.Owner, f.Group, f.Mode)
			b.WriteString(f.Content)
			if !strings.HasSuffix(f.Content, "\n") {
				b.WriteByte('\n')
			}
		}
	}
	if len(p.Remove) > 0 {
		b.WriteString("remove:\n")
		for _, r := range p.Remove {
			fmt.Fprintf(&b, "  %s\n", r)
		}
	}
	if len(p.Commands) > 0 {
		b.WriteString("commands:\n")
		for _, cmd := range p.Commands {
			fmt.Fprintf(&b, "  %s\n", formatCommand(cmd))
		}
	}
	return b.String()
}

func formatCommand(args []string) string {
	parts := make([]string, len(args))
	for i, a := range args {
		if strings.ContainsAny(a, " \t") {
			parts[i] = fmt.Sprintf("%q", a)
		} else {
			parts[i] = a
		}
	}
	return strings.Join(parts, " ")
}
