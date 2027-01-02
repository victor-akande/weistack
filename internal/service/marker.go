package service

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"sort"
	"time"

	"github.com/victor-akande/weistack/internal/core/authority"
)

const (
	// MarkerFormat is the only supported service.json schema version.
	MarkerFormat = 1
	// MarkerPath is the canonical path to the service marker file.
	MarkerPath = "/etc/weistack/service.json"
	// MarkerDir is the directory containing the service marker file.
	MarkerDir = "/etc/weistack"
	// ApprovalsPath is root's witness recording that approvals are in use
	// for the installed service. The service user cannot remove it.
	ApprovalsPath = MarkerDir + "/approvals.json"

	// PlatformSystemd identifies a Linux systemd service install.
	PlatformSystemd = "systemd"
	// PlatformLaunchd identifies a macOS launchd service install.
	PlatformLaunchd = "launchd"

	// LinuxUnitPath is the systemd service unit path.
	LinuxUnitPath = "/etc/systemd/system/weistack.service"
	// LinuxApprovalsDropIn is the systemd drop-in that prevents older
	// versions without approval support from starting silently.
	LinuxApprovalsDropIn = "/etc/systemd/system/weistack.service.d/approvals.conf"
	// LinuxSocketPath is the systemd loopback socket unit path.
	LinuxSocketPath = "/etc/systemd/system/weistack.socket"
	// LinuxLANSocketPath is the systemd LAN socket unit path.
	LinuxLANSocketPath = "/etc/systemd/system/weistack-lan.socket"
	// LinuxApprovalsSocket is the systemd socket unit of the approval page.
	LinuxApprovalsSocket = "weistack-approvals.socket"
	// LinuxApprovalsSocketPath is where that unit is.
	LinuxApprovalsSocketPath = "/etc/systemd/system/" + LinuxApprovalsSocket
	// LinuxStateDir is the Linux service state directory.
	LinuxStateDir = "/var/lib/weistack"
	// LinuxUser is the Linux service user and group name.
	LinuxUser = "weistack"

	// DarwinLabel is the launchd job label.
	DarwinLabel = "com.weistack.weistack"
	// DarwinPlistPath is the launchd daemon plist path.
	DarwinPlistPath = "/Library/LaunchDaemons/com.weistack.weistack.plist"
	// DarwinStateDir is the macOS service state directory.
	DarwinStateDir = "/Library/Application Support/WeiStack"
	// DarwinLogDir is the macOS service log directory.
	DarwinLogDir = "/Library/Logs/WeiStack"
	// DarwinUser is the macOS service user and group name.
	DarwinUser = "_weistack"

	// GeneratedHeader is the first line of every generated systemd unit.
	GeneratedHeader = "# weistack-service v1: written by weistack service install; changes are overwritten"
	// GeneratedXMLHeader is the XML comment carried by every generated launchd plist.
	GeneratedXMLHeader = "<!-- weistack-service v1: written by weistack service install; changes are overwritten -->"
)

// Marker describes an installed WeiStack system service, written to
// /etc/weistack/service.json. It holds no secrets.
type Marker struct {
	Format       int       `json:"format"`
	Version      string    `json:"version"`
	Platform     string    `json:"platform"`
	User         string    `json:"user"`
	UID          uint32    `json:"uid"`
	GID          uint32    `json:"gid"`
	StateDir     string    `json:"state_dir"`
	LogDir       string    `json:"log_dir,omitempty"`
	Binary       string    `json:"binary"`
	BinarySHA256 string    `json:"binary_sha256"`
	Files        []string  `json:"files"`
	Port         int       `json:"port"`
	LAN          bool      `json:"lan"`
	LANPort      int       `json:"lan_port,omitempty"`
	IPv6Loopback bool      `json:"ipv6_loopback"`
	Region       string    `json:"region"`
	ProxyDomains []string  `json:"proxy_domains"`
	ProxyBypass  []string  `json:"proxy_bypass"`
	ServerFlags  []string  `json:"server_flags"`
	Installed    time.Time `json:"installed"`
	Updated      time.Time `json:"updated"`
}

// HasApprovalsSocket reports whether a systemd socket holds the port of the
// approval page.
func (m Marker) HasApprovalsSocket() bool {
	return slices.Contains(m.Files, LinuxApprovalsSocketPath)
}

// Sockets returns the systemd socket units of the service.
func (m Marker) Sockets() []string {
	units := []string{"weistack.socket"}
	if m.LAN || slices.Contains(m.Files, LinuxLANSocketPath) {
		units = append(units, "weistack-lan.socket")
	}
	if m.HasApprovalsSocket() {
		units = append(units, LinuxApprovalsSocket)
	}
	return units
}

func (m Marker) normalized() Marker {
	if !m.LAN {
		m.LANPort = 0
	}
	if len(m.Files) == 0 {
		m.Files = []string{}
	} else {
		m.Files = append([]string(nil), m.Files...)
	}
	if len(m.ProxyDomains) == 0 {
		m.ProxyDomains = []string{}
	} else {
		m.ProxyDomains = append([]string(nil), m.ProxyDomains...)
	}
	if len(m.ProxyBypass) == 0 {
		m.ProxyBypass = []string{}
	} else {
		m.ProxyBypass = append([]string(nil), m.ProxyBypass...)
	}
	if len(m.ServerFlags) == 0 {
		m.ServerFlags = []string{}
	} else {
		m.ServerFlags = append([]string(nil), m.ServerFlags...)
		sort.Strings(m.ServerFlags)
	}
	if !m.Installed.IsZero() {
		m.Installed = m.Installed.UTC().Truncate(time.Second)
	}
	if !m.Updated.IsZero() {
		m.Updated = m.Updated.UTC().Truncate(time.Second)
	}
	return m
}

// EqualContent reports whether m and other have identical service configuration
// and metadata, ignoring Installed and Updated timestamps.
func (m Marker) EqualContent(other Marker) bool {
	a := m.normalized()
	b := other.normalized()
	return a.Format == b.Format &&
		a.Version == b.Version &&
		a.Platform == b.Platform &&
		a.User == b.User &&
		a.UID == b.UID &&
		a.GID == b.GID &&
		a.StateDir == b.StateDir &&
		a.LogDir == b.LogDir &&
		a.Binary == b.Binary &&
		a.BinarySHA256 == b.BinarySHA256 &&
		slices.Equal(a.Files, b.Files) &&
		a.Port == b.Port &&
		a.LAN == b.LAN &&
		a.LANPort == b.LANPort &&
		a.IPv6Loopback == b.IPv6Loopback &&
		a.Region == b.Region &&
		slices.Equal(a.ProxyDomains, b.ProxyDomains) &&
		slices.Equal(a.ProxyBypass, b.ProxyBypass) &&
		slices.Equal(a.ServerFlags, b.ServerFlags)
}

// Marshal encodes m as pretty-printed, 2-space indented JSON with a trailing
// newline. It clears LANPort when LAN is false, sorts a copy of ServerFlags,
// and ensures slice fields encode as [] rather than null.
func (m Marker) Marshal() ([]byte, error) {
	n := m.normalized()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(n); err != nil {
		return nil, &Error{
			Kind: KindInternal,
			Err:  fmt.Errorf("marshaling service marker: %w", err),
		}
	}
	return buf.Bytes(), nil
}

// ParseMarker decodes and validates a service marker from raw JSON bytes. It
// rejects unknown fields, trailing data, and any format other than
// MarkerFormat.
func ParseMarker(data []byte, path string) (Marker, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var m Marker
	if err := dec.Decode(&m); err != nil {
		return Marker{}, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("the service marker %s cannot be trusted: %w", path, err),
		}
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return Marker{}, &Error{
				Kind: KindData,
				Err:  fmt.Errorf("the service marker %s cannot be trusted: unexpected trailing data", path),
			}
		}
		return Marker{}, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("the service marker %s cannot be trusted: trailing data: %w", path, err),
		}
	}
	if m.Format != MarkerFormat {
		return Marker{}, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("the service marker %s cannot be trusted: unsupported format %d (expected %d)", path, m.Format, MarkerFormat),
		}
	}
	return m, nil
}

// ReadMarker verifies the root-owned chain for path, checks that the resolved
// target is a regular file, reads its contents, and parses the marker. If path
// does not exist, the returned *Error (KindData) wraps os.ErrNotExist.
func (s *System) ReadMarker(path string) (Marker, error) {
	if _, err := s.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return Marker{}, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("service marker %s: %w", path, err),
		}
	}
	resolved, err := s.CheckRootOwnedChain(path)
	if err != nil {
		return Marker{}, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("the service marker %s cannot be trusted: %w", path, err),
		}
	}
	meta, err := s.Lstat(resolved)
	if err != nil {
		return Marker{}, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("the service marker %s cannot be trusted: %w", path, err),
		}
	}
	if !meta.Mode.IsRegular() {
		return Marker{}, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("the service marker %s cannot be trusted: not a regular file", path),
		}
	}
	data, err := s.ReadFile(resolved)
	if err != nil {
		return Marker{}, &Error{
			Kind: KindData,
			Err:  fmt.Errorf("the service marker %s cannot be trusted: %w", path, err),
		}
	}
	return ParseMarker(data, path)
}

const approvalsWitnessContent = "{\"format\":1}\n"

func (s *System) rootIDs() (int, int) {
	uid := int(s.RootUID)
	gid := 0
	if s.RootUID != 0 {
		gid = uid
	}
	return uid, gid
}

// WriteApprovalsWitness atomically writes /etc/weistack/approvals.json owned
// by root with mode 0644, without following symlinks.
func (s *System) WriteApprovalsWitness() (string, error) {
	uid, gid := s.rootIDs()
	if err := ensureRootDir(s, MarkerDir, uid, gid); err != nil {
		return "", err
	}
	return writeManagedFile(s, ApprovalsPath, []byte(approvalsWitnessContent), uid, gid)
}

// HasApprovalsWitness reports whether root's witness exists. One that
// cannot be looked at counts as there.
func (s *System) HasApprovalsWitness() bool {
	_, err := s.Lstat(ApprovalsPath)
	return !errors.Is(err, os.ErrNotExist)
}

// approvalsRecordIn reports whether the service's TLS directory holds an
// approvals record, or what says that there was one. It follows no symlink:
// a symlinked or unreadable directory counts as none.
func (s *System) approvalsRecordIn(stateDir string) bool {
	tls := path.Join(stateDir, "tls")
	for _, dir := range []string{stateDir, tls} {
		if meta, err := s.Lstat(dir); err != nil || !meta.Mode.IsDir() {
			return false
		}
	}
	for _, name := range []string{authority.DirName, authority.WitnessName, authority.PasskeyWitnessName} {
		if _, err := s.Lstat(path.Join(tls, name)); err == nil {
			return true
		}
	}
	return false
}

// ensureDropInDir creates weistack.service.d when it is missing, and reports
// whether it was there. The directory may be a person's own, so the owner
// and the mode of an existing one stay as they are: writeManagedFile only
// checks that it is safe to write there.
func ensureDropInDir(s *System, uid, gid int) (existed bool, err error) {
	dir := path.Dir(LinuxApprovalsDropIn)
	_, err = s.Lstat(dir)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, os.ErrNotExist):
		return false, ensureRootDir(s, dir, uid, gid)
	default:
		return false, &Error{Kind: KindData, Err: fmt.Errorf("inspecting %s: %w", dir, err)}
	}
}

// WriteApprovalsDropIn renders and atomically writes
// /etc/systemd/system/weistack.service.d/approvals.conf owned by root with
// mode 0644, without following symlinks. It reports the change ("created",
// "updated", or "unchanged"), any previous file content when updating, and
// whether the drop-in directory existed before the call.
func (s *System) WriteApprovalsDropIn(binary string) (change string, prev []byte, dirExisted bool, err error) {
	content, err := RenderSystemdApprovalsDropIn(binary)
	if err != nil {
		return "", nil, false, err
	}
	if meta, lerr := s.Lstat(LinuxApprovalsDropIn); lerr == nil && meta.Mode.IsRegular() {
		if _, cerr := s.CheckRootOwnedChain(path.Dir(LinuxApprovalsDropIn)); cerr == nil {
			prev, _ = s.ReadFile(LinuxApprovalsDropIn)
		}
	}
	uid, gid := s.rootIDs()
	dirExisted, err = ensureDropInDir(s, uid, gid)
	if err != nil {
		return "", nil, dirExisted, err
	}
	change, err = writeManagedFile(s, LinuxApprovalsDropIn, content, uid, gid)
	if err != nil {
		return "", nil, dirExisted, err
	}
	return change, prev, dirExisted, nil
}

// RestoreApprovalsDropIn atomically writes content back to
// LinuxApprovalsDropIn, used to roll back an update if a later step fails.
func (s *System) RestoreApprovalsDropIn(content []byte) error {
	uid, gid := s.rootIDs()
	_, err := writeManagedFile(s, LinuxApprovalsDropIn, content, uid, gid)
	return err
}

// RemoveApprovalsDropIn removes LinuxApprovalsDropIn without following
// symlinks. When removeEmptyDir is true, it also removes weistack.service.d
// if the directory is then empty, also when the file was gone already.
func (s *System) RemoveApprovalsDropIn(removeEmptyDir bool) (removed bool, err error) {
	dropInDir := path.Dir(LinuxApprovalsDropIn)
	dirMeta, err := s.Lstat(dropInDir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, &Error{Kind: KindData, Err: fmt.Errorf("inspecting %s: %w", dropInDir, err)}
	}
	if dirMeta.Mode&fs.ModeSymlink != 0 {
		return false, &Error{Kind: KindData, Err: fmt.Errorf("%s is a symlink; refusing to remove %s", dropInDir, LinuxApprovalsDropIn)}
	}
	if !dirMeta.Mode.IsDir() {
		return false, &Error{Kind: KindData, Err: fmt.Errorf("%s is not a directory", dropInDir)}
	}
	resolvedDir, err := s.CheckRootOwnedChain(dropInDir)
	if err != nil {
		return false, err
	}
	target := path.Join(resolvedDir, path.Base(LinuxApprovalsDropIn))
	fileMeta, err := s.Lstat(target)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return false, &Error{Kind: KindData, Err: fmt.Errorf("inspecting %s: %w", LinuxApprovalsDropIn, err)}
	case fileMeta.Mode&fs.ModeSymlink != 0:
		return false, &Error{Kind: KindData, Err: fmt.Errorf("%s is a symlink; refusing to remove", LinuxApprovalsDropIn)}
	case !fileMeta.Mode.IsRegular():
		return false, &Error{Kind: KindData, Err: fmt.Errorf("%s is not a regular file", LinuxApprovalsDropIn)}
	default:
		if err := s.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, &Error{Kind: KindData, Err: fmt.Errorf("removing %s: %w", LinuxApprovalsDropIn, err)}
		}
		removed = true
	}
	if removeEmptyDir {
		entries, rerr := s.ReadDir(resolvedDir)
		if rerr == nil && len(entries) == 0 {
			if err := s.Remove(resolvedDir); err != nil && !errors.Is(err, os.ErrNotExist) {
				return removed, &Error{Kind: KindData, Err: fmt.Errorf("removing %s: %w", dropInDir, err)}
			}
		}
	}
	return removed, nil
}

// RemoveApprovalsWitness removes ApprovalsPath without following symlinks.
func (s *System) RemoveApprovalsWitness() (removed bool, err error) {
	dirMeta, err := s.Lstat(MarkerDir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, &Error{Kind: KindData, Err: fmt.Errorf("inspecting %s: %w", MarkerDir, err)}
	}
	if dirMeta.Mode&fs.ModeSymlink != 0 || !dirMeta.Mode.IsDir() {
		return false, &Error{Kind: KindData, Err: fmt.Errorf("%s is not a real directory", MarkerDir)}
	}
	resolvedDir, err := s.CheckRootOwnedChain(MarkerDir)
	if err != nil {
		return false, err
	}
	target := path.Join(resolvedDir, path.Base(ApprovalsPath))
	fileMeta, err := s.Lstat(target)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	case err != nil:
		return false, &Error{Kind: KindData, Err: fmt.Errorf("inspecting %s: %w", ApprovalsPath, err)}
	case fileMeta.Mode&fs.ModeSymlink != 0:
		return false, &Error{Kind: KindData, Err: fmt.Errorf("%s is a symlink; refusing to remove", ApprovalsPath)}
	case !fileMeta.Mode.IsRegular():
		return false, &Error{Kind: KindData, Err: fmt.Errorf("%s is not a regular file", ApprovalsPath)}
	}
	if err := s.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, &Error{Kind: KindData, Err: fmt.Errorf("removing %s: %w", ApprovalsPath, err)}
	}
	return true, nil
}
