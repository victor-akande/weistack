package service

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"time"
)

const (
	// MarkerFormat is the only supported service.json schema version.
	MarkerFormat = 1
	// MarkerPath is the canonical path to the service marker file.
	MarkerPath = "/etc/weistack/service.json"
	// MarkerDir is the directory containing the service marker file.
	MarkerDir = "/etc/weistack"

	// PlatformSystemd identifies a Linux systemd service install.
	PlatformSystemd = "systemd"
	// PlatformLaunchd identifies a macOS launchd service install.
	PlatformLaunchd = "launchd"

	// LinuxUnitPath is the systemd service unit path.
	LinuxUnitPath = "/etc/systemd/system/weistack.service"
	// LinuxSocketPath is the systemd loopback socket unit path.
	LinuxSocketPath = "/etc/systemd/system/weistack.socket"
	// LinuxLANSocketPath is the systemd LAN socket unit path.
	LinuxLANSocketPath = "/etc/systemd/system/weistack-lan.socket"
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
