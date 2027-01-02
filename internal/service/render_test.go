package service

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const goldenBinarySHA256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

var (
	goldenTimestamp   = time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	goldenProxyBypass = []string{
		"{region}-hwcloudcli.obs.{region}.myhuaweicloud.com",
		"apiexplorer.*.myhuaweicloud.com",
	}
)

func goldenLinuxDefaultMarker() Marker {
	return Marker{
		Format:       MarkerFormat,
		Version:      "0.7.0",
		Platform:     PlatformSystemd,
		User:         LinuxUser,
		UID:          998,
		GID:          998,
		StateDir:     LinuxStateDir,
		Binary:       "/usr/local/bin/weistack",
		BinarySHA256: goldenBinarySHA256,
		Files:        []string{LinuxUnitPath, LinuxSocketPath, LinuxApprovalsSocketPath},
		Port:         8780,
		LAN:          false,
		IPv6Loopback: true,
		Region:       "ap-southeast-1",
		ProxyDomains: []string{"myhuaweicloud.com"},
		ProxyBypass:  goldenProxyBypass,
		ServerFlags:  []string{},
		Installed:    goldenTimestamp,
		Updated:      goldenTimestamp,
	}
}

func goldenLinuxLANMarker() Marker {
	m := goldenLinuxDefaultMarker()
	m.Files = []string{LinuxUnitPath, LinuxSocketPath, LinuxLANSocketPath, LinuxApprovalsSocketPath}
	m.LAN = true
	m.LANPort = 8781
	m.ServerFlags = []string{"-lan", "-lan-names=build.example.lan"}
	return m
}

func goldenLinuxNoIPv6Marker() Marker {
	m := goldenLinuxDefaultMarker()
	m.IPv6Loopback = false
	return m
}

func goldenDarwinDefaultMarker() Marker {
	return Marker{
		Format:       MarkerFormat,
		Version:      "0.7.0",
		Platform:     PlatformLaunchd,
		User:         DarwinUser,
		UID:          850,
		GID:          850,
		StateDir:     DarwinStateDir,
		LogDir:       DarwinLogDir,
		Binary:       "/usr/local/libexec/weistack/weistack",
		BinarySHA256: goldenBinarySHA256,
		Files:        []string{DarwinPlistPath},
		Port:         8780,
		LAN:          false,
		IPv6Loopback: true,
		Region:       "ap-southeast-1",
		ProxyDomains: []string{"myhuaweicloud.com"},
		ProxyBypass:  goldenProxyBypass,
		ServerFlags:  []string{},
		Installed:    goldenTimestamp,
		Updated:      goldenTimestamp,
	}
}

func TestGoldens(t *testing.T) {
	linuxScenarios := []struct {
		dir    string
		marker Marker
	}{
		{"linux/default", goldenLinuxDefaultMarker()},
		{"linux/lan", goldenLinuxLANMarker()},
		{"linux/no-ipv6", goldenLinuxNoIPv6Marker()},
	}

	for _, sc := range linuxScenarios {
		t.Run(sc.dir, func(t *testing.T) {
			unit, err := RenderSystemdService(sc.marker)
			if err != nil {
				t.Fatalf("RenderSystemdService: %v", err)
			}
			if !IsManagedUnit(unit) {
				t.Error("rendered service unit not recognized by IsManagedUnit")
			}
			assertGolden(t, filepath.Join(sc.dir, "weistack.service"), unit)

			sock, err := RenderSystemdSocket(sc.marker.Port, sc.marker.IPv6Loopback)
			if err != nil {
				t.Fatalf("RenderSystemdSocket: %v", err)
			}
			if !IsManagedUnit(sock) {
				t.Error("rendered socket unit not recognized by IsManagedUnit")
			}
			assertGolden(t, filepath.Join(sc.dir, "weistack.socket"), sock)

			if sc.marker.LAN {
				lanSock, err := RenderSystemdLANSocket(sc.marker.LANPort)
				if err != nil {
					t.Fatalf("RenderSystemdLANSocket: %v", err)
				}
				if !IsManagedUnit(lanSock) {
					t.Error("rendered LAN socket unit not recognized by IsManagedUnit")
				}
				assertGolden(t, filepath.Join(sc.dir, "weistack-lan.socket"), lanSock)
			}

			page, err := RenderSystemdApprovalsSocket(8782, sc.marker.IPv6Loopback)
			if err != nil {
				t.Fatalf("RenderSystemdApprovalsSocket: %v", err)
			}
			if !IsManagedUnit(page) {
				t.Error("rendered approvals socket unit not recognized by IsManagedUnit")
			}
			assertGolden(t, filepath.Join(sc.dir, "weistack-approvals.socket"), page)

			markerJSON, err := sc.marker.Marshal()
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			assertGolden(t, filepath.Join(sc.dir, "service.json"), markerJSON)
		})
	}

	t.Run("darwin/default", func(t *testing.T) {
		m := goldenDarwinDefaultMarker()
		plist, err := RenderLaunchdPlist(m)
		if err != nil {
			t.Fatalf("RenderLaunchdPlist: %v", err)
		}
		if !IsManagedPlist(plist) {
			t.Error("rendered plist not recognized by IsManagedPlist")
		}
		// Verify well-formed XML.
		dec := xml.NewDecoder(bytes.NewReader(plist))
		for {
			if _, err := dec.Token(); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				t.Fatalf("rendered plist is not well-formed XML: %v", err)
			}
		}
		assertGolden(t, filepath.Join("darwin", "default", "com.weistack.weistack.plist"), plist)

		markerJSON, err := m.Marshal()
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		assertGolden(t, filepath.Join("darwin", "default", "service.json"), markerJSON)
	})
}

func TestRenderCharacterRuleRefusals(t *testing.T) {
	t.Parallel()

	forbidden := []struct {
		name string
		val  string
	}{
		{"space", "bad value"},
		{"tab", "bad\tvalue"},
		{"newline", "bad\nvalue"},
		{"nul", "bad\x00value"},
		{"dollar", "bad$value"},
		{"percent", "bad%value"},
		{"semicolon", "bad;value"},
		{"double-quote", `bad"value`},
		{"single-quote", "bad'value"},
		{"backslash", `bad\value`},
	}

	t.Run("systemd service rejects forbidden characters", func(t *testing.T) {
		t.Parallel()
		for _, fc := range forbidden {
			for _, field := range []string{"binary", "user", "state_dir", "server_flags"} {
				m := goldenLinuxDefaultMarker()
				switch field {
				case "binary":
					m.Binary = "/usr/local/bin/" + fc.val
				case "user":
					m.User = fc.val
				case "state_dir":
					m.StateDir = "/var/lib/" + fc.val
				case "server_flags":
					m.ServerFlags = []string{"-region=" + fc.val}
				}
				_, err := RenderSystemdService(m)
				if err == nil {
					t.Errorf("RenderSystemdService accepted %s in %s", fc.name, field)
					continue
				}
				var se *Error
				if !errors.As(err, &se) || se.Kind != KindUsage {
					t.Errorf("RenderSystemdService(%s in %s) err = %T (%v), want *Error KindUsage", fc.name, field, err, err)
				}
			}
		}
	})

	t.Run("launchd plist rejects forbidden characters", func(t *testing.T) {
		t.Parallel()
		for _, fc := range forbidden {
			for _, field := range []string{"binary", "user", "server_flags"} {
				m := goldenDarwinDefaultMarker()
				switch field {
				case "binary":
					m.Binary = "/usr/local/libexec/" + fc.val
				case "user":
					m.User = fc.val
				case "server_flags":
					m.ServerFlags = []string{"-region=" + fc.val}
				}
				_, err := RenderLaunchdPlist(m)
				if err == nil {
					t.Errorf("RenderLaunchdPlist accepted %s in %s", fc.name, field)
					continue
				}
				var se *Error
				if !errors.As(err, &se) || se.Kind != KindUsage {
					t.Errorf("RenderLaunchdPlist(%s in %s) err = %T (%v), want *Error KindUsage", fc.name, field, err, err)
				}
			}
		}
	})

	t.Run("launchd plist rejects control chars in StateDir and LogDir", func(t *testing.T) {
		t.Parallel()
		for _, ctrl := range []string{"\n", "\r", "\t", "\x00", "\x1b"} {
			m := goldenDarwinDefaultMarker()
			m.StateDir = "/Library/Application Support/WeiStack" + ctrl
			if _, err := RenderLaunchdPlist(m); err == nil {
				t.Errorf("RenderLaunchdPlist accepted control char %q in StateDir", ctrl)
			}

			m = goldenDarwinDefaultMarker()
			m.LogDir = "/Library/Logs/WeiStack" + ctrl
			if _, err := RenderLaunchdPlist(m); err == nil {
				t.Errorf("RenderLaunchdPlist accepted control char %q in LogDir", ctrl)
			}
		}
	})

	t.Run("launchd plist XML-escapes string values", func(t *testing.T) {
		t.Parallel()
		m := goldenDarwinDefaultMarker()
		m.ServerFlags = []string{"-proxy-domains=a&b<c>.example.com"}
		plist, err := RenderLaunchdPlist(m)
		if err != nil {
			t.Fatalf("RenderLaunchdPlist failed: %v", err)
		}
		if !bytes.Contains(plist, []byte("<string>-proxy-domains=a&amp;b&lt;c&gt;.example.com</string>")) {
			t.Errorf("plist did not XML-escape argument:\n%s", plist)
		}
		dec := xml.NewDecoder(bytes.NewReader(plist))
		for {
			if _, err := dec.Token(); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				t.Fatalf("escaped plist is not valid XML: %v", err)
			}
		}
	})

	t.Run("invalid ports and empty required fields", func(t *testing.T) {
		t.Parallel()
		for _, port := range []int{-1, 0, 65536} {
			if _, err := RenderSystemdSocket(port, true); err == nil {
				t.Errorf("RenderSystemdSocket(%d) succeeded", port)
			}
			if _, err := RenderSystemdLANSocket(port); err == nil {
				t.Errorf("RenderSystemdLANSocket(%d) succeeded", port)
			}
		}

		m := goldenLinuxDefaultMarker()
		m.Binary = ""
		if _, err := RenderSystemdService(m); err == nil {
			t.Error("RenderSystemdService accepted empty Binary")
		}
		m = goldenLinuxDefaultMarker()
		m.User = ""
		if _, err := RenderSystemdService(m); err == nil {
			t.Error("RenderSystemdService accepted empty User")
		}
		m = goldenLinuxDefaultMarker()
		m.StateDir = ""
		if _, err := RenderSystemdService(m); err == nil {
			t.Error("RenderSystemdService accepted empty StateDir")
		}

		dm := goldenDarwinDefaultMarker()
		dm.LogDir = ""
		if _, err := RenderLaunchdPlist(dm); err == nil {
			t.Error("RenderLaunchdPlist accepted empty LogDir")
		}
	})
}

func TestRenderSystemdApprovalsDropIn(t *testing.T) {
	t.Parallel()

	got, err := RenderSystemdApprovalsDropIn("/usr/local/bin/weistack")
	if err != nil {
		t.Fatalf("RenderSystemdApprovalsDropIn: %v", err)
	}
	want := "# Generated by WeiStack. DO NOT EDIT\n" +
		"# Approval rules are in use on this machine. WeiStack v0.7 and older\n" +
		"# ignore them, so with such a version this check fails and the service\n" +
		"# does not start. To run an older version WITHOUT approvals, remove this\n" +
		"# file, then: systemctl daemon-reload\n" +
		"[Service]\n" +
		"ExecStartPre=/usr/local/bin/weistack approvals check\n"
	if string(got) != want {
		t.Fatalf("RenderSystemdApprovalsDropIn mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}

	custom, err := RenderSystemdApprovalsDropIn("/opt/weistack/bin/weistack")
	if err != nil {
		t.Fatalf("RenderSystemdApprovalsDropIn(custom): %v", err)
	}
	if !strings.Contains(string(custom), "ExecStartPre=/opt/weistack/bin/weistack approvals check\n") {
		t.Fatalf("custom binary missing from drop-in:\n%s", custom)
	}

	if _, err := RenderSystemdApprovalsDropIn(""); err == nil {
		t.Error("RenderSystemdApprovalsDropIn accepted empty binary")
	} else {
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindUsage {
			t.Errorf("empty binary err = %T (%v), want *Error KindUsage", err, err)
		}
	}

	for _, bad := range []string{
		"/usr/local/bin/wei stack",
		"/usr/local/bin/wei\tstack",
		"/usr/local/bin/wei\nstack",
		"/usr/local/bin/wei\x00stack",
		"/usr/local/bin/wei$stack",
		"/usr/local/bin/wei%stack",
		"/usr/local/bin/wei;stack",
		`/usr/local/bin/wei"stack`,
		"/usr/local/bin/wei'stack",
		`/usr/local/bin/wei\stack`,
	} {
		if _, err := RenderSystemdApprovalsDropIn(bad); err == nil {
			t.Errorf("RenderSystemdApprovalsDropIn accepted forbidden binary %q", bad)
		} else {
			var se *Error
			if !errors.As(err, &se) || se.Kind != KindUsage {
				t.Errorf("RenderSystemdApprovalsDropIn(%q) err = %T (%v), want *Error KindUsage", bad, err, err)
			}
		}
	}

	if ApprovalsPath != "/etc/weistack/approvals.json" {
		t.Errorf("ApprovalsPath = %q, want /etc/weistack/approvals.json", ApprovalsPath)
	}
	if LinuxApprovalsDropIn != "/etc/systemd/system/weistack.service.d/approvals.conf" {
		t.Errorf("LinuxApprovalsDropIn = %q, want /etc/systemd/system/weistack.service.d/approvals.conf", LinuxApprovalsDropIn)
	}
}

func TestIsManagedUnitAndPlist(t *testing.T) {
	t.Parallel()

	if !IsManagedUnit([]byte(GeneratedHeader + "\n[Unit]\n")) {
		t.Error("IsManagedUnit() = false for managed unit")
	}
	if !IsManagedUnit([]byte(GeneratedHeader)) {
		t.Error("IsManagedUnit() = false for header-only content")
	}
	if IsManagedUnit([]byte("\n" + GeneratedHeader + "\n")) {
		t.Error("IsManagedUnit() = true when header is on line 2")
	}
	if IsManagedUnit([]byte("[Unit]\nDescription=custom\n")) {
		t.Error("IsManagedUnit() = true for unmanaged unit")
	}
	if IsManagedUnit(nil) {
		t.Error("IsManagedUnit(nil) = true")
	}

	if !IsManagedPlist([]byte("<?xml version=\"1.0\"?>\n" + GeneratedXMLHeader + "\n<plist/>")) {
		t.Error("IsManagedPlist() = false for managed plist")
	}
	if IsManagedPlist([]byte("<?xml version=\"1.0\"?>\n<plist/>")) {
		t.Error("IsManagedPlist() = true for unmanaged plist")
	}
	if IsManagedPlist(nil) {
		t.Error("IsManagedPlist(nil) = true")
	}
}

func filterVerifyWarnings(out []byte, unitPaths []string) []string {
	var warnings []string
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		for _, p := range unitPaths {
			if strings.Contains(trimmed, p) {
				warnings = append(warnings, trimmed)
				break
			}
		}
	}
	return warnings
}

func runSystemdAnalyzeVerify(t *testing.T, analyzePath string, unitPaths []string) ([]byte, error) {
	t.Helper()
	args := append([]string{"verify", "--man=no", "--generators=no"}, unitPaths...)
	cmd := exec.Command(analyzePath, args...)
	out, err := cmd.CombinedOutput()
	if err != nil && bytes.Contains(out, []byte("/run/systemd")) {
		// In sandboxes or containers where /run/systemd is absent or read-only,
		// system-mode verify cannot create its runtime directory; fall back to
		// --user mode with an isolated XDG_RUNTIME_DIR so unit directives are
		// still parsed and validated.
		userArgs := append([]string{"verify", "--user", "--man=no", "--generators=no"}, unitPaths...)
		userCmd := exec.Command(analyzePath, userArgs...)
		userCmd.Env = append(os.Environ(), "XDG_RUNTIME_DIR="+t.TempDir())
		return userCmd.CombinedOutput()
	}
	return out, err
}

func TestSystemdAnalyzeVerify(t *testing.T) {
	t.Parallel()

	analyzePath, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("systemd-analyze not installed")
	}

	scenarios := []struct {
		name   string
		marker Marker
	}{
		{"default", goldenLinuxDefaultMarker()},
		{"lan", goldenLinuxLANMarker()},
		{"no-ipv6", goldenLinuxNoIPv6Marker()},
	}

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()

			// Use a real executable stub in dir so systemd-analyze does not
			// reject ExecStart for pointing at an uninstalled binary while
			// still verifying every directive and flag word.
			stubBin := filepath.Join(dir, "weistack")
			if err := os.WriteFile(stubBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			m := sc.marker
			m.Binary = stubBin

			unit, err := RenderSystemdService(m)
			if err != nil {
				t.Fatalf("RenderSystemdService: %v", err)
			}
			servicePath := filepath.Join(dir, "weistack.service")
			if err := os.WriteFile(servicePath, unit, 0o644); err != nil {
				t.Fatal(err)
			}

			sock, err := RenderSystemdSocket(m.Port, m.IPv6Loopback)
			if err != nil {
				t.Fatalf("RenderSystemdSocket: %v", err)
			}
			sockPath := filepath.Join(dir, "weistack.socket")
			if err := os.WriteFile(sockPath, sock, 0o644); err != nil {
				t.Fatal(err)
			}

			unitPaths := []string{servicePath, sockPath}
			if m.LAN {
				lanSock, err := RenderSystemdLANSocket(m.LANPort)
				if err != nil {
					t.Fatalf("RenderSystemdLANSocket: %v", err)
				}
				lanSockPath := filepath.Join(dir, "weistack-lan.socket")
				if err := os.WriteFile(lanSockPath, lanSock, 0o644); err != nil {
					t.Fatal(err)
				}
				unitPaths = append(unitPaths, lanSockPath)
			}

			page, err := RenderSystemdApprovalsSocket(8782, m.IPv6Loopback)
			if err != nil {
				t.Fatal(err)
			}
			pagePath := filepath.Join(dir, "weistack-approvals.socket")
			if err := os.WriteFile(pagePath, page, 0o644); err != nil {
				t.Fatal(err)
			}
			unitPaths = append(unitPaths, pagePath)

			out, err := runSystemdAnalyzeVerify(t, analyzePath, unitPaths)
			if err != nil {
				t.Fatalf("systemd-analyze verify failed: %v\noutput:\n%s", err, out)
			}
			if warnings := filterVerifyWarnings(out, unitPaths); len(warnings) > 0 {
				t.Fatalf("systemd-analyze verify reported warnings:\n%s", strings.Join(warnings, "\n"))
			}
		})
	}

	t.Run("accepts approvals drop-in", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		stubBin := filepath.Join(dir, "weistack")
		if err := os.WriteFile(stubBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		m := goldenLinuxDefaultMarker()
		m.Binary = stubBin
		unit, err := RenderSystemdService(m)
		if err != nil {
			t.Fatalf("RenderSystemdService: %v", err)
		}
		servicePath := filepath.Join(dir, "weistack.service")
		if err := os.WriteFile(servicePath, unit, 0o644); err != nil {
			t.Fatal(err)
		}
		sock, err := RenderSystemdSocket(m.Port, m.IPv6Loopback)
		if err != nil {
			t.Fatalf("RenderSystemdSocket: %v", err)
		}
		sockPath := filepath.Join(dir, "weistack.socket")
		if err := os.WriteFile(sockPath, sock, 0o644); err != nil {
			t.Fatal(err)
		}
		dropInDir := filepath.Join(dir, "weistack.service.d")
		if err := os.Mkdir(dropInDir, 0o755); err != nil {
			t.Fatal(err)
		}
		dropIn, err := RenderSystemdApprovalsDropIn(stubBin)
		if err != nil {
			t.Fatalf("RenderSystemdApprovalsDropIn: %v", err)
		}
		dropInPath := filepath.Join(dropInDir, "approvals.conf")
		if err := os.WriteFile(dropInPath, dropIn, 0o644); err != nil {
			t.Fatal(err)
		}

		unitPaths := []string{servicePath, sockPath}
		out, err := runSystemdAnalyzeVerify(t, analyzePath, unitPaths)
		if err != nil {
			t.Fatalf("systemd-analyze verify with drop-in failed: %v\noutput:\n%s", err, out)
		}
		if warnings := filterVerifyWarnings(out, append(unitPaths, dropInPath)); len(warnings) > 0 {
			t.Fatalf("systemd-analyze verify with drop-in reported warnings:\n%s", strings.Join(warnings, "\n"))
		}
	})

	t.Run("catches unknown directive", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		badUnit := []byte("[Unit]\nDescription=bad\n[Service]\nUnknownWeistackDirective=yes\nExecStart=/bin/sh -c true\n")
		p := filepath.Join(dir, "bad.service")
		if err := os.WriteFile(p, badUnit, 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := runSystemdAnalyzeVerify(t, analyzePath, []string{p})
		if err == nil && len(filterVerifyWarnings(out, []string{p})) == 0 {
			t.Fatalf("systemd-analyze verify did not flag UnknownWeistackDirective\noutput:\n%s", out)
		}
	})

	t.Run("ignores host unit warnings", func(t *testing.T) {
		t.Parallel()
		sample := []byte(
			"/usr/lib/systemd/system/xfs_scrub_all.service:12: Support for option CPUAccounting= has been removed and it is ignored\n" +
				"/usr/lib/systemd/system/walinuxagent.service:15: Support for option CPUAccounting= has been removed and it is ignored\n",
		)
		unitPaths := []string{"/tmp/test/weistack.service", "/tmp/test/weistack.socket"}
		if got := filterVerifyWarnings(sample, unitPaths); len(got) != 0 {
			t.Fatalf("filterVerifyWarnings() = %v, want empty", got)
		}
		withOurs := append(append([]byte(nil), sample...), []byte("/tmp/test/weistack.service:8: Unknown key 'Foo'\n")...)
		if got := filterVerifyWarnings(withOurs, unitPaths); len(got) != 1 || !strings.Contains(got[0], "/tmp/test/weistack.service") {
			t.Fatalf("filterVerifyWarnings() = %v, want 1 warning for weistack.service", got)
		}
	})
}
