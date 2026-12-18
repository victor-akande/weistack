package service

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func seedInstalledSystemd(t *testing.T, env *fakeLinuxEnv, lan bool) Marker {
	t.Helper()
	files := []string{LinuxUnitPath, LinuxSocketPath}
	if lan {
		files = append(files, LinuxLANSocketPath)
	}
	for _, f := range files {
		env.writeFile(f, []byte(GeneratedHeader+"\n"), 0o644)
	}
	env.mkdir(LinuxStateDir+"/data", 0o700)
	env.writeFile(LinuxStateDir+"/data/weistack.db", []byte("db"), 0o600)
	env.uidOverride[LinuxStateDir] = 998
	env.uidOverride[LinuxStateDir+"/data"] = 998
	env.uidOverride[LinuxStateDir+"/data/weistack.db"] = 998

	m := Marker{
		Format:       MarkerFormat,
		Version:      "0.7.0",
		Platform:     PlatformSystemd,
		User:         LinuxUser,
		UID:          998,
		GID:          998,
		StateDir:     LinuxStateDir,
		Binary:       "/usr/local/bin/weistack",
		BinarySHA256: strings.Repeat("a", 64),
		Files:        files,
		Port:         8780,
		LAN:          lan,
		LANPort:      8781,
		IPv6Loopback: true,
		Region:       "ap-southeast-1",
		ProxyDomains: []string{"myhuaweicloud.com"},
		ProxyBypass:  []string{},
		ServerFlags:  []string{"-lan"},
		Installed:    time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC),
		Updated:      time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC),
	}
	data, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	env.writeFile(MarkerPath, data, 0o644)
	return m
}

func seedInstalledLaunchd(t *testing.T, env *fakeLinuxEnv) Marker {
	t.Helper()
	env.sys.GOOS = "darwin"
	env.mkdir("/bin", 0o755)
	env.mkdir("/usr/bin", 0o755)
	env.mkdir("/Library/LaunchDaemons", 0o755)
	env.mkdir("/private/etc", 0o755)
	env.mkdir("/private/tmp", 0o755)
	env.mkdir("/private/var/tmp", 0o755)
	env.writeFile("/bin/launchctl", []byte("#!/bin/sh\n"), 0o755)
	env.writeFile("/usr/bin/dscl", []byte("#!/bin/sh\n"), 0o755)
	env.writeFile(DarwinPlistPath, []byte(GeneratedXMLHeader+"\n"), 0o644)
	env.mkdir(DarwinStateDir+"/data", 0o700)
	env.writeFile(DarwinStateDir+"/data/weistack.db", []byte("db"), 0o600)
	env.mkdir(DarwinLogDir, 0o700)
	env.writeFile(DarwinLogDir+"/weistack.log", []byte("log\n"), 0o600)
	env.uidOverride[DarwinStateDir] = 850
	env.uidOverride[DarwinStateDir+"/data"] = 850
	env.uidOverride[DarwinStateDir+"/data/weistack.db"] = 850
	env.uidOverride[DarwinLogDir] = 850
	env.uidOverride[DarwinLogDir+"/weistack.log"] = 850

	m := Marker{
		Format:       MarkerFormat,
		Version:      "0.7.0",
		Platform:     PlatformLaunchd,
		User:         DarwinUser,
		UID:          850,
		GID:          850,
		StateDir:     DarwinStateDir,
		LogDir:       DarwinLogDir,
		Binary:       "/usr/local/libexec/weistack/weistack",
		BinarySHA256: strings.Repeat("b", 64),
		Files:        []string{DarwinPlistPath},
		Port:         8780,
		LAN:          false,
		IPv6Loopback: true,
		Region:       "ap-southeast-1",
		ProxyDomains: []string{"myhuaweicloud.com"},
		ProxyBypass:  []string{},
		ServerFlags:  []string{},
		Installed:    time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC),
		Updated:      time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC),
	}
	data, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	env.writeFile(MarkerPath, data, 0o644)
	return m
}

func TestUninstallMissingMarker(t *testing.T) {
	env := newFakeLinuxEnv(t)

	_, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{})
	if err == nil {
		t.Fatal("expected error when marker is missing")
	}
	var se *Error
	if !errors.As(err, &se) || se.Kind != KindData {
		t.Fatalf("err = %T (%v), want *Error KindData", err, err)
	}
	if !strings.Contains(err.Error(), "no WeiStack service is installed (no /etc/weistack/service.json)") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestUninstallSystemdWithoutPurge(t *testing.T) {
	env := newFakeLinuxEnv(t)
	seedInstalledSystemd(t, env, true)

	res, plan, err := Uninstall(context.Background(), env.sys, UninstallOptions{})
	if err != nil {
		t.Fatalf("Uninstall() error: %v", err)
	}
	if plan != nil {
		t.Fatal("expected nil plan without -print")
	}
	if !res.Stopped || res.UserDeleted {
		t.Errorf("unexpected flags: stopped=%v user_deleted=%v", res.Stopped, res.UserDeleted)
	}
	if res.BinaryLeft != "/usr/local/bin/weistack" {
		t.Errorf("BinaryLeft = %q", res.BinaryLeft)
	}
	for _, f := range []string{LinuxUnitPath, LinuxSocketPath, LinuxLANSocketPath} {
		if !slices.Contains(res.Removed, f) {
			t.Errorf("expected %s in Removed: %v", f, res.Removed)
		}
		if _, err := env.sys.ReadFile(f); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected %s to be deleted", f)
		}
	}
	if !slices.Contains(res.Kept, LinuxStateDir) || !slices.Contains(res.Kept, MarkerPath) {
		t.Errorf("expected state dir and marker in Kept: %v", res.Kept)
	}
	if _, err := env.sys.ReadFile(MarkerPath); err != nil {
		t.Errorf("marker must be kept without -purge: %v", err)
	}
	if !env.hasCmd("/usr/bin/systemctl", "daemon-reload") {
		t.Errorf("expected daemon-reload command, got: %+v", env.cmds)
	}
	txt := FormatUninstallText(res)
	if !strings.Contains(txt, "the binary /usr/local/bin/weistack was left in place") {
		t.Errorf("FormatUninstallText missing binary line:\n%s", txt)
	}
}

func TestUninstallPurgeWithoutYes(t *testing.T) {
	env := newFakeLinuxEnv(t)
	seedInstalledSystemd(t, env, true)

	_, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true})
	if err == nil {
		t.Fatal("expected -purge without -yes to fail")
	}
	var se *Error
	if !errors.As(err, &se) || se.Kind != KindUsage {
		t.Fatalf("err = %T (%v), want *Error KindUsage", err, err)
	}
	for _, want := range []string{LinuxUnitPath, LinuxSocketPath, LinuxLANSocketPath, LinuxStateDir, MarkerPath} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error message missing %s: %v", want, err)
		}
	}
	if len(env.cmds) != 0 {
		t.Errorf("expected no commands run, got: %+v", env.cmds)
	}
}

func TestUninstallSystemdPurgeYes(t *testing.T) {
	env := newFakeLinuxEnv(t)
	seedInstalledSystemd(t, env, true)

	res, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true})
	if err != nil {
		t.Fatalf("Uninstall(-purge -yes) error: %v", err)
	}
	if !res.Stopped || !res.UserDeleted {
		t.Errorf("unexpected flags: stopped=%v user_deleted=%v", res.Stopped, res.UserDeleted)
	}
	if len(res.Removed) == 0 || res.Removed[len(res.Removed)-1] != MarkerPath {
		t.Errorf("marker must be removed last, got Removed=%v", res.Removed)
	}
	if !env.hasCmd("/usr/sbin/userdel", "weistack") {
		t.Errorf("expected /usr/sbin/userdel weistack, got cmds: %+v", env.cmds)
	}
	for _, p := range []string{LinuxUnitPath, LinuxSocketPath, LinuxLANSocketPath, LinuxStateDir, MarkerPath} {
		if _, err := env.sys.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected %s to be gone after purge, err=%v", p, err)
		}
	}
}

func TestUninstallPurgeScanRefusesBeforeMutation(t *testing.T) {
	env := newFakeLinuxEnv(t)
	seedInstalledSystemd(t, env, true)

	// Place a stray file owned by UID 998 outside StateDir.
	env.writeFile("/tmp/stray-weistack-file", []byte("owned by 998"), 0o600)
	env.uidOverride["/tmp/stray-weistack-file"] = 998

	_, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true})
	if err == nil {
		t.Fatal("expected purge to refuse when service UID owns a file in /tmp")
	}
	var se *Error
	if !errors.As(err, &se) || se.Kind != KindData {
		t.Fatalf("err = %T (%v), want *Error KindData", err, err)
	}
	if !strings.Contains(err.Error(), "/tmp/stray-weistack-file") {
		t.Errorf("expected stray file path in error: %v", err)
	}

	// Verify NOTHING was stopped or deleted!
	if len(env.cmds) != 0 {
		t.Errorf("refused purge must run zero commands, got: %+v", env.cmds)
	}
	for _, p := range []string{LinuxUnitPath, LinuxSocketPath, LinuxLANSocketPath, LinuxStateDir, MarkerPath} {
		if _, err := env.sys.Lstat(p); err != nil {
			t.Errorf("refused purge must keep %s, got err=%v", p, err)
		}
	}
}

func TestUninstallLaunchdPurgeAndPrivateScan(t *testing.T) {
	t.Run("private-scan-catches-stray", func(t *testing.T) {
		env := newFakeLinuxEnv(t)
		seedInstalledLaunchd(t, env)

		env.writeFile("/private/tmp/stray-darwin", []byte("x"), 0o600)
		env.uidOverride["/private/tmp/stray-darwin"] = 850

		_, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true})
		if err == nil {
			t.Fatal("expected purge to catch stray file in /private/tmp")
		}
		if !strings.Contains(err.Error(), "/private/tmp/stray-darwin") {
			t.Errorf("expected /private/tmp/stray-darwin in error: %v", err)
		}
		if len(env.cmds) != 0 {
			t.Errorf("expected zero commands when scan refuses, got: %+v", env.cmds)
		}
	})

	t.Run("clean-purge", func(t *testing.T) {
		env := newFakeLinuxEnv(t)
		seedInstalledLaunchd(t, env)

		res, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true})
		if err != nil {
			t.Fatalf("launchd Uninstall(-purge -yes) error: %v", err)
		}
		if !res.Stopped || !res.UserDeleted {
			t.Errorf("unexpected result: %+v", res)
		}
		wantCmds := [][]string{
			{"/bin/launchctl", "bootout", "system/" + DarwinLabel},
			{"/bin/launchctl", "disable", "system/" + DarwinLabel},
			{"/usr/bin/dscl", ".", "-delete", "/Users/_weistack"},
			{"/usr/bin/dscl", ".", "-delete", "/Groups/_weistack"},
		}
		var gotCmds [][]string
		for _, c := range env.cmds {
			gotCmds = append(gotCmds, append([]string{c.Path}, c.Args...))
		}
		if !reflect.DeepEqual(gotCmds, wantCmds) {
			t.Errorf("commands =\n%v\nwant:\n%v", gotCmds, wantCmds)
		}
		for _, p := range []string{DarwinPlistPath, DarwinStateDir, DarwinLogDir, MarkerPath} {
			if _, err := env.sys.Lstat(p); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("expected %s to be removed, err=%v", p, err)
			}
		}
	})
}

func TestUninstallPurgeDoesNotFollowSymlinks(t *testing.T) {
	env := newFakeLinuxEnv(t)
	seedInstalledSystemd(t, env, false)

	// External directory outside StateDir containing a file that MUST survive purge.
	env.mkdir("/opt/keep-dir", 0o755)
	env.writeFile("/opt/keep-dir/precious.txt", []byte("must not be deleted"), 0o644)
	env.uidOverride["/opt/keep-dir/precious.txt"] = 998

	// Symlink inside StateDir pointing to /opt/keep-dir.
	linkInsideState := env.hostPath(LinuxStateDir + "/escape-link")
	if err := os.Symlink(env.hostPath("/opt/keep-dir"), linkInsideState); err != nil {
		t.Fatal(err)
	}

	// Symlink inside /tmp pointing to /opt/keep-dir: scan must NOT follow it!
	linkInsideTmp := env.hostPath("/tmp/symlink-dir")
	if err := os.Symlink(env.hostPath("/opt/keep-dir"), linkInsideTmp); err != nil {
		t.Fatal(err)
	}

	// Also verify -xdev: a directory on a different device in /tmp containing UID 998 must not be descended into.
	env.mkdir("/tmp/other-mount", 0o755)
	env.devOverride["/tmp/other-mount"] = 2
	env.writeFile("/tmp/other-mount/on-other-dev", []byte("x"), 0o600)
	env.uidOverride["/tmp/other-mount/on-other-dev"] = 998

	if _, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true}); err != nil {
		t.Fatalf("Uninstall(-purge -yes) failed: %v", err)
	}

	// /opt/keep-dir/precious.txt must still exist!
	data, err := os.ReadFile(filepath.Join(env.hostPath("/opt/keep-dir"), "precious.txt"))
	if err != nil {
		t.Fatalf("precious file behind symlink was deleted: %v", err)
	}
	if string(data) != "must not be deleted" {
		t.Errorf("unexpected file content: %q", data)
	}
}

func TestUninstallPurgeRecordsUnreadDirs(t *testing.T) {
	env := newFakeLinuxEnv(t)
	seedInstalledSystemd(t, env, false)

	env.mkdir("/etc/secret-dir", 0o700)
	env.unreadDirs["/etc/secret-dir"] = os.ErrPermission

	res, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true})
	if err != nil {
		t.Fatalf("Uninstall should record unread dirs rather than fail: %v", err)
	}
	if !slices.Contains(res.Unread, "/etc/secret-dir") {
		t.Errorf("expected /etc/secret-dir in Unread, got: %v", res.Unread)
	}
}

func TestUninstallPrintWithoutRoot(t *testing.T) {
	env := newFakeLinuxEnv(t)
	seedInstalledSystemd(t, env, true)
	env.sys.EUID = func() int { return 1000 }

	res, plan, err := Uninstall(context.Background(), env.sys, UninstallOptions{
		Purge: true,
		Print: true,
	})
	if err != nil {
		t.Fatalf("Uninstall(-purge -print) without root failed: %v", err)
	}
	if res != nil {
		t.Fatal("expected nil result on -print")
	}
	if len(plan.Files) != 0 {
		t.Errorf("expected empty Files on uninstall -print, got %d", len(plan.Files))
	}
	wantRemove := []string{LinuxUnitPath, LinuxSocketPath, LinuxLANSocketPath, LinuxStateDir, MarkerPath}
	if !reflect.DeepEqual(plan.Remove, wantRemove) {
		t.Errorf("Remove = %v, want %v", plan.Remove, wantRemove)
	}
	if !slices.ContainsFunc(plan.Commands, func(cmd []string) bool {
		return reflect.DeepEqual(cmd, []string{"/usr/sbin/userdel", "weistack"})
	}) {
		t.Errorf("expected /usr/sbin/userdel weistack in Commands, got: %v", plan.Commands)
	}

	// Verify JSON encodes files as [] (not null).
	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"files":[]`) {
		t.Errorf("expected empty JSON array for files, got: %s", raw)
	}
	if len(env.cmds) != 0 {
		t.Errorf("-print must not run commands, got: %+v", env.cmds)
	}
}

func TestUninstallRefusesUntrustedMarkerFields(t *testing.T) {
	t.Run("systemd", func(t *testing.T) {
		cases := []struct {
			name   string
			opts   UninstallOptions
			mutate func(*Marker)
		}{
			{
				name: "state_dir root on purge",
				opts: UninstallOptions{Purge: true, Yes: true},
				mutate: func(m *Marker) {
					m.StateDir = "/"
				},
			},
			{
				name: "non-empty log_dir on linux purge",
				opts: UninstallOptions{Purge: true, Yes: true},
				mutate: func(m *Marker) {
					m.LogDir = "/var/log"
				},
			},
			{
				name: "foreign file on plain uninstall",
				opts: UninstallOptions{},
				mutate: func(m *Marker) {
					m.Files = append(m.Files, "/etc/foreign.conf")
				},
			},
			{
				name: "foreign file on purge",
				opts: UninstallOptions{Purge: true, Yes: true},
				mutate: func(m *Marker) {
					m.Files = append(m.Files, "/etc/foreign.conf")
				},
			},
			{
				name: "foreign user on purge",
				opts: UninstallOptions{Purge: true, Yes: true},
				mutate: func(m *Marker) {
					m.User = "root"
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				env := newFakeLinuxEnv(t)
				m := seedInstalledSystemd(t, env, true)
				env.writeFile("/etc/foreign.conf", []byte("keep me"), 0o644)

				tc.mutate(&m)
				raw, err := m.Marshal()
				if err != nil {
					t.Fatal(err)
				}
				env.writeFile(MarkerPath, raw, 0o644)

				_, _, err = Uninstall(context.Background(), env.sys, tc.opts)
				if err == nil {
					t.Fatalf("Uninstall() succeeded for %s, want KindData error", tc.name)
				}
				var se *Error
				if !errors.As(err, &se) || se.Kind != KindData {
					t.Fatalf("err = %T (%v), want *Error KindData", err, err)
				}
				if len(env.cmds) != 0 {
					t.Errorf("refused uninstall ran commands: %+v", env.cmds)
				}
				for _, p := range []string{LinuxUnitPath, LinuxSocketPath, LinuxLANSocketPath, LinuxStateDir, MarkerPath, "/etc/foreign.conf"} {
					if _, statErr := env.sys.Lstat(p); statErr != nil {
						t.Errorf("refused uninstall removed %s: %v", p, statErr)
					}
				}
			})
		}
	})

	t.Run("launchd", func(t *testing.T) {
		cases := []struct {
			name   string
			opts   UninstallOptions
			mutate func(*Marker)
		}{
			{
				name: "state_dir root on purge",
				opts: UninstallOptions{Purge: true, Yes: true},
				mutate: func(m *Marker) {
					m.StateDir = "/"
				},
			},
			{
				name: "wrong log_dir on purge",
				opts: UninstallOptions{Purge: true, Yes: true},
				mutate: func(m *Marker) {
					m.LogDir = "/Library/Logs"
				},
			},
			{
				name: "foreign file on plain uninstall",
				opts: UninstallOptions{},
				mutate: func(m *Marker) {
					m.Files = append(m.Files, "/Library/LaunchDaemons/com.other.plist")
				},
			},
			{
				name: "foreign user on purge",
				opts: UninstallOptions{Purge: true, Yes: true},
				mutate: func(m *Marker) {
					m.User = "admin"
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				env := newFakeLinuxEnv(t)
				m := seedInstalledLaunchd(t, env)
				env.writeFile("/Library/LaunchDaemons/com.other.plist", []byte("keep me"), 0o644)

				tc.mutate(&m)
				raw, err := m.Marshal()
				if err != nil {
					t.Fatal(err)
				}
				env.writeFile(MarkerPath, raw, 0o644)

				_, _, err = Uninstall(context.Background(), env.sys, tc.opts)
				if err == nil {
					t.Fatalf("Uninstall() succeeded for %s, want KindData error", tc.name)
				}
				var se *Error
				if !errors.As(err, &se) || se.Kind != KindData {
					t.Fatalf("err = %T (%v), want *Error KindData", err, err)
				}
				if len(env.cmds) != 0 {
					t.Errorf("refused uninstall ran commands: %+v", env.cmds)
				}
				for _, p := range []string{DarwinPlistPath, DarwinStateDir, DarwinLogDir, MarkerPath, "/Library/LaunchDaemons/com.other.plist"} {
					if _, statErr := env.sys.Lstat(p); statErr != nil {
						t.Errorf("refused uninstall removed %s: %v", p, statErr)
					}
				}
			})
		}
	})
}
