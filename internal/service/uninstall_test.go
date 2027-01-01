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
		files = append(files, LinuxLANSocketPath, LinuxApprovalsSocketPath)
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
	env.writeFile("/usr/bin/sudo", []byte("#!/bin/sh\n"), 0o511)
	env.writeFile("/usr/bin/getconf", []byte("#!/bin/sh\n"), 0o755)
	env.darwinUserDir = "/var/folders/zz/weistackuserhash/0/"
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
	for _, f := range []string{LinuxUnitPath, LinuxSocketPath, LinuxLANSocketPath, LinuxApprovalsSocketPath} {
		if !slices.Contains(res.Removed, f) {
			t.Errorf("expected %s in Removed: %v", f, res.Removed)
		}
		if _, err := env.sys.ReadFile(f); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected %s to be deleted", f)
		}
	}
	if !env.hasCmd("/usr/bin/systemctl", "disable", "--now", "weistack-approvals.socket") {
		t.Errorf("the approvals socket still runs: %+v", env.cmds)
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
	for _, want := range []string{LinuxUnitPath, LinuxSocketPath, LinuxLANSocketPath, LinuxApprovalsSocketPath, LinuxStateDir, MarkerPath} {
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
	for _, p := range []string{LinuxUnitPath, LinuxSocketPath, LinuxLANSocketPath, LinuxApprovalsSocketPath, LinuxStateDir, MarkerPath} {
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
	for _, p := range []string{LinuxUnitPath, LinuxSocketPath, LinuxLANSocketPath, LinuxApprovalsSocketPath, LinuxStateDir, MarkerPath} {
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
		wantCmds := [][]string{
			{"/usr/bin/sudo", "-n", "-u", "_weistack", "--", "/usr/bin/getconf", "DARWIN_USER_DIR"},
		}
		var gotCmds [][]string
		for _, c := range env.cmds {
			gotCmds = append(gotCmds, append([]string{c.Path}, c.Args...))
		}
		if !reflect.DeepEqual(gotCmds, wantCmds) {
			t.Errorf("expected only read-only getconf lookup when scan refuses, got: %v", gotCmds)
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
			{"/usr/bin/sudo", "-n", "-u", "_weistack", "--", "/usr/bin/getconf", "DARWIN_USER_DIR"},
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

	// External directory outside StateDir containing a root-owned file that MUST survive purge.
	env.mkdir("/opt/keep-dir", 0o755)
	env.writeFile("/opt/keep-dir/precious.txt", []byte("must not be deleted"), 0o644)

	// Symlink inside StateDir pointing to /opt/keep-dir.
	linkInsideState := env.hostPath(LinuxStateDir + "/escape-link")
	if err := os.Symlink(env.hostPath("/opt/keep-dir"), linkInsideState); err != nil {
		t.Fatal(err)
	}

	// Directory on another device (not in mount list) containing UID 998:
	// neither symlink nor -xdev crossing may descend into it.
	env.mkdir("/tmp/other-mount", 0o755)
	env.devOverride["/tmp/other-mount"] = 2
	env.writeFile("/tmp/other-mount/on-other-dev", []byte("x"), 0o600)
	env.uidOverride["/tmp/other-mount/on-other-dev"] = 998

	// Symlink inside /tmp pointing to /tmp/other-mount: scan must NOT follow it!
	linkInsideTmp := env.hostPath("/tmp/symlink-dir")
	if err := os.Symlink(env.hostPath("/tmp/other-mount"), linkInsideTmp); err != nil {
		t.Fatal(err)
	}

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

func TestUninstallPurgeUnreadRefusesUnlessOverride(t *testing.T) {
	t.Run("refuses-without-purge-unread-ok", func(t *testing.T) {
		env := newFakeLinuxEnv(t)
		seedInstalledSystemd(t, env, false)

		env.mkdir("/etc/secret-dir", 0o700)
		env.unreadDirs["/etc/secret-dir"] = os.ErrPermission

		_, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true})
		if err == nil {
			t.Fatal("expected purge to refuse on unreadable directory without -purge-unread-ok")
		}
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindData {
			t.Fatalf("err = %T (%v), want *Error KindData", err, err)
		}
		if !strings.Contains(err.Error(), "/etc/secret-dir") {
			t.Errorf("error missing /etc/secret-dir: %v", err)
		}
		if !strings.Contains(se.Hint, "-purge-unread-ok") {
			t.Errorf("hint = %q, want -purge-unread-ok", se.Hint)
		}
		if len(env.cmds) != 0 {
			t.Errorf("refused purge must run zero commands, got: %+v", env.cmds)
		}
	})

	t.Run("succeeds-with-purge-unread-ok", func(t *testing.T) {
		env := newFakeLinuxEnv(t)
		seedInstalledSystemd(t, env, false)

		env.mkdir("/etc/secret-dir", 0o700)
		env.unreadDirs["/etc/secret-dir"] = os.ErrPermission

		res, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{
			Purge:         true,
			Yes:           true,
			PurgeUnreadOK: true,
		})
		if err != nil {
			t.Fatalf("Uninstall(-purge -yes -purge-unread-ok) failed: %v", err)
		}
		if !slices.Contains(res.Unread, "/etc/secret-dir") {
			t.Errorf("expected /etc/secret-dir in Unread, got: %v", res.Unread)
		}
	})
}

func TestUninstallPurgeScanLocalMountsAndNetworkUnscanned(t *testing.T) {
	mountinfo := strings.Join([]string{
		"22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw",
		"23 22 0:21 / /proc rw,nosuid,nodev,noexec shared:2 - proc proc rw",
		"24 22 0:22 / /sys rw,nosuid,nodev,noexec shared:3 - sysfs sysfs rw",
		"25 22 0:5 / /dev rw,nosuid shared:4 - devtmpfs udev rw",
		"26 22 0:24 / /run rw,nosuid,nodev shared:5 - tmpfs tmpfs rw",
		"27 26 0:25 / /run/user/1000 rw,nosuid,nodev shared:6 - tmpfs tmpfs rw",
		"28 22 0:42 / /mnt/share rw,relatime shared:7 - nfs4 fileserver:/export rw",
		"29 22 0:43 / /mnt/with\\040space rw,relatime shared:8 - cifs //nas/share rw",
	}, "\n") + "\n"

	parsed := parseMountinfo([]byte(mountinfo))

	t.Run("catches-owned-file-under-opt", func(t *testing.T) {
		env := newFakeLinuxEnv(t)
		seedInstalledSystemd(t, env, false)
		env.sys.ListMounts = func() ([]Mount, error) {
			return []Mount{
				{MountPoint: "/", FSType: "ext4", Local: true},
				{MountPoint: "/proc", FSType: "proc", Local: true},
				{MountPoint: "/sys", FSType: "sysfs", Local: true},
				{MountPoint: "/dev", FSType: "devtmpfs", Local: true},
				{MountPoint: "/run", FSType: "tmpfs", Local: true},
			}, nil
		}
		env.mkdir("/opt/custom", 0o755)
		env.writeFile("/opt/custom/leftover", []byte("x"), 0o600)
		env.uidOverride["/opt/custom/leftover"] = 998

		// Also put a UID-998 file under /run (skipped tmpfs under /run) to verify /run is skipped.
		env.writeFile("/run/ignored", []byte("x"), 0o600)
		env.uidOverride["/run/ignored"] = 998

		_, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true})
		if err == nil {
			t.Fatal("expected purge to refuse on UID-owned file under /opt")
		}
		if !strings.Contains(err.Error(), "/opt/custom/leftover") {
			t.Errorf("error missing /opt/custom/leftover: %v", err)
		}
		if strings.Contains(err.Error(), "/run/ignored") {
			t.Errorf("tmpfs under /run should have been skipped, got: %v", err)
		}
		if len(env.cmds) != 0 {
			t.Errorf("refused purge ran commands: %+v", env.cmds)
		}
	})

	t.Run("network-mount-unscanned-refuses-then-allows-with-override", func(t *testing.T) {
		env := newFakeLinuxEnv(t)
		seedInstalledSystemd(t, env, false)
		env.sys.ListMounts = func() ([]Mount, error) { return parsed, nil }

		// If the scan ever tried to read /mnt/share it would hit this error (or find the file).
		env.mkdir("/mnt/share", 0o755)
		env.writeFile("/mnt/share/remote-file", []byte("x"), 0o600)
		env.uidOverride["/mnt/share/remote-file"] = 998
		env.unreadDirs["/mnt/share"] = errors.New("network mount should never be walked")

		// Refused without -purge-unread-ok.
		_, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true})
		if err == nil {
			t.Fatal("expected purge to refuse on unscanned network filesystems")
		}
		if !strings.Contains(err.Error(), "/mnt/share") || !strings.Contains(err.Error(), "/mnt/with space") {
			t.Errorf("error missing unscanned mounts: %v", err)
		}
		if len(env.cmds) != 0 {
			t.Errorf("refused purge ran commands: %+v", env.cmds)
		}

		// Allowed with -purge-unread-ok; network mounts reported in Unscanned, not walked.
		res, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{
			Purge:         true,
			Yes:           true,
			PurgeUnreadOK: true,
		})
		if err != nil {
			t.Fatalf("Uninstall with PurgeUnreadOK failed: %v", err)
		}
		wantUnscanned := []string{"/mnt/share", "/mnt/with space"}
		if !reflect.DeepEqual(res.Unscanned, wantUnscanned) {
			t.Errorf("Unscanned = %v, want %v", res.Unscanned, wantUnscanned)
		}
		if len(res.Unread) != 0 {
			t.Errorf("Unread = %v, want empty (network mount must not be walked)", res.Unread)
		}
		raw, err := json.Marshal(res)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"unscanned":["/mnt/share","/mnt/with space"]`) {
			t.Errorf("JSON missing unscanned array: %s", raw)
		}
		txt := FormatUninstallText(res)
		if !strings.Contains(txt, "unscanned: /mnt/share") {
			t.Errorf("text output missing unscanned line:\n%s", txt)
		}
	})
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
	wantRemove := []string{LinuxUnitPath, LinuxSocketPath, LinuxLANSocketPath, LinuxApprovalsSocketPath, LinuxStateDir, MarkerPath}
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
				for _, p := range []string{LinuxUnitPath, LinuxSocketPath, LinuxLANSocketPath, LinuxApprovalsSocketPath, LinuxStateDir, MarkerPath, "/etc/foreign.conf"} {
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

func setupDarwinFirmlinkLayout(t *testing.T, env *fakeLinuxEnv) {
	t.Helper()
	seedInstalledLaunchd(t, env)

	// Simulate macOS APFS split volumes: "/" on Dev 1, "/System/Volumes/Data" on Dev 2,
	// with "/Library" and "/private/var" firmlinked to the Data volume.
	env.sys.ListMounts = func() ([]Mount, error) {
		return []Mount{
			{MountPoint: "/", FSType: "apfs", Local: true},
			{MountPoint: "/System/Volumes/Data", FSType: "apfs", Local: true},
			{MountPoint: "/dev", FSType: "devfs", Local: true},
		}, nil
	}

	// Mirror WeiStack's state and log dirs under /System/Volumes/Data as APFS firmlinks do.
	dataStateDir := "/System/Volumes/Data" + DarwinStateDir
	dataLogDir := "/System/Volumes/Data" + DarwinLogDir
	env.mkdir(dataStateDir+"/data", 0o700)
	env.writeFile(dataStateDir+"/data/weistack.db", []byte("db"), 0o600)
	env.mkdir(dataLogDir, 0o700)
	env.writeFile(dataLogDir+"/weistack.log", []byte("log\n"), 0o600)

	env.uidOverride[dataStateDir] = 850
	env.uidOverride[dataStateDir+"/data"] = 850
	env.uidOverride[dataStateDir+"/data/weistack.db"] = 850
	env.uidOverride[dataLogDir] = 850
	env.uidOverride[dataLogDir+"/weistack.log"] = 850

	// Assign Dev 2 to the Data volume and firmlinked trees, and share inodes
	// between each firmlinked path and its /System/Volumes/Data counterpart.
	for _, p := range []string{
		"/System/Volumes/Data",
		"/System/Volumes/Data/Library",
		"/System/Volumes/Data/Library/Application Support",
		"/System/Volumes/Data/Library/Logs",
		dataStateDir,
		dataStateDir + "/data",
		dataStateDir + "/data/weistack.db",
		dataLogDir,
		dataLogDir + "/weistack.log",
		"/Library",
		"/Library/Application Support",
		"/Library/LaunchDaemons",
		"/Library/Logs",
		DarwinPlistPath,
		DarwinStateDir,
		DarwinStateDir + "/data",
		DarwinStateDir + "/data/weistack.db",
		DarwinLogDir,
		DarwinLogDir + "/weistack.log",
		"/private/var",
		"/private/var/tmp",
		"/private/etc",
		"/private/tmp",
	} {
		env.devOverride[p] = 2
	}

	env.inoOverride["/Library"] = 5000
	env.inoOverride["/System/Volumes/Data/Library"] = 5000
	env.inoOverride[DarwinStateDir] = 5001
	env.inoOverride[dataStateDir] = 5001
	env.inoOverride[DarwinLogDir] = 5002
	env.inoOverride[dataLogDir] = 5002
}

func TestUninstallDarwinPurgeFirmlinkDuplicate(t *testing.T) {
	t.Run("firmlink-duplicate-passes-without-walking-data-root", func(t *testing.T) {
		env := newFakeLinuxEnv(t)
		setupDarwinFirmlinkLayout(t, env)

		// If the scan tried to walk /System/Volumes/Data as a separate root,
		// this would mark it unread and refuse the purge.
		env.unreadDirs["/System/Volumes/Data"] = errors.New("must not walk /System/Volumes/Data separately")

		res, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true})
		if err != nil {
			t.Fatalf("Uninstall(-purge -yes) with firmlink duplicate failed: %v", err)
		}
		if !res.Stopped || !res.UserDeleted {
			t.Errorf("unexpected result: %+v", res)
		}
		if len(res.Unread) != 0 {
			t.Errorf("expected no unread dirs, got: %v", res.Unread)
		}
	})

	t.Run("firmlink-stray-reported-once-under-user-path", func(t *testing.T) {
		env := newFakeLinuxEnv(t)
		setupDarwinFirmlinkLayout(t, env)

		env.writeFile("/Library/stray-file", []byte("x"), 0o600)
		env.writeFile("/System/Volumes/Data/Library/stray-file", []byte("x"), 0o600)
		env.uidOverride["/Library/stray-file"] = 850
		env.uidOverride["/System/Volumes/Data/Library/stray-file"] = 850
		env.devOverride["/Library/stray-file"] = 2
		env.devOverride["/System/Volumes/Data/Library/stray-file"] = 2
		env.inoOverride["/Library/stray-file"] = 5099
		env.inoOverride["/System/Volumes/Data/Library/stray-file"] = 5099

		_, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true})
		if err == nil {
			t.Fatal("expected purge to refuse on stray file under /Library")
		}
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindData {
			t.Fatalf("err = %T (%v), want *Error KindData", err, err)
		}
		if !strings.Contains(err.Error(), "/Library/stray-file") {
			t.Errorf("expected /Library/stray-file in error: %v", err)
		}
		if strings.Contains(err.Error(), "/System/Volumes/Data/") {
			t.Errorf("error must report user path, not /System/Volumes/Data: %v", err)
		}
	})

	t.Run("skip-by-identity-on-second-mount", func(t *testing.T) {
		env := newFakeLinuxEnv(t)
		seedInstalledLaunchd(t, env)

		// Second local mount exposes the same state_dir and log_dir by (dev, ino)
		// under different paths (not /System/Volumes/Data).
		env.sys.ListMounts = func() ([]Mount, error) {
			return []Mount{
				{MountPoint: "/", FSType: "apfs", Local: true},
				{MountPoint: "/mnt/mirror", FSType: "apfs", Local: true},
			}, nil
		}
		env.mkdir("/mnt/mirror/state/data", 0o700)
		env.writeFile("/mnt/mirror/state/data/weistack.db", []byte("db"), 0o600)
		env.mkdir("/mnt/mirror/logs", 0o700)
		env.writeFile("/mnt/mirror/logs/weistack.log", []byte("log\n"), 0o600)

		env.uidOverride["/mnt/mirror/state"] = 850
		env.uidOverride["/mnt/mirror/state/data"] = 850
		env.uidOverride["/mnt/mirror/state/data/weistack.db"] = 850
		env.uidOverride["/mnt/mirror/logs"] = 850
		env.uidOverride["/mnt/mirror/logs/weistack.log"] = 850

		env.devOverride["/mnt/mirror"] = 3
		env.devOverride["/mnt/mirror/state"] = 1
		env.devOverride["/mnt/mirror/logs"] = 1
		env.inoOverride[DarwinStateDir] = 6001
		env.inoOverride["/mnt/mirror/state"] = 6001
		env.inoOverride[DarwinLogDir] = 6002
		env.inoOverride["/mnt/mirror/logs"] = 6002

		res, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true})
		if err != nil {
			t.Fatalf("Uninstall(-purge -yes) failed when state/log dirs appeared under second path: %v", err)
		}
		if !res.UserDeleted {
			t.Errorf("expected UserDeleted=true, got %+v", res)
		}
	})
}

func TestUninstallDarwinPurgeUserFoldersDir(t *testing.T) {
	env := newFakeLinuxEnv(t)
	seedInstalledLaunchd(t, env)

	userFolder := "/private/var/folders/zz/weistackuserhash"
	for _, sub := range []string{"0", "C", "T", "X"} {
		dir := userFolder + "/" + sub
		env.mkdir(dir, 0o700)
		env.writeFile(dir+"/item", []byte("data"), 0o600)
		env.uidOverride[dir] = 850
		env.uidOverride[dir+"/item"] = 850
	}
	// Parent container dir is root-owned on macOS (0755); subdirectories belong to _weistack.
	env.uidOverride[userFolder] = 0

	var folderGoneBeforeDSCL bool
	env.failCmd = func(cmdPath string, args []string) ([]byte, []byte, error, bool) {
		if cmdPath == "/usr/bin/dscl" && len(args) >= 3 && args[1] == "-delete" && args[2] == "/Users/_weistack" {
			_, err := env.sys.Lstat(userFolder)
			folderGoneBeforeDSCL = errors.Is(err, os.ErrNotExist)
		}
		return nil, nil, nil, false
	}

	res, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true})
	if err != nil {
		t.Fatalf("Uninstall(-purge -yes) with macOS var/folders dir failed: %v", err)
	}
	if !res.UserDeleted {
		t.Errorf("expected UserDeleted=true, got %+v", res)
	}
	if !folderGoneBeforeDSCL {
		t.Error("expected user var/folders directory to be removed before dscl deletes the user")
	}
	if !slices.Contains(res.Removed, userFolder) {
		t.Errorf("expected %s in Removed, got: %v", userFolder, res.Removed)
	}
	if _, err := env.sys.Lstat(userFolder); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected %s to be removed, err=%v", userFolder, err)
	}
	if _, err := env.sys.Lstat("/private/var/folders/zz"); err != nil {
		t.Errorf("parent bucket /private/var/folders/zz must remain, err=%v", err)
	}

	// Verify getconf ran with FixedToolEnv via absolute paths.
	var foundGetconf bool
	for _, c := range env.cmds {
		if c.Path == "/usr/bin/sudo" &&
			reflect.DeepEqual(c.Args, []string{"-n", "-u", "_weistack", "--", "/usr/bin/getconf", "DARWIN_USER_DIR"}) {
			foundGetconf = true
			if !reflect.DeepEqual(c.Env, FixedToolEnv) {
				t.Errorf("getconf env = %v, want %v", c.Env, FixedToolEnv)
			}
		}
	}
	if !foundGetconf {
		t.Errorf("expected sudo getconf DARWIN_USER_DIR command, got: %+v", env.cmds)
	}
}

func TestUninstallDarwinPurgeRefusesOtherVarFolders(t *testing.T) {
	env := newFakeLinuxEnv(t)
	seedInstalledLaunchd(t, env)

	// User's own var/folders directory.
	ownFolder := "/private/var/folders/zz/weistackuserhash"
	env.mkdir(ownFolder+"/0", 0o700)
	env.uidOverride[ownFolder+"/0"] = 850

	// A file owned by _weistack under a DIFFERENT var/folders/<xx>/<hash> directory.
	otherFile := "/private/var/folders/ab/otheruserhash/T/stray.tmp"
	env.writeFile(otherFile, []byte("stray"), 0o600)
	env.uidOverride[otherFile] = 850

	_, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true})
	if err == nil {
		t.Fatal("expected purge to refuse on file owned by _weistack in another var/folders directory")
	}
	var se *Error
	if !errors.As(err, &se) || se.Kind != KindData {
		t.Fatalf("err = %T (%v), want *Error KindData", err, err)
	}
	if !strings.Contains(err.Error(), otherFile) {
		t.Errorf("expected %s in error: %v", otherFile, err)
	}
	if strings.Contains(err.Error(), ownFolder) {
		t.Errorf("own var/folders dir %s should not be reported: %v", ownFolder, err)
	}

	// Verify no destructive commands ran and nothing was deleted.
	for _, c := range env.cmds {
		if c.Path == "/bin/launchctl" || c.Path == "/usr/bin/dscl" {
			t.Errorf("refused purge must not run %s %v", c.Path, c.Args)
		}
	}
	for _, p := range []string{DarwinPlistPath, DarwinStateDir, DarwinLogDir, ownFolder, otherFile, MarkerPath} {
		if _, statErr := env.sys.Lstat(p); statErr != nil {
			t.Errorf("refused purge must keep %s, err=%v", p, statErr)
		}
	}
}

func TestUninstallDarwinPurgeRefusesGetconfFailure(t *testing.T) {
	t.Run("command-error", func(t *testing.T) {
		env := newFakeLinuxEnv(t)
		seedInstalledLaunchd(t, env)
		env.failCmd = func(cmdPath string, _ []string) ([]byte, []byte, error, bool) {
			if cmdPath == "/usr/bin/sudo" {
				return nil, []byte("getconf: no such configuration parameter"), errors.New("exit status 1"), true
			}
			return nil, nil, nil, false
		}

		_, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true})
		if err == nil {
			t.Fatal("expected purge to refuse when getconf DARWIN_USER_DIR fails")
		}
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindData {
			t.Fatalf("err = %T (%v), want *Error KindData", err, err)
		}
		if !strings.Contains(err.Error(), "DARWIN_USER_DIR") {
			t.Errorf("expected clear DARWIN_USER_DIR message, got: %v", err)
		}
		for _, c := range env.cmds {
			if c.Path == "/bin/launchctl" || c.Path == "/usr/bin/dscl" {
				t.Errorf("refused purge must not run %s %v", c.Path, c.Args)
			}
		}
		for _, p := range []string{DarwinPlistPath, DarwinStateDir, DarwinLogDir, MarkerPath} {
			if _, statErr := env.sys.Lstat(p); statErr != nil {
				t.Errorf("refused purge must keep %s, err=%v", p, statErr)
			}
		}
	})

	t.Run("unexpected-output", func(t *testing.T) {
		for _, bad := range []string{"", "undefined", "/tmp/other/0", "/var/folders/zz/0", "/var/folders/zz/../etc/0"} {
			env := newFakeLinuxEnv(t)
			seedInstalledLaunchd(t, env)
			env.failCmd = func(cmdPath string, _ []string) ([]byte, []byte, error, bool) {
				if cmdPath == "/usr/bin/sudo" {
					return []byte(bad + "\n"), nil, nil, true
				}
				return nil, nil, nil, false
			}

			_, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true})
			if err == nil {
				t.Fatalf("expected purge to refuse invalid getconf output %q", bad)
			}
			var se *Error
			if !errors.As(err, &se) || se.Kind != KindData {
				t.Fatalf("output %q: err = %T (%v), want *Error KindData", bad, err, err)
			}
		}
	})

	t.Run("wrong-owner-user-dir", func(t *testing.T) {
		env := newFakeLinuxEnv(t)
		seedInstalledLaunchd(t, env)

		wrongFolder := "/private/var/folders/zz/rootuserhash"
		env.mkdir(wrongFolder+"/0", 0o700)
		env.uidOverride[wrongFolder+"/0"] = 0 // owned by root, not _weistack (850)
		env.darwinUserDir = "/var/folders/zz/rootuserhash/0/"

		_, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true})
		if err == nil {
			t.Fatal("expected purge to refuse when DARWIN_USER_DIR is not owned by the service user")
		}
		var se *Error
		if !errors.As(err, &se) || se.Kind != KindData {
			t.Fatalf("err = %T (%v), want *Error KindData", err, err)
		}
		if _, statErr := env.sys.Lstat(wrongFolder); statErr != nil {
			t.Errorf("refused purge must not delete %s, err=%v", wrongFolder, statErr)
		}
	})
}

func TestUninstallApprovalsFiles(t *testing.T) {
	t.Run("linux-without-purge-keeps-both", func(t *testing.T) {
		env := newFakeLinuxEnv(t)
		seedInstalledSystemd(t, env, false)
		env.writeFile(ApprovalsPath, []byte("{\"format\":1}\n"), 0o644)
		dropIn, err := RenderSystemdApprovalsDropIn("/usr/local/bin/weistack")
		if err != nil {
			t.Fatal(err)
		}
		env.writeFile(LinuxApprovalsDropIn, dropIn, 0o644)

		res, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{})
		if err != nil {
			t.Fatalf("Uninstall() error: %v", err)
		}
		for _, p := range []string{ApprovalsPath, LinuxApprovalsDropIn, MarkerPath} {
			if _, statErr := env.sys.Lstat(p); statErr != nil {
				t.Errorf("standard uninstall must keep %s, err=%v", p, statErr)
			}
			if !slices.Contains(res.Kept, p) {
				t.Errorf("expected %s in Kept: %v", p, res.Kept)
			}
		}
	})

	t.Run("linux-purge-removes-both-and-empty-dropin-dir", func(t *testing.T) {
		env := newFakeLinuxEnv(t)
		seedInstalledSystemd(t, env, false)
		env.writeFile(ApprovalsPath, []byte("{\"format\":1}\n"), 0o644)
		dropIn, err := RenderSystemdApprovalsDropIn("/usr/local/bin/weistack")
		if err != nil {
			t.Fatal(err)
		}
		env.writeFile(LinuxApprovalsDropIn, dropIn, 0o644)

		_, plan, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Print: true})
		if err != nil {
			t.Fatalf("Uninstall(-purge -print) error: %v", err)
		}
		for _, p := range []string{LinuxApprovalsDropIn, ApprovalsPath, MarkerPath} {
			if !slices.Contains(plan.Remove, p) {
				t.Errorf("-purge -print missing %s: %v", p, plan.Remove)
			}
		}

		res, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true})
		if err != nil {
			t.Fatalf("Uninstall(-purge -yes) error: %v", err)
		}
		if len(res.Removed) == 0 || res.Removed[len(res.Removed)-1] != MarkerPath {
			t.Errorf("marker must be removed last, got Removed=%v", res.Removed)
		}
		for _, p := range []string{LinuxApprovalsDropIn, "/etc/systemd/system/weistack.service.d", ApprovalsPath, MarkerPath, MarkerDir} {
			if _, statErr := env.sys.Lstat(p); !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("expected %s to be removed, err=%v", p, statErr)
			}
		}
		for _, p := range []string{LinuxApprovalsDropIn, ApprovalsPath} {
			if !slices.Contains(res.Removed, p) {
				t.Errorf("expected %s in Removed: %v", p, res.Removed)
			}
		}
	})

	t.Run("linux-purge-keeps-nonempty-dropin-dir", func(t *testing.T) {
		env := newFakeLinuxEnv(t)
		seedInstalledSystemd(t, env, false)
		env.writeFile(ApprovalsPath, []byte("{\"format\":1}\n"), 0o644)
		dropIn, err := RenderSystemdApprovalsDropIn("/usr/local/bin/weistack")
		if err != nil {
			t.Fatal(err)
		}
		env.writeFile(LinuxApprovalsDropIn, dropIn, 0o644)
		otherConf := "/etc/systemd/system/weistack.service.d/custom.conf"
		env.writeFile(otherConf, []byte("[Service]\nEnvironment=FOO=1\n"), 0o644)

		notes := MarkerDir + "/notes.txt"
		env.writeFile(notes, []byte("mine\n"), 0o644)
		if _, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true}); err != nil {
			t.Fatalf("Uninstall(-purge -yes) error: %v", err)
		}
		for _, p := range []string{LinuxApprovalsDropIn, ApprovalsPath, MarkerPath} {
			if _, statErr := env.sys.Lstat(p); !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("expected %s to be removed, err=%v", p, statErr)
			}
		}
		if _, statErr := env.sys.Lstat("/etc/systemd/system/weistack.service.d"); statErr != nil {
			t.Errorf("non-empty drop-in dir must remain, err=%v", statErr)
		}
		if _, statErr := env.sys.Lstat(otherConf); statErr != nil {
			t.Errorf("other drop-in %s must remain, err=%v", otherConf, statErr)
		}
		if !env.has(notes) {
			t.Errorf("a person's own %s must remain", notes)
		}
	})

	t.Run("darwin-purge-removes-witness", func(t *testing.T) {
		env := newFakeLinuxEnv(t)
		seedInstalledLaunchd(t, env)
		env.writeFile(ApprovalsPath, []byte("{\"format\":1}\n"), 0o644)

		res, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true})
		if err != nil {
			t.Fatalf("darwin Uninstall(-purge -yes) error: %v", err)
		}
		if _, statErr := env.sys.Lstat(ApprovalsPath); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("expected %s to be removed on macOS purge, err=%v", ApprovalsPath, statErr)
		}
		if !slices.Contains(res.Removed, ApprovalsPath) {
			t.Errorf("expected %s in Removed: %v", ApprovalsPath, res.Removed)
		}
		if res.Removed[len(res.Removed)-1] != MarkerPath {
			t.Errorf("marker must be removed last, got Removed=%v", res.Removed)
		}
	})
}

// A purge that stopped can be run again, wherever it stopped.
func TestPurgeCanBeRepeated(t *testing.T) {
	seed := func(t *testing.T) *fakeLinuxEnv {
		env := newFakeLinuxEnv(t)
		seedInstalledSystemd(t, env, false)
		env.writeFile(ApprovalsPath, []byte(approvalsWitnessContent), 0o644)
		env.writeFile(LinuxApprovalsDropIn, []byte(dropInFor(t, "/usr/local/bin/weistack")), 0o644)
		return env
	}
	userGone := func(env *fakeLinuxEnv) *bool {
		gone := new(bool)
		env.failCmd = func(cmdPath string, _ []string) ([]byte, []byte, error, bool) {
			if cmdPath != "/usr/sbin/userdel" {
				return nil, nil, nil, false
			}
			if *gone {
				return nil, []byte("userdel: user 'weistack' does not exist\n"), errors.New("exit status 6"), true
			}
			*gone = true
			return nil, nil, nil, true
		}
		return gone
	}
	purge := func(env *fakeLinuxEnv) (*UninstallResult, error) {
		res, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true})
		return res, err
	}
	wantAllGone := func(t *testing.T, env *fakeLinuxEnv) {
		t.Helper()
		for _, p := range []string{MarkerPath, ApprovalsPath, approvalsDropInDir, LinuxStateDir} {
			if env.has(p) {
				t.Errorf("%s is left", p)
			}
		}
	}

	for _, blocked := range []string{LinuxApprovalsDropIn, ApprovalsPath} {
		t.Run("a directory at "+blocked, func(t *testing.T) {
			env := seed(t)
			gone := userGone(env)
			if err := os.Remove(env.hostPath(blocked)); err != nil {
				t.Fatal(err)
			}
			env.mkdir(blocked, 0o755)
			if _, err := purge(env); err == nil {
				t.Fatal("the purge removed a directory")
			}
			if *gone || !env.has(MarkerPath) {
				t.Errorf("user gone %v, marker there %v; want neither removed", *gone, env.has(MarkerPath))
			}
			if err := os.Remove(env.hostPath(blocked)); err != nil {
				t.Fatal(err)
			}
			if _, err := purge(env); err != nil {
				t.Fatalf("again: %v", err)
			}
			wantAllGone(t, env)
		})
	}
	t.Run("the marker stays", func(t *testing.T) {
		env := seed(t)
		userGone(env)
		remove, fail := env.sys.Remove, true
		env.sys.Remove = func(p string) error {
			if p == MarkerPath && fail {
				return errors.New("read-only filesystem")
			}
			return remove(p)
		}
		if _, err := purge(env); err == nil {
			t.Fatal("no error")
		}
		fail = false
		res, err := purge(env)
		if err != nil {
			t.Fatalf("again: %v", err)
		}
		if res.UserDeleted {
			t.Error("it says that it deleted a user who was gone")
		}
		wantAllGone(t, env)
	})
	t.Run("another failure of userdel stops it", func(t *testing.T) {
		env := seed(t)
		env.failCmd = func(cmdPath string, _ []string) ([]byte, []byte, error, bool) {
			return nil, []byte("userdel: user weistack is currently used by process 7\n"), errors.New("exit status 8"), cmdPath == "/usr/sbin/userdel"
		}
		if _, err := purge(env); err == nil || !strings.Contains(err.Error(), "currently used") || !env.has(MarkerPath) {
			t.Errorf("%v, marker there %v", err, env.has(MarkerPath))
		}
	})
}

func TestPurgeAndTheDropInDir(t *testing.T) {
	for _, tc := range []struct {
		name            string
		witness, dropIn bool
		left            bool
		reloads         int
	}{
		{"both files", true, true, false, 2},
		{"a person removed approvals.conf", true, false, false, 1},
		{"approvals never used", false, false, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newFakeLinuxEnv(t)
			seedInstalledSystemd(t, env, false)
			env.mkdir(approvalsDropInDir, 0o755)
			if tc.witness {
				env.writeFile(ApprovalsPath, []byte(approvalsWitnessContent), 0o644)
			}
			if tc.dropIn {
				env.writeFile(LinuxApprovalsDropIn, []byte(dropInFor(t, "/usr/local/bin/weistack")), 0o644)
			}
			if _, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true}); err != nil {
				t.Fatal(err)
			}
			if env.has(approvalsDropInDir) != tc.left {
				t.Errorf("the directory is there: %v, want %v", env.has(approvalsDropInDir), tc.left)
			}
			reloads := 0
			for _, c := range env.cmds {
				if slices.Equal(c.Args, []string{"daemon-reload"}) {
					reloads++
				}
			}
			if reloads != tc.reloads {
				t.Errorf("%d reloads, want %d", reloads, tc.reloads)
			}
		})
	}
}

// TestPurgeLeavesAPersonsDropInDir: without approvals, a purge does not
// look at weistack.service.d, so nothing about it can stop the purge.
func TestPurgeLeavesAPersonsDropInDir(t *testing.T) {
	for name, set := range map[string]func(*testing.T, *fakeLinuxEnv){
		"writable by a group": func(_ *testing.T, env *fakeLinuxEnv) { env.mkdir(approvalsDropInDir, 0o775) },
		"a symlink": func(t *testing.T, env *fakeLinuxEnv) {
			env.mkdir("/srv/dropins", 0o755)
			if err := os.Symlink(env.hostPath("/srv/dropins"), env.hostPath(approvalsDropInDir)); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := newFakeLinuxEnv(t)
			seedInstalledSystemd(t, env, false)
			set(t, env)
			if _, _, err := Uninstall(context.Background(), env.sys, UninstallOptions{Purge: true, Yes: true}); err != nil {
				t.Fatal(err)
			}
			if !env.has(approvalsDropInDir) || env.has(MarkerPath) {
				t.Errorf("the directory is there: %v, the marker: %v", env.has(approvalsDropInDir), env.has(MarkerPath))
			}
		})
	}
}
