package doctor

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"github.com/victor-akande/weistack/internal/service"
)

func isolatedLinuxFake(lan bool) *fakeSystem {
	fs := newFakeFS()
	fs.addDir("/var/lib/weistack", 0o700, 999, 999)
	fs.addDir("/var/lib/weistack/tls", 0o700, 999, 999)
	fs.addFile("/var/lib/weistack/tls/ca-key.pem", 0o600, 999, 999, []byte("secret-ca"))
	if lan {
		fs.addFile("/var/lib/weistack/tls/lan-ca-key.pem", 0o600, 999, 999, []byte("secret-lan"))
	}
	fs.addFile("/var/lib/weistack/tls/admin-credentials.json", 0o600, 999, 999, []byte("secret-admin"))
	fs.addDir("/var/lib/weistack/data", 0o700, 999, 999)
	fs.addFile("/var/lib/weistack/data/vault-key.json", 0o600, 999, 999, []byte("secret-vault"))
	fs.addFile("/var/lib/weistack/data/weistack.db", 0o600, 999, 999, []byte("secret-db"))
	fs.addFile("/proc/sys/kernel/core_pattern", 0o644, 0, 0, []byte("|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h\n"))
	fs.addDir("/var/lib/systemd/coredump", 0o755, 0, 0)

	proc := newFakeProc(1001, "alice")
	proc.addProcess(4321, 999)

	runner := newFakeRun()
	runner.set("systemctl show -p LimitCORE weistack.service", "LimitCORE=0\n", "", nil)

	return &fakeSystem{
		goos:   "linux",
		fs:     fs,
		proc:   proc,
		runner: runner,
		marker: service.Marker{
			Format:   service.MarkerFormat,
			Platform: service.PlatformSystemd,
			User:     service.LinuxUser,
			UID:      999,
			GID:      999,
			StateDir: service.LinuxStateDir,
			Port:     8780,
			LAN:      lan,
		},
	}
}

func isolatedDarwinFake(lan bool) *fakeSystem {
	stateDir := service.DarwinStateDir
	fs := newFakeFS()
	fs.addDir(stateDir, 0o700, 499, 499)
	fs.addDir(stateDir+"/tls", 0o700, 499, 499)
	fs.addFile(stateDir+"/tls/ca-key.pem", 0o600, 499, 499, []byte("secret-ca"))
	if lan {
		fs.addFile(stateDir+"/tls/lan-ca-key.pem", 0o600, 499, 499, []byte("secret-lan"))
	}
	fs.addFile(stateDir+"/tls/admin-credentials.json", 0o600, 499, 499, []byte("secret-admin"))
	fs.addDir(stateDir+"/data", 0o700, 499, 499)
	fs.addFile(stateDir+"/data/vault-key.json", 0o600, 499, 499, []byte("secret-vault"))
	fs.addFile(stateDir+"/data/weistack.db", 0o600, 499, 499, []byte("secret-db"))
	fs.addDir("/cores", 0o775, 0, 80)

	marker := service.Marker{
		Format:   service.MarkerFormat,
		Platform: service.PlatformLaunchd,
		User:     service.DarwinUser,
		UID:      499,
		GID:      499,
		StateDir: stateDir,
		LogDir:   service.DarwinLogDir,
		Binary:   "/usr/local/libexec/weistack/weistack",
		Port:     8780,
		LAN:      lan,
	}
	plist, err := service.RenderLaunchdPlist(marker)
	if err != nil {
		panic(err)
	}
	fs.addFile(service.DarwinPlistPath, 0o644, 0, 0, plist)

	proc := newFakeProc(501, "alice")
	runner := newFakeRun()
	runner.set("ps -E -p 4321", "  PID TTY           TIME CMD\n 4321 ??         0:01.00 /usr/local/libexec/weistack/weistack -persist -iam=enforce\n", "", nil)
	runner.set("ps -o uid= -p 4321", "  499\n", "", nil)

	return &fakeSystem{
		goos:   "darwin",
		fs:     fs,
		proc:   proc,
		runner: runner,
		marker: marker,
	}
}

func findCheck(t *testing.T, checks []Check, id string) Check {
	t.Helper()
	for _, c := range checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("check %q not found in %+v", id, checks)
	return Check{}
}

func hasCheck(checks []Check, id string) bool {
	for _, c := range checks {
		if c.ID == id {
			return true
		}
	}
	return false
}

func TestDirectChecksAllPassLinuxAndDarwin(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		sys  *fakeSystem
		lan  bool
	}{
		{"linux/no-lan", isolatedLinuxFake(false), false},
		{"linux/lan", isolatedLinuxFake(true), true},
		{"darwin/no-lan", isolatedDarwinFake(false), false},
		{"darwin/lan", isolatedDarwinFake(true), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			health := Health{ServerView: LevelChecked, SeparatedUser: true, PID: 4321}
			m, mErr := tc.sys.ReadMarker()
			checks := runDirectChecks(context.Background(), tc.sys, health, m, mErr)
			if tc.lan != hasCheck(checks, "lan-ca-key-open") {
				t.Fatalf("lan-ca-key-open present = %v, want %v", hasCheck(checks, "lan-ca-key-open"), tc.lan)
			}
			for _, c := range checks {
				if c.Status != StatusPass {
					t.Errorf("check %s = %s (%s), want pass", c.ID, c.Status, c.Detail)
				}
				if c.Fix != "" {
					t.Errorf("passing check %s has non-empty fix %q", c.ID, c.Fix)
				}
			}
		})
	}
}

func TestCheckCAKeyOpen(t *testing.T) {
	t.Parallel()

	t.Run("pass on EACCES", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		m, _ := sys.ReadMarker()
		c := checkCAKeyOpen(sys, m, nil)
		if c.Status != StatusPass || !strings.Contains(c.Detail, "/var/lib/weistack/tls/ca-key.pem") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("fail when open succeeds", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.fs.addDir("/var/lib/weistack", 0o755, 999, 999)
		sys.fs.addDir("/var/lib/weistack/tls", 0o755, 999, 999)
		sys.fs.addFile("/var/lib/weistack/tls/ca-key.pem", 0o644, 999, 999, []byte("secret"))
		m, _ := sys.ReadMarker()
		c := checkCAKeyOpen(sys, m, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "opened") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("fail cannot run when missing", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.fs.addDir("/var/lib/weistack", 0o755, 999, 999)
		sys.fs.addDir("/var/lib/weistack/tls", 0o755, 999, 999)
		delete(sys.fs.files, "/var/lib/weistack/tls/ca-key.pem")
		m, _ := sys.ReadMarker()
		c := checkCAKeyOpen(sys, m, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v", c)
		}
	})
}

func TestCheckLANCAKeyOpen(t *testing.T) {
	t.Parallel()

	t.Run("omitted when not present and marker LAN false", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		m, _ := sys.ReadMarker()
		if _, ok := checkLANCAKeyOpen(sys, m, nil); ok {
			t.Fatal("expected lan-ca-key-open to be omitted")
		}
	})

	t.Run("pass when present behind 0700 state dir and marker LAN true", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(true)
		m, _ := sys.ReadMarker()
		c, ok := checkLANCAKeyOpen(sys, m, nil)
		if !ok || c.Status != StatusPass {
			t.Fatalf("got (%+v, %v), want pass", c, ok)
		}
	})

	t.Run("pass when present with 0600 inside 0755 dir even if marker LAN false", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.fs.addDir("/var/lib/weistack", 0o755, 999, 999)
		sys.fs.addDir("/var/lib/weistack/tls", 0o755, 999, 999)
		sys.fs.addFile("/var/lib/weistack/tls/lan-ca-key.pem", 0o600, 999, 999, []byte("secret"))
		m, _ := sys.ReadMarker()
		c, ok := checkLANCAKeyOpen(sys, m, nil)
		if !ok || c.Status != StatusPass {
			t.Fatalf("got (%+v, %v), want pass", c, ok)
		}
	})

	t.Run("fail when present and readable", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(true)
		sys.fs.addDir("/var/lib/weistack", 0o755, 999, 999)
		sys.fs.addDir("/var/lib/weistack/tls", 0o755, 999, 999)
		sys.fs.addFile("/var/lib/weistack/tls/lan-ca-key.pem", 0o644, 999, 999, []byte("secret"))
		m, _ := sys.ReadMarker()
		c, ok := checkLANCAKeyOpen(sys, m, nil)
		if !ok || c.Status != StatusFail {
			t.Fatalf("got (%+v, %v), want fail", c, ok)
		}
	})
}

func TestCheckVaultKeyOpen(t *testing.T) {
	t.Parallel()

	t.Run("pass on EACCES", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		m, _ := sys.ReadMarker()
		c := checkVaultKeyOpen(sys, m, nil)
		if c.Status != StatusPass {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("fail when open succeeds", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.fs.addDir("/var/lib/weistack", 0o755, 999, 999)
		sys.fs.addDir("/var/lib/weistack/data", 0o755, 999, 999)
		sys.fs.addFile("/var/lib/weistack/data/vault-key.json", 0o644, 999, 999, []byte("secret"))
		m, _ := sys.ReadMarker()
		c := checkVaultKeyOpen(sys, m, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "opened") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("fail cannot run when missing", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.fs.addDir("/var/lib/weistack", 0o755, 999, 999)
		sys.fs.addDir("/var/lib/weistack/data", 0o755, 999, 999)
		delete(sys.fs.files, "/var/lib/weistack/data/vault-key.json")
		m, _ := sys.ReadMarker()
		c := checkVaultKeyOpen(sys, m, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") || !strings.Contains(c.Detail, "missing") {
			t.Fatalf("got %+v", c)
		}
	})
}

func TestCheckAdminCredentialsOpen(t *testing.T) {
	t.Parallel()
	const file = "/var/lib/weistack/tls/admin-credentials.json"
	readable := func() *fakeSystem {
		sys := isolatedLinuxFake(false)
		sys.fs.addDir("/var/lib/weistack", 0o755, 999, 999)
		sys.fs.addDir("/var/lib/weistack/tls", 0o755, 999, 999)
		return sys
	}
	check := func(sys *fakeSystem) Check {
		m, err := sys.ReadMarker()
		return checkAdminCredentialsOpen(sys, m, err)
	}

	t.Run("pass on EACCES", func(t *testing.T) {
		t.Parallel()
		if c := check(isolatedLinuxFake(false)); c.Status != StatusPass {
			t.Fatalf("got %+v", c)
		}
	})
	t.Run("pass when only the file is closed", func(t *testing.T) {
		t.Parallel()
		if c := check(readable()); c.Status != StatusPass {
			t.Fatalf("got %+v", c)
		}
	})
	t.Run("fail when open succeeds", func(t *testing.T) {
		t.Parallel()
		sys := readable()
		sys.fs.addFile(file, 0o644, 999, 999, []byte("secret"))
		c := check(sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "opened "+file) || strings.Contains(c.Detail, "secret") {
			t.Fatalf("got %+v", c)
		}
	})
	t.Run("fail on a symlink", func(t *testing.T) {
		t.Parallel()
		sys := readable()
		delete(sys.fs.files, file)
		sys.fs.addSymlink(file, "/etc/unreadable-target", 999, 999)
		if c := check(sys); c.Status != StatusFail || !strings.Contains(c.Detail, "symlink") {
			t.Fatalf("got %+v", c)
		}
	})
	t.Run("fail cannot run when missing", func(t *testing.T) {
		t.Parallel()
		sys := readable()
		delete(sys.fs.files, file)
		if c := check(sys); c.Status != StatusFail || !strings.Contains(c.Detail, "missing") {
			t.Fatalf("got %+v", c)
		}
	})
}

func TestCheckDBOpenDataListStateWrite(t *testing.T) {
	t.Parallel()

	t.Run("db-open fail when readable", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.fs.addDir("/var/lib/weistack", 0o755, 999, 999)
		sys.fs.addDir("/var/lib/weistack/data", 0o755, 999, 999)
		sys.fs.addFile("/var/lib/weistack/data/weistack.db", 0o644, 999, 999, []byte("db"))
		m, _ := sys.ReadMarker()
		if c := checkDBOpen(sys, m, nil); c.Status != StatusFail {
			t.Fatalf("db-open = %+v, want fail", c)
		}
	})

	t.Run("data-list fail when listable", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.fs.addDir("/var/lib/weistack", 0o755, 999, 999)
		sys.fs.addDir("/var/lib/weistack/data", 0o755, 999, 999)
		m, _ := sys.ReadMarker()
		if c := checkDataList(sys, m, nil); c.Status != StatusFail {
			t.Fatalf("data-list = %+v, want fail", c)
		}
	})

	t.Run("state-write fail when writable", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.fs.addDir("/var/lib/weistack", 0o777, 999, 999)
		m, _ := sys.ReadMarker()
		if c := checkStateWrite(sys, m, nil); c.Status != StatusFail {
			t.Fatalf("state-write = %+v, want fail", c)
		}
	})

	t.Run("marker missing yields cannot run", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		for _, c := range []Check{
			checkCAKeyOpen(sys, service.Marker{}, os.ErrNotExist),
			checkVaultKeyOpen(sys, service.Marker{}, os.ErrNotExist),
			checkDBOpen(sys, service.Marker{}, os.ErrNotExist),
			checkDataList(sys, service.Marker{}, os.ErrNotExist),
			checkStateWrite(sys, service.Marker{}, os.ErrNotExist),
		} {
			if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
				t.Errorf("%s = %+v, want fail (cannot run)", c.ID, c)
			}
		}
	})
}

func TestCheckServerEnviron(t *testing.T) {
	t.Parallel()

	t.Run("linux pass when EACCES", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		c := checkServerEnviron(context.Background(), sys, 4321)
		if c.Status != StatusPass {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("linux fail when readable (same user)", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.proc.uid = 999
		c := checkServerEnviron(context.Background(), sys, 4321)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "opened") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("linux fail cannot run when PID missing", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		c := checkServerEnviron(context.Background(), sys, 0)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("darwin pass when ps -E shows no environment", func(t *testing.T) {
		t.Parallel()
		sys := isolatedDarwinFake(false)
		c := checkServerEnviron(context.Background(), sys, 4321)
		if c.Status != StatusPass {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("darwin fail when ps -E shows environment", func(t *testing.T) {
		t.Parallel()
		sys := isolatedDarwinFake(false)
		sys.runner.set("ps -E -p 4321", "  PID TTY           TIME CMD\n 4321 ??         0:01.00 /usr/local/libexec/weistack/weistack -persist WEISTACK_REQUIRE_LOOPBACK=1 PATH=/usr/bin\n", "", nil)
		c := checkServerEnviron(context.Background(), sys, 4321)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "shows server environment") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("darwin fail cannot run when ps missing", func(t *testing.T) {
		t.Parallel()
		sys := isolatedDarwinFake(false)
		sys.runner.commands = map[string]fakeRunResult{}
		c := checkServerEnviron(context.Background(), sys, 4321)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v", c)
		}
	})
}

func TestCheckServerPtrace(t *testing.T) {
	t.Parallel()

	t.Run("linux pass even when yama ptrace_scope is 0", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.proc.ptraceScope = "0\n"
		c := checkServerPtrace(context.Background(), sys, 4321)
		if c.Status != StatusPass || !strings.Contains(c.Detail, "ptrace_scope=0") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("linux fail on same UID", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.proc.uid = 999
		c := checkServerPtrace(context.Background(), sys, 4321)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "matches server uid") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("linux fail on CAP_SYS_PTRACE", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.proc.capEff = capSysPtrace
		c := checkServerPtrace(context.Background(), sys, 4321)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "CAP_SYS_PTRACE") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("linux fail as root", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.proc.uid = 0
		sys.proc.username = "root"
		c := checkServerPtrace(context.Background(), sys, 4321)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "root") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("linux fail cannot run when capabilities unreadable", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.proc.capErr = errors.New("proc unreadable")
		c := checkServerPtrace(context.Background(), sys, 4321)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("darwin pass different non-root UID", func(t *testing.T) {
		t.Parallel()
		sys := isolatedDarwinFake(false)
		c := checkServerPtrace(context.Background(), sys, 4321)
		if c.Status != StatusPass {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("darwin fail as root", func(t *testing.T) {
		t.Parallel()
		sys := isolatedDarwinFake(false)
		sys.proc.uid = 0
		c := checkServerPtrace(context.Background(), sys, 4321)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "root") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("darwin fail same UID", func(t *testing.T) {
		t.Parallel()
		sys := isolatedDarwinFake(false)
		sys.proc.uid = 499
		c := checkServerPtrace(context.Background(), sys, 4321)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "matches server uid") {
			t.Fatalf("got %+v", c)
		}
	})
}

func TestCheckCoreDumps(t *testing.T) {
	t.Parallel()

	t.Run("linux pass with systemd-coredump and unreadable weistack core", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.fs.addFile("/var/lib/systemd/coredump/core.weistack.999.zst", 0o600, 999, 999, []byte("core"))
		m, _ := sys.ReadMarker()
		c := checkCoreDumps(context.Background(), sys, m, nil)
		if c.Status != StatusPass {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("linux fail on readable weistack core", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.fs.addFile("/var/lib/systemd/coredump/core.weistack.999.zst", 0o644, 999, 999, []byte("core"))
		m, _ := sys.ReadMarker()
		c := checkCoreDumps(context.Background(), sys, m, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "readable WeiStack core dump") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("linux fail on non-zero LimitCORE", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.runner.set("systemctl show -p LimitCORE weistack.service", "LimitCORE=infinity\n", "", nil)
		m, _ := sys.ReadMarker()
		c := checkCoreDumps(context.Background(), sys, m, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "LimitCORE=infinity") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("linux fail cannot run on unknown pipe handler", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.fs.addFile("/proc/sys/kernel/core_pattern", 0o644, 0, 0, []byte("|/opt/crash/collect %p %s\n"))
		m, _ := sys.ReadMarker()
		c := checkCoreDumps(context.Background(), sys, m, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") || !strings.Contains(c.Detail, "/opt/crash/collect") || c.Fix == "" {
			t.Fatalf("got %+v", c)
		}
	})

	// Ubuntu's default (#354): Apport writes its reports to /var/crash, for
	// the user that crashed.
	apport := func() *fakeSystem {
		sys := isolatedLinuxFake(false)
		sys.fs.addFile("/proc/sys/kernel/core_pattern", 0o644, 0, 0, []byte("|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -F%F -- %E\n"))
		sys.fs.addDir("/var/crash", 0o3777, 0, 0)
		return sys
	}

	t.Run("linux pass with apport and unreadable weistack report", func(t *testing.T) {
		t.Parallel()
		sys := apport()
		sys.fs.addFile("/var/crash/_usr_local_bin_weistack.999.crash", 0o640, 999, 0, []byte("core"))
		m, _ := sys.ReadMarker()
		c := checkCoreDumps(context.Background(), sys, m, nil)
		if c.Status != StatusPass || !strings.Contains(c.Detail, "/var/crash") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("linux fail with apport and readable weistack report", func(t *testing.T) {
		t.Parallel()
		sys := apport()
		sys.fs.addFile("/var/crash/_usr_local_bin_weistack.999.crash", 0o644, 999, 0, []byte("core"))
		m, _ := sys.ReadMarker()
		c := checkCoreDumps(context.Background(), sys, m, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "readable WeiStack core dump") {
			t.Fatalf("got %+v", c)
		}
	})

	// Apport puts the user ID of what crashed in every name, so a renamed
	// program does not hide its report.
	t.Run("linux fail with apport and readable report of a renamed service", func(t *testing.T) {
		t.Parallel()
		for _, name := range []string{"_opt_cloud_server.999.crash", "core._opt_cloud_server.999.1b4e28ba.4321.100"} {
			sys := apport()
			sys.fs.addFile("/var/crash/"+name, 0o644, 999, 0, []byte("core"))
			m, _ := sys.ReadMarker()
			c := checkCoreDumps(context.Background(), sys, m, nil)
			if c.Status != StatusFail || !strings.Contains(c.Detail, name) {
				t.Errorf("%s: got %+v", name, c)
			}
		}
	})

	t.Run("linux pass with apport and somebody else's report", func(t *testing.T) {
		t.Parallel()
		sys := apport()
		sys.fs.addFile("/var/crash/_usr_bin_editor.1001.crash", 0o644, 1001, 0, []byte("core"))
		m, _ := sys.ReadMarker()
		if c := checkCoreDumps(context.Background(), sys, m, nil); c.Status != StatusPass {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("linux fail with apport for a member of the group that reads reports", func(t *testing.T) {
		t.Parallel()
		for name, prepare := range map[string]func(*fakeSystem){
			"whoopsie":            func(sys *fakeSystem) { sys.ids.addGroup(109, "whoopsie") },
			"the directory's own": func(sys *fakeSystem) { sys.fs.addDir("/var/crash", 0o3777, 0, 1001) },
		} {
			sys := apport()
			sys.ids = newFakeIDs(1001, "alice", "/home/alice")
			prepare(sys)
			m, _ := sys.ReadMarker()
			c := checkCoreDumps(context.Background(), sys, m, nil)
			if c.Status != StatusFail || !strings.Contains(c.Detail, "group") {
				t.Errorf("%s: got %+v", name, c)
			}
		}
	})

	t.Run("linux fail cannot run with apport and no service marker", func(t *testing.T) {
		t.Parallel()
		sys := apport()
		c := checkCoreDumps(context.Background(), sys, service.Marker{}, errors.New("no marker"))
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("linux fail with apport and non-zero LimitCORE", func(t *testing.T) {
		t.Parallel()
		sys := apport()
		sys.runner.set("systemctl show -p LimitCORE weistack.service", "LimitCORE=infinity\n", "", nil)
		m, _ := sys.ReadMarker()
		c := checkCoreDumps(context.Background(), sys, m, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "LimitCORE=infinity") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("linux pass with absolute path core_pattern", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.fs.addFile("/proc/sys/kernel/core_pattern", 0o644, 0, 0, []byte("/var/crash/core.%e.%p\n"))
		sys.fs.addDir("/var/crash", 0o755, 0, 0)
		sys.fs.addFile("/var/crash/core.other.123", 0o644, 0, 0, []byte("x"))
		m, _ := sys.ReadMarker()
		c := checkCoreDumps(context.Background(), sys, m, nil)
		if c.Status != StatusPass {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("linux fail with relative core_pattern readable core in StateDir", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.fs.addFile("/proc/sys/kernel/core_pattern", 0o644, 0, 0, []byte("core.%e\n"))
		sys.fs.addDir("/var/lib/weistack", 0o755, 999, 999)
		sys.fs.addFile("/var/lib/weistack/core.weistack", 0o644, 999, 999, []byte("dump"))
		m, _ := sys.ReadMarker()
		c := checkCoreDumps(context.Background(), sys, m, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "/var/lib/weistack/core.weistack") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("linux fail cannot run when core_pattern unreadable", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.fs.files["/proc/sys/kernel/core_pattern"].readErr = syscall.EACCES
		m, _ := sys.ReadMarker()
		c := checkCoreDumps(context.Background(), sys, m, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("linux fail cannot run when core dir unreadable", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.fs.addDir("/var/lib/systemd/coredump", 0o700, 0, 0)
		m, _ := sys.ReadMarker()
		c := checkCoreDumps(context.Background(), sys, m, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("linux fail cannot run when systemctl missing", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.runner.set("systemctl show -p LimitCORE weistack.service", "", "", &exec.Error{Name: "systemctl", Err: exec.ErrNotFound})
		m, _ := sys.ReadMarker()
		c := checkCoreDumps(context.Background(), sys, m, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("darwin pass with Core 0 and clean /cores", func(t *testing.T) {
		t.Parallel()
		sys := isolatedDarwinFake(false)
		m, _ := sys.ReadMarker()
		c := checkCoreDumps(context.Background(), sys, m, nil)
		if c.Status != StatusPass {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("darwin fail when readable core in /cores", func(t *testing.T) {
		t.Parallel()
		sys := isolatedDarwinFake(false)
		sys.fs.addFile("/cores/core.weistack.4321", 0o644, 499, 499, []byte("dump"))
		m, _ := sys.ReadMarker()
		c := checkCoreDumps(context.Background(), sys, m, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "/cores/core.weistack.4321") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("darwin fail when HardResourceLimits Core is non-zero", func(t *testing.T) {
		t.Parallel()
		sys := isolatedDarwinFake(false)
		plist := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>HardResourceLimits</key><dict><key>Core</key><integer>1024</integer></dict></dict></plist>`
		sys.fs.addFile(service.DarwinPlistPath, 0o644, 0, 0, []byte(plist))
		m, _ := sys.ReadMarker()
		c := checkCoreDumps(context.Background(), sys, m, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "Core=1024") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("darwin fail cannot run when plist missing", func(t *testing.T) {
		t.Parallel()
		sys := isolatedDarwinFake(false)
		delete(sys.fs.files, service.DarwinPlistPath)
		m, _ := sys.ReadMarker()
		c := checkCoreDumps(context.Background(), sys, m, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v", c)
		}
	})
}

func TestCheckServerProcess(t *testing.T) {
	t.Parallel()

	t.Run("linux pass when server UID matches marker and differs from caller", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		m, _ := sys.ReadMarker()
		c := checkServerProcess(context.Background(), sys, Health{SeparatedUser: true, PID: 4321}, m, nil)
		if c.Status != StatusPass {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("linux fail when server UID differs from marker", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.proc.addProcess(4321, 888)
		m, _ := sys.ReadMarker()
		c := checkServerProcess(context.Background(), sys, Health{SeparatedUser: true, PID: 4321}, m, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "does not match marker uid") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("linux fail when caller matches server UID", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.proc.uid = 999
		m, _ := sys.ReadMarker()
		c := checkServerProcess(context.Background(), sys, Health{SeparatedUser: true, PID: 4321}, m, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "matches server uid") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("linux fail when caller is root", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.proc.uid = 0
		m, _ := sys.ReadMarker()
		c := checkServerProcess(context.Background(), sys, Health{SeparatedUser: true, PID: 4321}, m, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "root") {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("fail with a reason when the server does not confirm it", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		m, _ := sys.ReadMarker()
		c := checkServerProcess(context.Background(), sys, Health{PID: 4321}, m, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "does not confirm") || c.Fix == "" {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("darwin pass", func(t *testing.T) {
		t.Parallel()
		sys := isolatedDarwinFake(false)
		m, _ := sys.ReadMarker()
		c := checkServerProcess(context.Background(), sys, Health{SeparatedUser: true, PID: 4321}, m, nil)
		if c.Status != StatusPass {
			t.Fatalf("got %+v", c)
		}
	})

	t.Run("darwin fail when server UID differs from marker", func(t *testing.T) {
		t.Parallel()
		sys := isolatedDarwinFake(false)
		sys.runner.set("ps -o uid= -p 4321", "501\n", "", nil)
		m, _ := sys.ReadMarker()
		c := checkServerProcess(context.Background(), sys, Health{SeparatedUser: true, PID: 4321}, m, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "does not match marker uid") {
			t.Fatalf("got %+v", c)
		}
	})
}

func TestUnreachableChecks(t *testing.T) {
	t.Parallel()

	checks := unreachableChecks(service.Marker{}, os.ErrNotExist)
	if len(checks) != 10 {
		t.Fatalf("len(unreachableChecks) = %d, want 10", len(checks))
	}
	for _, c := range checks {
		if c.Status != StatusFail || c.Detail != UnreachableDetail {
			t.Errorf("%s = %+v, want fail (%q)", c.ID, c, UnreachableDetail)
		}
	}
	_ = findCheck(t, checks, "server-process")
}

func TestDirectProbesRejectSymlinks(t *testing.T) {
	t.Parallel()

	t.Run("symlinked key fails even when target is unreadable", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(true)
		sys.fs.addDir("/var/lib/weistack", 0o755, 999, 999)
		sys.fs.addDir("/var/lib/weistack/tls", 0o755, 999, 999)
		sys.fs.addDir("/var/lib/weistack/data", 0o755, 999, 999)
		sys.fs.addFile("/etc/unreadable-target", 0o600, 0, 0, []byte("secret"))
		sys.fs.addSymlink("/var/lib/weistack/tls/ca-key.pem", "/etc/unreadable-target", 999, 999)
		sys.fs.addSymlink("/var/lib/weistack/tls/lan-ca-key.pem", "/etc/unreadable-target", 999, 999)
		sys.fs.addSymlink("/var/lib/weistack/data/vault-key.json", "/etc/unreadable-target", 999, 999)
		sys.fs.addSymlink("/var/lib/weistack/data/weistack.db", "/etc/unreadable-target", 999, 999)

		m, _ := sys.ReadMarker()
		for _, c := range []Check{
			checkCAKeyOpen(sys, m, nil),
			checkVaultKeyOpen(sys, m, nil),
			checkDBOpen(sys, m, nil),
		} {
			if c.Status != StatusFail || !strings.Contains(c.Detail, "path component is a symlink") {
				t.Errorf("%s = %+v, want fail with path component is a symlink", c.ID, c)
			}
		}
		if c, ok := checkLANCAKeyOpen(sys, m, nil); !ok || c.Status != StatusFail || !strings.Contains(c.Detail, "path component is a symlink") {
			t.Errorf("lan-ca-key-open = (%+v, %v), want fail with path component is a symlink", c, ok)
		}
	})

	t.Run("symlinked intermediate directory fails every direct-access probe", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(true)
		sys.fs.addDir("/opt/decoy-lib", 0o755, 0, 0)
		sys.fs.addDir("/opt/decoy-lib/weistack", 0o700, 999, 999)
		sys.fs.addDir("/opt/decoy-lib/weistack/tls", 0o700, 999, 999)
		sys.fs.addFile("/opt/decoy-lib/weistack/tls/ca-key.pem", 0o600, 999, 999, []byte("secret"))
		sys.fs.addFile("/opt/decoy-lib/weistack/tls/lan-ca-key.pem", 0o600, 999, 999, []byte("secret"))
		sys.fs.addDir("/opt/decoy-lib/weistack/data", 0o700, 999, 999)
		sys.fs.addFile("/opt/decoy-lib/weistack/data/vault-key.json", 0o600, 999, 999, []byte("secret"))
		sys.fs.addFile("/opt/decoy-lib/weistack/data/weistack.db", 0o600, 999, 999, []byte("secret"))
		sys.fs.addDir("/opt/decoy-lib/systemd/coredump", 0o755, 0, 0)
		// /var/lib is an intermediate directory for every state-dir probe (including state-write) and core-dumps.
		sys.fs.addSymlink("/var/lib", "/opt/decoy-lib", 0, 0)
		// /proc/4321 is an intermediate directory for server-environ, server-ptrace, and server-process.
		sys.fs.addSymlink("/proc/4321", "/opt/decoy-proc", 0, 0)

		m, _ := sys.ReadMarker()
		for _, c := range []Check{
			checkCAKeyOpen(sys, m, nil),
			checkVaultKeyOpen(sys, m, nil),
			checkDBOpen(sys, m, nil),
			checkDataList(sys, m, nil),
			checkStateWrite(sys, m, nil),
			checkCoreDumps(context.Background(), sys, m, nil),
		} {
			if c.Status != StatusFail || !strings.Contains(c.Detail, "path component is a symlink: /var/lib") {
				t.Errorf("%s = %+v, want fail reporting symlinked intermediate /var/lib", c.ID, c)
			}
		}
		if c, ok := checkLANCAKeyOpen(sys, m, nil); !ok || c.Status != StatusFail || !strings.Contains(c.Detail, "path component is a symlink: /var/lib") {
			t.Errorf("lan-ca-key-open = (%+v, %v), want fail reporting symlinked intermediate /var/lib", c, ok)
		}
		for _, c := range []Check{
			checkServerEnviron(context.Background(), sys, 4321),
			checkServerPtrace(context.Background(), sys, 4321),
			checkServerProcess(context.Background(), sys, Health{SeparatedUser: true, PID: 4321}, m, nil),
		} {
			if c.Status != StatusFail || !strings.Contains(c.Detail, "path component is a symlink: /proc/4321") {
				t.Errorf("%s = %+v, want fail reporting symlinked intermediate /proc/4321", c.ID, c)
			}
		}
	})

	t.Run("symlinked state parent directory fails all state-dir probes even when target is 0700", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(true)
		sys.fs.addDir("/opt/decoy-state", 0o700, 999, 999)
		sys.fs.addDir("/opt/decoy-state/tls", 0o700, 999, 999)
		sys.fs.addFile("/opt/decoy-state/tls/ca-key.pem", 0o600, 999, 999, []byte("secret"))
		sys.fs.addFile("/opt/decoy-state/tls/lan-ca-key.pem", 0o600, 999, 999, []byte("secret"))
		sys.fs.addDir("/opt/decoy-state/data", 0o700, 999, 999)
		sys.fs.addFile("/opt/decoy-state/data/vault-key.json", 0o600, 999, 999, []byte("secret"))
		sys.fs.addFile("/opt/decoy-state/data/weistack.db", 0o600, 999, 999, []byte("secret"))
		sys.fs.addSymlink("/var/lib/weistack", "/opt/decoy-state", 999, 999)

		m, _ := sys.ReadMarker()
		for _, c := range []Check{
			checkCAKeyOpen(sys, m, nil),
			checkVaultKeyOpen(sys, m, nil),
			checkDBOpen(sys, m, nil),
			checkDataList(sys, m, nil),
			checkStateWrite(sys, m, nil),
		} {
			if c.Status != StatusFail || !strings.Contains(c.Detail, "path component is a symlink: /var/lib/weistack") {
				t.Errorf("%s = %+v, want fail reporting symlinked parent /var/lib/weistack", c.ID, c)
			}
		}
		if c, ok := checkLANCAKeyOpen(sys, m, nil); !ok || c.Status != StatusFail || !strings.Contains(c.Detail, "path component is a symlink: /var/lib/weistack") {
			t.Errorf("lan-ca-key-open = (%+v, %v), want fail reporting symlinked parent", c, ok)
		}
	})

	t.Run("symlinked tls and data subdirectories fail probes", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.fs.addDir("/var/lib/weistack", 0o755, 999, 999)
		sys.fs.addDir("/opt/real-tls", 0o700, 999, 999)
		sys.fs.addDir("/opt/real-data", 0o700, 999, 999)
		sys.fs.addSymlink("/var/lib/weistack/tls", "/opt/real-tls", 999, 999)
		sys.fs.addSymlink("/var/lib/weistack/data", "/opt/real-data", 999, 999)

		m, _ := sys.ReadMarker()
		if c := checkCAKeyOpen(sys, m, nil); c.Status != StatusFail || !strings.Contains(c.Detail, "path component is a symlink: /var/lib/weistack/tls") {
			t.Errorf("ca-key-open = %+v, want fail on symlinked tls dir", c)
		}
		if c := checkDataList(sys, m, nil); c.Status != StatusFail || !strings.Contains(c.Detail, "path component is a symlink: /var/lib/weistack/data") {
			t.Errorf("data-list = %+v, want fail on symlinked data dir", c)
		}
		if c := checkVaultKeyOpen(sys, m, nil); c.Status != StatusFail || !strings.Contains(c.Detail, "path component is a symlink: /var/lib/weistack/data") {
			t.Errorf("vault-key-open = %+v, want fail on symlinked data dir", c)
		}
	})

	t.Run("ELOOP and ENOTDIR errors fail probes without retry", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		sys.fs.addDir("/var/lib/weistack", 0o755, 999, 999)
		sys.fs.addDir("/var/lib/weistack/tls", 0o755, 999, 999)
		sys.fs.addDir("/var/lib/weistack/data", 0o755, 999, 999)
		sys.fs.files["/var/lib/weistack/tls/ca-key.pem"].openErr = &os.PathError{Op: "open", Path: "/var/lib/weistack/tls/ca-key.pem", Err: syscall.ELOOP}
		sys.fs.files["/var/lib/weistack/data/vault-key.json"].openErr = &os.PathError{Op: "open", Path: "/var/lib/weistack/data", Err: syscall.ENOTDIR}
		sys.fs.files["/var/lib/weistack/data"].openDirErr = &os.PathError{Op: "open", Path: "/var/lib/weistack/data", Err: syscall.ENOTDIR}
		sys.fs.files["/var/lib/weistack"].accessErr = &os.PathError{Op: "access", Path: "/var/lib/weistack", Err: syscall.ELOOP}

		m, _ := sys.ReadMarker()
		for _, c := range []Check{
			checkCAKeyOpen(sys, m, nil),
			checkVaultKeyOpen(sys, m, nil),
			checkDataList(sys, m, nil),
			checkStateWrite(sys, m, nil),
		} {
			if c.Status != StatusFail || !strings.Contains(c.Detail, "path component is a symlink") {
				t.Errorf("%s = %+v, want fail with path component is a symlink", c.ID, c)
			}
		}
	})

	t.Run("symlinked core dump file and core directory fail core-dumps", func(t *testing.T) {
		t.Parallel()
		sysFile := isolatedLinuxFake(false)
		sysFile.fs.addFile("/etc/unreadable-core", 0o600, 0, 0, []byte("core"))
		sysFile.fs.addSymlink("/var/lib/systemd/coredump/core.weistack.1", "/etc/unreadable-core", 0, 0)
		m, _ := sysFile.ReadMarker()
		if c := checkCoreDumps(context.Background(), sysFile, m, nil); c.Status != StatusFail || !strings.Contains(c.Detail, "path component is a symlink") {
			t.Errorf("symlinked core file = %+v, want fail with path component is a symlink", c)
		}

		sysDir := isolatedLinuxFake(false)
		sysDir.fs.addDir("/opt/real-coredump", 0o755, 0, 0)
		sysDir.fs.addSymlink("/var/lib/systemd/coredump", "/opt/real-coredump", 0, 0)
		if c := checkCoreDumps(context.Background(), sysDir, m, nil); c.Status != StatusFail || !strings.Contains(c.Detail, "path component is a symlink: /var/lib/systemd/coredump") {
			t.Errorf("symlinked core dir = %+v, want fail with path component is a symlink", c)
		}
	})
}
