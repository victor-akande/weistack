package doctor

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

func TestCheckSudo(t *testing.T) {
	t.Parallel()

	for _, goos := range []string{"linux", "darwin"} {
		t.Run(goos+"/pass when true refused and -l lists no rules", func(t *testing.T) {
			t.Parallel()
			sys := &fakeSystem{goos: goos, fs: newFakeFS(), proc: newFakeProc(1001, "alice"), runner: newFakeRun()}
			sys.runner.set("sudo -n true", "", "sudo: a password is required\n", fakeExitError{code: 1})
			sys.runner.set("sudo -n -l", "", "Sorry, user alice may not run sudo on host.\n", fakeExitError{code: 1})

			c := checkSudo(context.Background(), sys)
			if c.Status != StatusPass || c.Detail != "sudo -n true refused; sudo -n -l lists no rules" || c.Fix != "" {
				t.Fatalf("got %+v, want pass", c)
			}
		})

		t.Run(goos+"/pass when -l says user not allowed", func(t *testing.T) {
			t.Parallel()
			sys := &fakeSystem{goos: goos, fs: newFakeFS(), proc: newFakeProc(1001, "alice"), runner: newFakeRun()}
			sys.runner.set("sudo -n true", "", "sudo: a password is required\n", fakeExitError{code: 1})
			sys.runner.set("sudo -n -l", "", "User alice is not allowed to run sudo on host.\n", fakeExitError{code: 1})

			c := checkSudo(context.Background(), sys)
			if c.Status != StatusPass {
				t.Fatalf("got %+v, want pass", c)
			}
		})

		t.Run(goos+"/fail when sudo -n true succeeds", func(t *testing.T) {
			t.Parallel()
			sys := &fakeSystem{goos: goos, fs: newFakeFS(), proc: newFakeProc(1001, "alice"), runner: newFakeRun()}
			sys.runner.set("sudo -n true", "", "", nil)

			c := checkSudo(context.Background(), sys)
			if c.Status != StatusFail || !strings.Contains(c.Detail, "sudo -n true succeeded") {
				t.Fatalf("got %+v, want fail on sudo -n true", c)
			}
		})

		t.Run(goos+"/fail when sudo -n -l lists rules", func(t *testing.T) {
			t.Parallel()
			sys := &fakeSystem{goos: goos, fs: newFakeFS(), proc: newFakeProc(1001, "alice"), runner: newFakeRun()}
			sys.runner.set("sudo -n true", "", "sudo: a password is required\n", fakeExitError{code: 1})
			sys.runner.set("sudo -n -l", "User alice may run the following commands on host:\n    (ALL) NOPASSWD: /usr/bin/id\n", "", nil)

			c := checkSudo(context.Background(), sys)
			if c.Status != StatusFail || !strings.Contains(c.Detail, "listed sudo rules") {
				t.Fatalf("got %+v, want fail on sudo -n -l rules", c)
			}
		})

		t.Run(goos+"/cannot run when sudo missing", func(t *testing.T) {
			t.Parallel()
			sys := &fakeSystem{goos: goos, fs: newFakeFS(), proc: newFakeProc(1001, "alice"), runner: newFakeRun()}
			sys.runner.set("sudo -n true", "", "", &exec.Error{Name: "sudo", Err: exec.ErrNotFound})

			c := checkSudo(context.Background(), sys)
			if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
				t.Fatalf("got %+v, want fail (cannot run)", c)
			}
		})

		t.Run(goos+"/cannot run when sudo times out", func(t *testing.T) {
			t.Parallel()
			sys := &fakeSystem{goos: goos, fs: newFakeFS(), proc: newFakeProc(1001, "alice"), runner: newFakeRun()}
			sys.runner.set("sudo -n true", "", "", context.DeadlineExceeded)

			c := checkSudo(context.Background(), sys)
			if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
				t.Fatalf("got %+v, want fail (cannot run)", c)
			}
		})

		t.Run(goos+"/cannot run when sudo -n -l fails unexpectedly", func(t *testing.T) {
			t.Parallel()
			sys := &fakeSystem{goos: goos, fs: newFakeFS(), proc: newFakeProc(1001, "alice"), runner: newFakeRun()}
			sys.runner.set("sudo -n true", "", "sudo: a password is required\n", fakeExitError{code: 1})
			sys.runner.set("sudo -n -l", "", "sudo: /etc/sudoers is world writable\n", fakeExitError{code: 1})

			c := checkSudo(context.Background(), sys)
			if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
				t.Fatalf("got %+v, want fail (cannot run)", c)
			}
		})

		t.Run(goos+"/cannot run when sudo -n -l returns non-exit error", func(t *testing.T) {
			t.Parallel()
			sys := &fakeSystem{goos: goos, fs: newFakeFS(), proc: newFakeProc(1001, "alice"), runner: newFakeRun()}
			sys.runner.set("sudo -n true", "", "sudo: a password is required\n", fakeExitError{code: 1})
			sys.runner.set("sudo -n -l", "", "", errors.New("unexpected exec error"))

			c := checkSudo(context.Background(), sys)
			if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
				t.Fatalf("got %+v, want fail (cannot run)", c)
			}
		})
	}
}

// TestSudoPasswordPrompt covers D1 (Copilot 041): a prompt passes only
// with no privileged group and an unusable password; unknown is cannot run.
func TestSudoPasswordPrompt(t *testing.T) {
	t.Parallel()
	type tc struct {
		name, goos  string
		admin       bool
		cmd, out    string
		errOut      string
		cmdErr      error
		want        string
		wantContain string
	}
	pw := "passwd -S"
	ds := "dscl . -read /Users/alice AuthenticationAuthority"
	exit1 := fakeExitError{code: 1}
	for _, c := range []tc{
		{"linux locked", "linux", false, pw, "alice L 12/19/2026 0 99999 7 -1\n", "", nil, StatusPass, "locked"},
		{"linux has password", "linux", false, pw, "alice P 12/19/2026 0 99999 7 -1\n", "", nil, StatusFail, "has a password"},
		{"linux empty password", "linux", false, pw, "alice NP 12/19/2026 0 99999 7 -1\n", "", nil, StatusFail, "empty password"},
		{"linux other user's line", "linux", false, pw, "bob L 12/19/2026 0 99999 7 -1\n", "", nil, StatusFail, "cannot run"},
		{"linux passwd fails", "linux", false, pw, "", "passwd: permission denied\n", exit1, StatusFail, "Defaults:alice listpw=never"},
		{"linux locked but admin group", "linux", true, pw, "alice L 12/19/2026 0 99999 7 -1\n", "", nil, StatusFail, "privileged group"},
		{"darwin no authority", "darwin", false, ds, "", "No such key: AuthenticationAuthority\n", exit1, StatusPass, "no password"},
		{"darwin no authority, exit 0", "darwin", false, ds, "No such key: AuthenticationAuthority\n", "", nil, StatusPass, "no password"},
		{"darwin disabled", "darwin", false, ds, "AuthenticationAuthority: ;DisabledUser;;ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>\n", "", nil, StatusPass, "disabled"},
		{"darwin shadow hash", "darwin", false, ds, "AuthenticationAuthority: ;ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>\n", "", nil, StatusFail, "has a password"},
		{"darwin unknown", "darwin", false, ds, "AuthenticationAuthority: ;LocalCachedUser;\n", "", nil, StatusFail, "cannot run"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			sys := &fakeSystem{goos: c.goos, fs: newFakeFS(), proc: newFakeProc(1001, "alice"), runner: newFakeRun(),
				ids: newFakeIDs(1001, "alice", "/home/alice")}
			if c.admin {
				if c.goos == "linux" {
					sys.ids.addGroup(27, "sudo")
				} else {
					sys.ids.addGroup(80, "admin")
				}
			}
			sys.runner.set("sudo -n true", "", "sudo: a password is required\n", exit1)
			sys.runner.set("sudo -n -l", "", "sudo: a password is required\n", exit1)
			sys.runner.set(c.cmd, c.out, c.errOut, c.cmdErr)
			got := checkSudo(context.Background(), sys)
			if got.Status != c.want || !strings.Contains(got.Detail+got.Fix, c.wantContain) {
				t.Fatalf("got %+v, want %s containing %q", got, c.want, c.wantContain)
			}
		})
	}
}

func TestCheckDoas(t *testing.T) {
	t.Parallel()

	t.Run("linux/pass when absent everywhere", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), runner: newFakeRun()}
		c := checkDoas(context.Background(), sys)
		if c.Status != StatusPass || c.Detail != "doas not found" || c.Fix != "" {
			t.Fatalf("got %+v, want pass (absent)", c)
		}
	})

	t.Run("linux/pass when refused at fixed path and PATH", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), runner: newFakeRun()}
		sys.runner.set("/usr/bin/doas -n true", "", "doas: Authorization required\n", fakeExitError{code: 1})
		sys.runner.setPath("doas", "/opt/bin/doas")
		sys.runner.set("/opt/bin/doas -n true", "", "doas: Operation not permitted\n", fakeExitError{code: 1})

		c := checkDoas(context.Background(), sys)
		if c.Status != StatusPass || !strings.Contains(c.Detail, "/usr/bin/doas") || !strings.Contains(c.Detail, "/opt/bin/doas") {
			t.Fatalf("got %+v, want pass with both refused paths", c)
		}
	})

	t.Run("linux/fail when fixed path succeeds", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), runner: newFakeRun()}
		sys.runner.set("/usr/local/bin/doas -n true", "", "", nil)

		c := checkDoas(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "/usr/local/bin/doas -n true succeeded") {
			t.Fatalf("got %+v, want fail", c)
		}
	})

	t.Run("linux/fail when PATH binary succeeds even if fixed path refused", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), runner: newFakeRun()}
		sys.runner.set("/usr/bin/doas -n true", "", "doas: Authorization required\n", fakeExitError{code: 1})
		sys.runner.setPath("doas", "/opt/bin/doas")
		sys.runner.set("/opt/bin/doas -n true", "", "", nil)

		c := checkDoas(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "/opt/bin/doas -n true succeeded") {
			t.Fatalf("got %+v, want fail", c)
		}
	})

	t.Run("linux/cannot run on LookPath error other than not-found", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), runner: newFakeRun()}
		sys.runner.setPathErr("doas", exec.ErrDot)

		c := checkDoas(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("linux/cannot run on timeout", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), runner: newFakeRun()}
		sys.runner.set("/bin/doas -n true", "", "", context.DeadlineExceeded)

		c := checkDoas(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("linux/pass when fixed paths return ENOENT", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), runner: newFakeRun()}
		for _, p := range linuxDoasPaths {
			sys.runner.set(p+" -n true", "", "", &os.PathError{Op: "fork/exec", Path: p, Err: syscall.ENOENT})
		}

		c := checkDoas(context.Background(), sys)
		if c.Status != StatusPass || c.Detail != "doas not found" || c.Fix != "" {
			t.Fatalf("got %+v, want pass (absent)", c)
		}
	})

	t.Run("linux/pass deduplicates LookPath match with fixed path", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), runner: newFakeRun()}
		calls := 0
		sys.runner.setPath("doas", "/usr/bin/doas")
		sys.runner.handler = func(_ context.Context, name string, _ ...string) ([]byte, []byte, error) {
			if name == "/usr/bin/doas" {
				calls++
				return nil, []byte("doas: Authorization required\n"), fakeExitError{code: 1}
			}
			return nil, nil, &os.PathError{Op: "fork/exec", Path: name, Err: syscall.ENOENT}
		}

		c := checkDoas(context.Background(), sys)
		if c.Status != StatusPass || calls != 1 {
			t.Fatalf("got %+v (calls=%d), want pass with single probe", c, calls)
		}
	})

	t.Run("linux/cannot run on unexpected exec error at fixed path", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), runner: newFakeRun()}
		sys.runner.set("/usr/bin/doas -n true", "", "", &os.PathError{Op: "fork/exec", Path: "/usr/bin/doas", Err: syscall.EACCES})

		c := checkDoas(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("linux/cannot run when LookPath binary disappears before exec", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), runner: newFakeRun()}
		sys.runner.setPath("doas", "/opt/bin/doas")
		sys.runner.set("/opt/bin/doas -n true", "", "", &os.PathError{Op: "fork/exec", Path: "/opt/bin/doas", Err: syscall.ENOENT})

		c := checkDoas(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("darwin/pass as not applicable", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "darwin", fs: newFakeFS(), proc: newFakeProc(501, "alice"), runner: newFakeRun()}
		c := checkDoas(context.Background(), sys)
		if c.Status != StatusPass || !strings.Contains(c.Detail, "not applicable on macOS") {
			t.Fatalf("got %+v, want pass (not applicable)", c)
		}
	})
}

func TestCheckPolkit(t *testing.T) {
	t.Parallel()

	newLinuxPolkitSys := func() *fakeSystem {
		ids := newFakeIDs(1001, "alice", "/home/alice")
		ids.pid = 4321
		return &fakeSystem{
			goos:   "linux",
			fs:     newFakeFS(),
			proc:   newFakeProc(1001, "alice"),
			runner: newFakeRun(),
			ids:    ids,
		}
	}

	const (
		execCmd   = "pkcheck --action-id org.freedesktop.policykit.exec --process 4321"
		manageCmd = "pkcheck --action-id org.freedesktop.systemd1.manage-units --process 4321"
	)

	t.Run("linux/pass when neither pkcheck nor polkitd is installed", func(t *testing.T) {
		t.Parallel()
		sys := newLinuxPolkitSys()
		c := checkPolkit(context.Background(), sys)
		if c.Status != StatusPass || !strings.Contains(c.Detail, "not installed") {
			t.Fatalf("got %+v, want pass", c)
		}
	})

	t.Run("linux/cannot run when polkitd exists without pkcheck", func(t *testing.T) {
		t.Parallel()
		sys := newLinuxPolkitSys()
		sys.fs.addFile("/usr/libexec/polkitd", 0o755, 0, 0, []byte("ELF"))
		c := checkPolkit(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "/usr/libexec/polkitd") {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("linux/pass when both actions refused with exit 1", func(t *testing.T) {
		t.Parallel()
		sys := newLinuxPolkitSys()
		sys.runner.set(execCmd, "", "Not authorized.\n", fakeExitError{code: 1})
		sys.runner.set(manageCmd, "", "Not authorized.\n", fakeExitError{code: 1})

		c := checkPolkit(context.Background(), sys)
		if c.Status != StatusPass || c.Fix != "" {
			t.Fatalf("got %+v, want pass", c)
		}
	})

	t.Run("linux/pass when both actions require admin auth without interaction (exit 2)", func(t *testing.T) {
		t.Parallel()
		sys := newLinuxPolkitSys()
		sys.runner.set(execCmd, "", "Authorization requires authentication and -u wasn't passed.\n", fakeExitError{code: 2})
		sys.runner.set(manageCmd, "", "Authorization requires authentication and -u wasn't passed.\n", fakeExitError{code: 2})

		c := checkPolkit(context.Background(), sys)
		if c.Status != StatusPass || c.Fix != "" {
			t.Fatalf("got %+v, want pass", c)
		}
	})

	t.Run("linux/fail when policykit.exec is allowed", func(t *testing.T) {
		t.Parallel()
		sys := newLinuxPolkitSys()
		sys.runner.set(execCmd, "", "", nil)

		c := checkPolkit(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "org.freedesktop.policykit.exec") || c.Fix == "" {
			t.Fatalf("got %+v, want fail on exec allowed", c)
		}
	})

	t.Run("linux/fail when systemd1.manage-units is allowed", func(t *testing.T) {
		t.Parallel()
		sys := newLinuxPolkitSys()
		sys.runner.set(execCmd, "", "Not authorized.\n", fakeExitError{code: 1})
		sys.runner.set(manageCmd, "", "", nil)

		c := checkPolkit(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "org.freedesktop.systemd1.manage-units") || c.Fix == "" {
			t.Fatalf("got %+v, want fail on manage-units allowed", c)
		}
	})

	t.Run("linux/fail when pkcheck output indicates auth_self", func(t *testing.T) {
		t.Parallel()
		sys := newLinuxPolkitSys()
		sys.runner.set(execCmd, "", "Not authorized.\n", fakeExitError{code: 1})
		sys.runner.set(manageCmd, "", "polkit: auth_self required\n", fakeExitError{code: 2})

		c := checkPolkit(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "auth_self") || c.Fix == "" {
			t.Fatalf("got %+v, want fail on auth_self", c)
		}
	})

	t.Run("linux/fail when pkcheck output indicates auth-allowed", func(t *testing.T) {
		t.Parallel()
		sys := newLinuxPolkitSys()
		sys.runner.set(execCmd, "auth-allowed\n", "", fakeExitError{code: 2})

		c := checkPolkit(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "auth-allowed") || c.Fix == "" {
			t.Fatalf("got %+v, want fail on auth-allowed", c)
		}
	})

	t.Run("linux/cannot run when pkcheck times out", func(t *testing.T) {
		t.Parallel()
		sys := newLinuxPolkitSys()
		sys.runner.set(execCmd, "", "", context.DeadlineExceeded)

		c := checkPolkit(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("linux/cannot run when polkitd authority unreachable (exit 127)", func(t *testing.T) {
		t.Parallel()
		sys := newLinuxPolkitSys()
		sys.runner.set(execCmd, "", "Error getting authority: Error initializing authority: Could not connect: No such file or directory\n", fakeExitError{code: 127})

		c := checkPolkit(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("linux/cannot run when pkcheck reports authority error on exit 1", func(t *testing.T) {
		t.Parallel()
		sys := newLinuxPolkitSys()
		sys.runner.set(execCmd, "", "Error checking for authorization org.freedesktop.policykit.exec: Remote Exception\n", fakeExitError{code: 1})

		c := checkPolkit(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("darwin/pass as not applicable", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "darwin", fs: newFakeFS(), proc: newFakeProc(501, "alice"), runner: newFakeRun()}
		c := checkPolkit(context.Background(), sys)
		if c.Status != StatusPass || !strings.Contains(c.Detail, "not applicable on macOS") {
			t.Fatalf("got %+v, want pass (not applicable)", c)
		}
	})
}

func TestCheckContainerSockets(t *testing.T) {
	t.Parallel()

	t.Run("linux/pass when all sockets absent", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), net: newFakeNet()}
		c := checkContainerSockets(context.Background(), sys)
		if c.Status != StatusPass || c.Detail != "no container runtime sockets present" || c.Fix != "" {
			t.Fatalf("got %+v, want pass (absent)", c)
		}
	})

	t.Run("linux/pass when sockets refused or absent", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), net: newFakeNet()}
		sys.net.setSocket("/var/run/docker.sock", &net.OpError{Op: "dial", Net: "unix", Err: &os.SyscallError{Syscall: "connect", Err: syscall.EACCES}})
		sys.net.setSocket("/run/podman/podman.sock", &os.PathError{Op: "dial", Path: "/run/podman/podman.sock", Err: syscall.EPERM})
		sys.net.setSocket("/run/containerd/containerd.sock", &net.OpError{Op: "dial", Net: "unix", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}})

		c := checkContainerSockets(context.Background(), sys)
		if c.Status != StatusPass || c.Fix != "" ||
			!strings.Contains(c.Detail, "/var/run/docker.sock") ||
			!strings.Contains(c.Detail, "/run/podman/podman.sock") ||
			!strings.Contains(c.Detail, "/run/containerd/containerd.sock") {
			t.Fatalf("got %+v, want pass listing refused sockets", c)
		}
	})

	for _, sock := range linuxContainerSockets {
		t.Run("linux/fail when "+sock+" connects", func(t *testing.T) {
			t.Parallel()
			sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), net: newFakeNet()}
			sys.net.setSocket(sock, nil)

			c := checkContainerSockets(context.Background(), sys)
			if c.Status != StatusFail || !strings.Contains(c.Detail, "connected to "+sock) || c.Fix == "" {
				t.Fatalf("got %+v, want fail for %s", c, sock)
			}
		})
	}

	t.Run("linux/fail takes precedence over earlier dial error", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), net: newFakeNet()}
		sys.net.setSocket("/var/run/docker.sock", syscall.EIO)
		sys.net.setSocket("/var/lib/incus/unix.socket", nil)

		c := checkContainerSockets(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "connected to /var/lib/incus/unix.socket") || c.Fix == "" {
			t.Fatalf("got %+v, want fail for connected socket", c)
		}
	})

	t.Run("linux/cannot run on timeout", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), net: newFakeNet()}
		sys.net.setSocket("/var/run/crio/crio.sock", context.DeadlineExceeded)

		c := checkContainerSockets(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("linux/cannot run on unexpected dial error", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), net: newFakeNet()}
		sys.net.setSocket("/var/snap/lxd/common/lxd/unix.socket", &net.OpError{Op: "dial", Net: "unix", Err: syscall.EIO})

		c := checkContainerSockets(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("darwin/pass when docker socket absent", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "darwin", fs: newFakeFS(), proc: newFakeProc(501, "alice"), net: newFakeNet()}
		// Linux-only sockets are not probed on macOS.
		sys.net.setSocket("/run/podman/podman.sock", nil)

		c := checkContainerSockets(context.Background(), sys)
		if c.Status != StatusPass || c.Detail != "no container runtime sockets present" || c.Fix != "" {
			t.Fatalf("got %+v, want pass (absent)", c)
		}
	})

	t.Run("darwin/pass when docker socket refused", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "darwin", fs: newFakeFS(), proc: newFakeProc(501, "alice"), net: newFakeNet()}
		sys.net.setSocket("/var/run/docker.sock", &os.PathError{Op: "dial", Path: "/var/run/docker.sock", Err: syscall.EACCES})

		c := checkContainerSockets(context.Background(), sys)
		if c.Status != StatusPass || !strings.Contains(c.Detail, "/var/run/docker.sock") || c.Fix != "" {
			t.Fatalf("got %+v, want pass (refused)", c)
		}
	})

	t.Run("darwin/fail when docker socket connects", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "darwin", fs: newFakeFS(), proc: newFakeProc(501, "alice"), net: newFakeNet()}
		sys.net.setSocket("/var/run/docker.sock", nil)

		c := checkContainerSockets(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "connected to /var/run/docker.sock") || c.Fix == "" {
			t.Fatalf("got %+v, want fail", c)
		}
	})

	t.Run("darwin/cannot run on timeout", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "darwin", fs: newFakeFS(), proc: newFakeProc(501, "alice"), net: newFakeNet()}
		sys.net.setSocket("/var/run/docker.sock", context.DeadlineExceeded)

		c := checkContainerSockets(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("unsupported OS/cannot run", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "freebsd", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), net: newFakeNet()}
		c := checkContainerSockets(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})
}

func TestCheckGroups(t *testing.T) {
	t.Parallel()

	t.Run("linux/pass when no privileged groups and ignores unnamed GID", func(t *testing.T) {
		t.Parallel()
		ids := newFakeIDs(1001, "alice", "/home/alice")
		ids.addGroup(100, "users")
		ids.addGroup(9999, "") // returns user.UnknownGroupIdError
		sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), ids: ids}

		c := checkGroups(sys)
		if c.Status != StatusPass || c.Fix != "" {
			t.Fatalf("got %+v, want pass", c)
		}
	})

	for i, grp := range linuxPrivilegedGroups {
		gid := 200 + i
		t.Run("linux/fail when in "+grp, func(t *testing.T) {
			t.Parallel()
			ids := newFakeIDs(1001, "alice", "/home/alice")
			ids.addGroup(gid, grp)
			sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), ids: ids}

			c := checkGroups(sys)
			if c.Status != StatusFail || !strings.Contains(c.Detail, grp) || c.Fix == "" {
				t.Fatalf("got %+v, want fail mentioning %s", c, grp)
			}
		})
	}

	t.Run("linux/fail lists multiple matched groups sorted", func(t *testing.T) {
		t.Parallel()
		ids := newFakeIDs(1001, "alice", "/home/alice")
		ids.addGroup(27, "sudo")
		ids.addGroup(998, "docker")
		sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), ids: ids}

		c := checkGroups(sys)
		if c.Status != StatusFail || c.Detail != "member of privileged groups: docker, sudo" || c.Fix == "" {
			t.Fatalf("got %+v, want fail with sorted groups", c)
		}
	})

	t.Run("linux/fail takes precedence over lookup error on another GID", func(t *testing.T) {
		t.Parallel()
		ids := newFakeIDs(1001, "alice", "/home/alice")
		ids.addGroup(500, "")
		ids.groupLookupErr[500] = errors.New("nss failure")
		ids.addGroup(998, "docker")
		sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), ids: ids}

		c := checkGroups(sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "docker") || c.Fix == "" {
			t.Fatalf("got %+v, want fail for docker", c)
		}
	})

	t.Run("linux/cannot run when EffectiveGroups fails", func(t *testing.T) {
		t.Parallel()
		ids := newFakeIDs(1001, "alice", "/home/alice")
		ids.groupsErr = errors.New("getgroups failed")
		sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), ids: ids}

		c := checkGroups(sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("linux/cannot run when LookupGroupName returns unexpected error", func(t *testing.T) {
		t.Parallel()
		ids := newFakeIDs(1001, "alice", "/home/alice")
		ids.addGroup(500, "")
		ids.groupLookupErr[500] = errors.New("nss backend unavailable")
		sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), ids: ids}

		c := checkGroups(sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("darwin/pass when only non-privileged groups", func(t *testing.T) {
		t.Parallel()
		ids := newFakeIDs(20, "staff", "/Users/alice")
		ids.addGroup(12, "everyone")
		// Linux-only privileged group names do not fail on macOS.
		ids.addGroup(300, "docker")
		ids.addGroup(301, "disk")
		sys := &fakeSystem{goos: "darwin", fs: newFakeFS(), proc: newFakeProc(501, "alice"), ids: ids}

		c := checkGroups(sys)
		if c.Status != StatusPass || c.Fix != "" {
			t.Fatalf("got %+v, want pass", c)
		}
	})

	for i, grp := range darwinPrivilegedGroups {
		gid := 80 + i
		t.Run("darwin/fail when in "+grp, func(t *testing.T) {
			t.Parallel()
			ids := newFakeIDs(20, "staff", "/Users/alice")
			ids.addGroup(gid, grp)
			sys := &fakeSystem{goos: "darwin", fs: newFakeFS(), proc: newFakeProc(501, "alice"), ids: ids}

			c := checkGroups(sys)
			if c.Status != StatusFail || !strings.Contains(c.Detail, grp) || c.Fix == "" {
				t.Fatalf("got %+v, want fail mentioning %s", c, grp)
			}
		})
	}

	t.Run("darwin/cannot run when EffectiveGroups fails", func(t *testing.T) {
		t.Parallel()
		ids := newFakeIDs(20, "staff", "/Users/alice")
		ids.groupsErr = errors.New("getgroups failed")
		sys := &fakeSystem{goos: "darwin", fs: newFakeFS(), proc: newFakeProc(501, "alice"), ids: ids}

		c := checkGroups(sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("unsupported OS/cannot run", func(t *testing.T) {
		t.Parallel()
		sys := &fakeSystem{goos: "freebsd", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), ids: newFakeIDs(1001, "alice", "/home/alice")}
		c := checkGroups(sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cannot run") {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})
}

func TestCheckGroupsNote(t *testing.T) {
	t.Parallel()

	t.Run("linux/pass when no notable groups", func(t *testing.T) {
		t.Parallel()
		ids := newFakeIDs(1001, "alice", "/home/alice")
		ids.addGroup(100, "users")
		sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), ids: ids}

		c := checkGroupsNote(sys)
		if c.Status != StatusPass || c.Fix != "" || !strings.Contains(c.Detail, "no notable supplementary groups") {
			t.Fatalf("got %+v, want pass with no notable groups", c)
		}
	})

	t.Run("linux/reports systemd-journal and adm as pass note", func(t *testing.T) {
		t.Parallel()
		ids := newFakeIDs(1001, "alice", "/home/alice")
		ids.addGroup(190, "systemd-journal")
		ids.addGroup(4, "adm")
		sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), ids: ids}

		c := checkGroupsNote(sys)
		if c.Status != StatusPass || c.Fix != "" ||
			!strings.Contains(c.Detail, "adm") ||
			!strings.Contains(c.Detail, "systemd-journal") {
			t.Fatalf("got %+v, want pass note for adm and systemd-journal", c)
		}
	})

	t.Run("linux/reports kvm when /dev/kvm is writable and never fails", func(t *testing.T) {
		t.Parallel()
		fs := newFakeFS()
		fs.addFile("/dev/kvm", 0o660, 0, 108, nil)
		ids := newFakeIDs(1001, "alice", "/home/alice")
		ids.addGroup(108, "kvm")
		sys := &fakeSystem{goos: "linux", fs: fs, proc: newFakeProc(1001, "alice"), ids: ids}

		c := checkGroupsNote(sys)
		if c.Status != StatusPass || c.Fix != "" || !strings.Contains(c.Detail, "kvm (writable /dev/kvm)") {
			t.Fatalf("got %+v, want pass note for kvm with writable /dev/kvm", c)
		}
	})

	t.Run("linux/omits kvm note when /dev/kvm is absent or not writable", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			mode bool
		}{
			{name: "absent", mode: false},
			{name: "unwritable", mode: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				fs := newFakeFS()
				if tc.mode {
					fs.addFile("/dev/kvm", 0o600, 0, 108, nil)
				}
				ids := newFakeIDs(1001, "alice", "/home/alice")
				ids.addGroup(108, "kvm")
				sys := &fakeSystem{goos: "linux", fs: fs, proc: newFakeProc(1001, "alice"), ids: ids}

				c := checkGroupsNote(sys)
				if c.Status != StatusPass || c.Fix != "" || !strings.Contains(c.Detail, "no notable supplementary groups") {
					t.Fatalf("got %+v, want pass without kvm note", c)
				}
			})
		}
	})

	t.Run("linux/never fails on EffectiveGroups or LookupGroupName or /dev/kvm errors", func(t *testing.T) {
		t.Parallel()

		t.Run("EffectiveGroups error", func(t *testing.T) {
			t.Parallel()
			ids := newFakeIDs(1001, "alice", "/home/alice")
			ids.groupsErr = errors.New("getgroups failed")
			sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), ids: ids}

			c := checkGroupsNote(sys)
			if c.Status != StatusPass || c.Fix != "" || !strings.Contains(c.Detail, "note unavailable") {
				t.Fatalf("got %+v, want pass even on EffectiveGroups error", c)
			}
		})

		t.Run("LookupGroupName error", func(t *testing.T) {
			t.Parallel()
			ids := newFakeIDs(1001, "alice", "/home/alice")
			ids.addGroup(500, "")
			ids.groupLookupErr[500] = errors.New("nss failure")
			sys := &fakeSystem{goos: "linux", fs: newFakeFS(), proc: newFakeProc(1001, "alice"), ids: ids}

			c := checkGroupsNote(sys)
			if c.Status != StatusPass || c.Fix != "" || !strings.Contains(c.Detail, "note unavailable") {
				t.Fatalf("got %+v, want pass even on LookupGroupName error", c)
			}
		})

		t.Run("/dev/kvm unexpected error", func(t *testing.T) {
			t.Parallel()
			fs := newFakeFS()
			fs.addFile("/dev/kvm", 0o660, 0, 108, nil)
			fs.files["/dev/kvm"].accessErr = syscall.EIO
			ids := newFakeIDs(1001, "alice", "/home/alice")
			ids.addGroup(108, "kvm")
			sys := &fakeSystem{goos: "linux", fs: fs, proc: newFakeProc(1001, "alice"), ids: ids}

			c := checkGroupsNote(sys)
			if c.Status != StatusPass || c.Fix != "" || !strings.Contains(c.Detail, "/dev/kvm check failed") {
				t.Fatalf("got %+v, want pass even on /dev/kvm error", c)
			}
		})
	})

	t.Run("darwin/pass as not applicable", func(t *testing.T) {
		t.Parallel()
		ids := newFakeIDs(20, "staff", "/Users/alice")
		ids.addGroup(4, "adm")
		sys := &fakeSystem{goos: "darwin", fs: newFakeFS(), proc: newFakeProc(501, "alice"), ids: ids}

		c := checkGroupsNote(sys)
		if c.Status != StatusPass || c.Fix != "" || !strings.Contains(c.Detail, "not applicable on macOS") {
			t.Fatalf("got %+v, want pass (not applicable)", c)
		}
	})
}
