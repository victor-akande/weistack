package doctor

import (
	"context"
	"errors"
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

		t.Run(goos+"/fail when sudo -n -l prompts for password", func(t *testing.T) {
			t.Parallel()
			sys := &fakeSystem{goos: goos, fs: newFakeFS(), proc: newFakeProc(1001, "alice"), runner: newFakeRun()}
			sys.runner.set("sudo -n true", "", "sudo: a password is required\n", fakeExitError{code: 1})
			sys.runner.set("sudo -n -l", "", "sudo: a password is required\n", fakeExitError{code: 1})

			c := checkSudo(context.Background(), sys)
			if c.Status != StatusFail || !strings.Contains(c.Detail, "password") {
				t.Fatalf("got %+v, want fail on password prompt", c)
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
		sys.runner.handler = func(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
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
