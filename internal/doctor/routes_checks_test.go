package doctor

import (
	"context"
	"errors"
	"os/exec"
	"strings"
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
