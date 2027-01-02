package app

import (
	"errors"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/authority"
	"github.com/victor-akande/weistack/internal/core/config"
)

// restoreInto unpacks an archive into a new data directory.
func restoreInto(t *testing.T, archive string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "data")
	if msg, err := runCommand(t, nil, "restore", "-data-dir", dst, archive); err != nil {
		t.Fatalf("restore: %v (%s)", err, msg)
	}
	return dst
}

func resetServer(t *testing.T, inst *instance) {
	t.Helper()
	res, err := http.Post("http://"+inst.addr+"/_weistack/reset", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("reset = %d", res.StatusCode)
	}
}

// TestResetAndRestoreLeaveTheRules: neither removes the approval rules or
// brings back others. Where the TLS directory lies in the data directory,
// as in the container image, a backup leaves the rules out and says so
// after a restore, by the witness.
func TestResetAndRestoreLeaveTheRules(t *testing.T) {
	t.Parallel()
	for name, tlsIn := range map[string]string{"as in the image": "tls", "elsewhere in the data directory": "a/b"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			data := t.TempDir()
			vars := persistVars(data)
			vars["WEISTACK_TLS_DIR"] = filepath.Join(data, filepath.FromSlash(tlsIn))
			vars["WEISTACK_IAM"] = "accept"
			tls := vars["WEISTACK_TLS_DIR"]
			inst := startInstance(t, vars)
			applyApprovalRules(t, tls)

			resetServer(t, inst) // makes a backup of its own first
			if approvalRules(t, tls) == nil {
				t.Fatal("reset removed the rules")
			}
			_, port, _ := net.SplitHostPort(inst.addr)
			dir := t.TempDir()
			archives := map[string]string{"online": filepath.Join(dir, "online.tar.gz"), "offline": filepath.Join(dir, "offline.tar.gz")}
			if msg, err := runCommand(t, vars, "backup", "-port", port, archives["online"]); err != nil {
				t.Fatalf("%v (%s)", err, msg)
			}
			if err := inst.stop(t); err != nil {
				t.Fatal(err)
			}
			if msg, err := runCommand(t, vars, "backup", archives["offline"]); err != nil {
				t.Fatalf("%v (%s)", err, msg)
			}
			before, err := filepath.Glob(filepath.Join(data, backupsDir, "*.tar.gz"))
			if err != nil || len(before) != 1 {
				t.Fatalf("the reset's backups: %v, %v", before, err)
			}
			archives["before the reset"] = before[0]
			if tlsIn == imageTLSDir {
				// From outside the container, by the data directory alone.
				archives["without -tls-dir"] = filepath.Join(dir, "outside.tar.gz")
				if msg, err := runCommand(t, map[string]string{"WEISTACK_DATA_DIR": data, "WEISTACK_TLS_DIR": t.TempDir()}, "backup", archives["without -tls-dir"]); err != nil {
					t.Fatalf("%v (%s)", err, msg)
				}
			}

			for made, archive := range archives {
				restored := filepath.Join(restoreInto(t, archive), filepath.FromSlash(tlsIn))
				if _, err := os.Lstat(filepath.Join(restored, authority.DirName)); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("%s: the archive holds the rules (%v)", made, err)
				}
				if _, err := os.Lstat(filepath.Join(restored, authority.WitnessName)); err != nil {
					t.Fatalf("%s: the archive has lost the witness: %v", made, err)
				}
				o := authority.Options{TLSDir: restored}
				var refused *authority.RefusedError
				if _, err := authority.Open(o); !errors.As(err, &refused) || refused.Why != "the approvals record is missing" {
					t.Fatalf("%s: a start after the restore: %v, want a refusal", made, err)
				}
				if _, err := authority.Apply(o, []byte(testApprovalRules)); !errors.As(err, &refused) {
					t.Fatalf("%s: rules apply alone: %v, want a refusal", made, err)
				}
				if code, _, msg := approvals(t, restored, "yes\n", "init", "-reset"); code != exitOK {
					t.Fatalf("%s: init -reset: exit %d, %s", made, code, msg)
				}
				applyApprovalRules(t, restored)
				if approvalRules(t, restored) == nil {
					t.Fatalf("%s: no rules after the way out", made)
				}
			}
			if approvalRules(t, tls) == nil {
				t.Fatal("the backups removed the rules")
			}
		})
	}
	t.Run("without rules", func(t *testing.T) {
		t.Parallel()
		data := t.TempDir()
		vars := persistVars(data)
		vars["WEISTACK_TLS_DIR"] = filepath.Join(data, "tls")
		inst := startInstance(t, vars)
		resetServer(t, inst)
		if err := inst.stop(t); err != nil {
			t.Fatal(err)
		}
		archive := filepath.Join(t.TempDir(), "a.tar.gz")
		if msg, err := runCommand(t, vars, "backup", archive); err != nil {
			t.Fatalf("%v (%s)", err, msg)
		}
		restored := restoreInto(t, archive)
		entries, err := os.ReadDir(filepath.Join(restored, "tls"))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), authority.DirName) {
				t.Errorf("somebody who never used approvals has %s", e.Name())
			}
		}
		if approvalRules(t, filepath.Join(restored, "tls")) != nil {
			t.Fatal("there are rules")
		}
		vars["WEISTACK_DATA_DIR"], vars["WEISTACK_TLS_DIR"] = restored, filepath.Join(restored, "tls")
		startInstance(t, vars)
	})
}

// TestRestoreKeepsPasskeyMode: a backup holds no passkey, and a server from
// it does not go back to approvals by the administrator.
func TestRestoreKeepsPasskeyMode(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	vars := persistVars(data)
	vars["WEISTACK_TLS_DIR"] = filepath.Join(data, "tls")
	vars["WEISTACK_IAM"] = "accept"
	tls := vars["WEISTACK_TLS_DIR"]
	if err := startInstance(t, vars).stop(t); err != nil {
		t.Fatal(err)
	}
	applyApprovalRules(t, tls)
	openTestPage(t, tls)
	run := func(tls, in string, args ...string) string {
		t.Helper()
		code, out, errOut := approvals(t, tls, in, args...)
		if code != exitOK {
			t.Fatalf("%v: exit %d, %s%s", args, code, out, errOut)
		}
		return out
	}
	p := addPasskey(t, tls, codeIn(t, run(tls, "", "enroll", "-approver", "victor")), "laptop", nil)
	archive := filepath.Join(t.TempDir(), "a.tar.gz")
	if msg, err := runCommand(t, vars, "backup", archive); err != nil {
		t.Fatalf("%v (%s)", err, msg)
	}

	restored := filepath.Join(restoreInto(t, archive), "tls")
	var refused *authority.RefusedError
	if _, err := authority.Open(authority.Options{TLSDir: restored}); !errors.As(err, &refused) {
		t.Fatalf("a start after the restore: %v, want a refusal", err)
	}
	run(restored, "yes\n", "init", "-reset")
	a, err := authority.Open(authority.Options{TLSDir: restored})
	if err != nil {
		t.Fatal(err)
	}
	if s, err := a.State(); err != nil || !s.PasskeyMode || len(s.Passkeys) != 0 {
		t.Fatalf("after the reset: %+v, %v", s, err)
	}
	openTestPage(t, restored)
	again := addPasskey(t, restored, codeIn(t, run(restored, "", "recover", "-approver", "victor")), "new", nil)
	if list := run(restored, "", "list"); !strings.Contains(list, again.Name()) || strings.Contains(list, p.Name()) {
		t.Errorf("the passkeys after the way out: %s", list)
	}
}

// TestAuthorityExcludes covers how the two directories can lie.
func TestAuthorityExcludes(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	if err := os.MkdirAll(filepath.Join(data, "real"), 0o700); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	links := map[string]string{filepath.Join(outside, "tls"): filepath.Join(data, "real"), filepath.Join(outside, "data"): data}
	for link, to := range links {
		if err := os.Symlink(to, link); err != nil {
			t.Skip(err)
		}
	}
	for _, c := range []struct{ data, tls, want string }{
		{data, filepath.Join(data, "x"), "x/authority"},
		{data, data, "authority"},
		{data, filepath.Join(outside, "tls"), "real/authority"},
		{filepath.Join(outside, "data"), filepath.Join(data, "real"), "real/authority"},
		{data, outside, ""},
	} {
		cfg := config.Config{DataDir: c.data, TLSDir: c.tls}
		got := authorityExcludes(cfg)
		if got[0] != "tls/authority" {
			t.Errorf("%v: the image's place is not left out: %v", c, got)
		}
		if found := strings.Contains(strings.Join(got[1:], " "), c.want); !found || c.want == "" && len(got) != 1 {
			t.Errorf("%v: %v", c, got)
		}
	}
}
