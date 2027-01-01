package doctor

import (
	"context"
	"errors"
	"io/fs"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/victor-akande/weistack/internal/service"
)

// withPassingRoutes adds the fake command results under which every §4.2
// privilege route passes for the invoking user.
func withPassingRoutes(sys *fakeSystem) *fakeSystem {
	r := sys.runner
	r.set("sudo -n true", "", "sudo: a password is required\n", fakeExitError{code: 1})
	r.set("sudo -n -l", "", "Sorry, user alice may not run sudo on host.\n", fakeExitError{code: 1})
	pid := strconv.Itoa(sys.PID())
	for _, a := range linuxPolkitActions {
		r.set("pkcheck --action-id "+a+" --process "+pid, "", "Not authorized.\n", fakeExitError{code: 1})
	}
	switch sys.GOOS() {
	case "linux":
		r.set("getent passwd "+service.LinuxUser, service.LinuxUser+":x:999:999:WeiStack:"+service.LinuxStateDir+":/usr/sbin/nologin\n", "", nil)
	case "darwin":
		r.set("/usr/bin/dscl . -read /Users/"+service.DarwinUser+" UserShell", "UserShell: /usr/bin/false\n", "", nil)
	}
	return sys
}

// capXattr builds a VFS_CAP_REVISION_2 xattr with the given permitted and
// inheritable low words.
func capXattr(permitted, inheritable uint32) []byte {
	put := func(v uint32) []byte { return []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)} }
	out := put(0x02000000 | 0x1) // revision 2, effective bit
	out = append(out, put(permitted)...)
	out = append(out, put(inheritable)...)
	out = append(out, put(0)...)
	out = append(out, put(0)...)
	return out
}

func newCapSys() *fakeSystem {
	f := newFakeFS()
	f.addDir("/usr", 0o755, 0, 0)
	f.addDir("/usr/bin", 0o755, 0, 0)
	f.addFile("/usr/bin/ls", 0o755, 0, 0, []byte("ELF"))
	ids := newFakeIDs(1001, "alice", "/home/alice")
	f.addDir("/home/alice", 0o700, 1001, 1001)
	return &fakeSystem{goos: "linux", fs: f, proc: newFakeProc(1001, "alice"), runner: newFakeRun(), ids: ids}
}

func TestParseFileCaps(t *testing.T) {
	t.Parallel()
	set, err := parseFileCaps(capXattr(1<<19, 1<<1))
	if err != nil || set != 1<<19|1<<1 {
		t.Fatalf("got %x, %v", set, err)
	}
	if _, err := parseFileCaps([]byte{1, 2}); err == nil {
		t.Fatal("short xattr must fail")
	}
	if _, err := parseFileCaps([]byte{0, 0, 0, 0x09, 0, 0, 0, 0, 0, 0, 0, 0}); err == nil {
		t.Fatal("unknown revision must fail")
	}
}

func TestCheckFileCapabilities(t *testing.T) {
	t.Parallel()

	t.Run("linux/pass when no file has a capability", func(t *testing.T) {
		t.Parallel()
		c := checkFileCapabilities(context.Background(), newCapSys())
		if c.Status != StatusPass || c.Fix != "" {
			t.Fatalf("got %+v, want pass", c)
		}
	})

	for bit, name := range dangerousCaps {
		t.Run("linux/fail on "+name, func(t *testing.T) {
			t.Parallel()
			sys := newCapSys()
			sys.fs.addFile("/usr/bin/tool", 0o755, 0, 0, []byte("ELF"))
			sys.fs.setXattr("/usr/bin/tool", capabilityXattr, capXattr(1<<bit, 0))
			c := checkFileCapabilities(context.Background(), sys)
			if c.Status != StatusFail || !strings.Contains(c.Detail, name) || c.Fix == "" {
				t.Fatalf("got %+v, want fail naming %s", c, name)
			}
		})
	}

	t.Run("linux/fail on an inheritable capability in the home directory", func(t *testing.T) {
		t.Parallel()
		sys := newCapSys()
		sys.fs.addFile("/home/alice/bin/x", 0o700, 1001, 1001, []byte("ELF"))
		sys.fs.setXattr("/home/alice/bin/x", capabilityXattr, capXattr(0, 1<<7))
		c := checkFileCapabilities(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "cap_setuid") {
			t.Fatalf("got %+v, want fail", c)
		}
	})

	t.Run("linux/skips a nosuid mount, where the kernel ignores capabilities", func(t *testing.T) {
		t.Parallel()
		sys := newCapSys()
		sys.fs.addFile("/usr/lib/wsl/drivers/x", 0o755, 0, 0, []byte("ELF"))
		sys.fs.setXattr("/usr/lib/wsl/drivers/x", capabilityXattr, capXattr(1<<7, 0))
		sys.mounts = []Mount{{Point: "/"}, {Point: "/usr/lib/wsl/drivers", NoSUID: true}}
		if c := checkFileCapabilities(context.Background(), sys); c.Status != StatusPass {
			t.Fatalf("got %+v, want pass (nosuid mount skipped)", c)
		}
		// A mount beneath it that honours capabilities keeps it walked.
		sys.mounts = append(sys.mounts, Mount{Point: "/usr/lib/wsl/drivers/sub"})
		if c := checkFileCapabilities(context.Background(), sys); c.Status != StatusFail {
			t.Fatalf("got %+v, want fail (nested suid mount)", c)
		}
	})

	t.Run("linux/pass when the capability is harmless", func(t *testing.T) {
		t.Parallel()
		sys := newCapSys()
		sys.fs.addFile("/usr/bin/ping", 0o755, 0, 0, []byte("ELF"))
		sys.fs.setXattr("/usr/bin/ping", capabilityXattr, capXattr(1<<13, 0)) // cap_net_raw
		if c := checkFileCapabilities(context.Background(), sys); c.Status != StatusPass {
			t.Fatalf("got %+v, want pass", c)
		}
	})

	t.Run("linux/pass when the user cannot execute the file", func(t *testing.T) {
		t.Parallel()
		sys := newCapSys()
		sys.fs.addFile("/usr/bin/svc", 0o750, 0, 999, []byte("ELF"))
		sys.fs.setXattr("/usr/bin/svc", capabilityXattr, capXattr(1<<19, 0))
		if c := checkFileCapabilities(context.Background(), sys); c.Status != StatusPass {
			t.Fatalf("got %+v, want pass", c)
		}
	})

	t.Run("linux/cannot run when xattrs are unreadable everywhere", func(t *testing.T) {
		t.Parallel()
		sys := newCapSys()
		sys.fs.xattrErr = syscall.EOPNOTSUPP
		c := checkFileCapabilities(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "unreadable") {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("linux/cannot run when one file is unreadable among readable ones (C-032-1)", func(t *testing.T) {
		t.Parallel()
		sys := newCapSys()
		sys.fs.addFile("/usr/bin/odd", 0o755, 0, 0, []byte("ELF"))
		sys.fs.files["/usr/bin/odd"].xattrErr = syscall.EOPNOTSUPP
		c := checkFileCapabilities(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "unreadable") {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("linux/cannot run on an unexpected xattr error", func(t *testing.T) {
		t.Parallel()
		sys := newCapSys()
		sys.fs.xattrErr = syscall.EIO
		if c := checkFileCapabilities(context.Background(), sys); c.Status != StatusFail {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("linux/cannot run when groups are unreadable", func(t *testing.T) {
		t.Parallel()
		sys := newCapSys()
		sys.ids.groupsErr = errors.New("boom")
		if c := checkFileCapabilities(context.Background(), sys); c.Status != StatusFail {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("darwin/not applicable", func(t *testing.T) {
		t.Parallel()
		sys := newCapSys()
		sys.goos = "darwin"
		if c := checkFileCapabilities(context.Background(), sys); c.Status != StatusPass {
			t.Fatalf("got %+v, want pass", c)
		}
	})
}

func newSetIDSys(goos string) *fakeSystem {
	f := newFakeFS()
	f.addDir("/usr", 0o755, 0, 0)
	f.addDir("/usr/bin", 0o755, 0, 0)
	f.addFile("/usr/bin/ls", 0o755, 0, 0, []byte("ELF"))
	return &fakeSystem{goos: goos, fs: f, proc: newFakeProc(1001, "alice"), runner: newFakeRun()}
}

func TestCheckSetIDBinaries(t *testing.T) {
	t.Parallel()

	t.Run("linux/pass with no setid files", func(t *testing.T) {
		t.Parallel()
		if c := checkSetIDBinaries(context.Background(), newSetIDSys("linux")); c.Status != StatusPass {
			t.Fatalf("got %+v, want pass", c)
		}
	})

	t.Run("linux/pass when dpkg owns every setid file", func(t *testing.T) {
		t.Parallel()
		sys := newSetIDSys("linux")
		sys.fs.addSetIDFile("/usr/bin/sudo", 0o755|fs.ModeSetuid, 0, 0)
		sys.runner.setPath("dpkg", "/usr/bin/dpkg")
		sys.runner.set("/usr/bin/dpkg -S /usr/bin/sudo", "sudo: /usr/bin/sudo\n", "", nil)
		if c := checkSetIDBinaries(context.Background(), sys); c.Status != StatusPass {
			t.Fatalf("got %+v, want pass", c)
		}
	})

	t.Run("linux/pass through the merged-usr alias", func(t *testing.T) {
		t.Parallel()
		sys := newSetIDSys("linux")
		sys.fs.addSetIDFile("/usr/bin/su", 0o755|fs.ModeSetuid, 0, 0)
		sys.runner.setPath("dpkg", "/usr/bin/dpkg")
		sys.runner.set("/usr/bin/dpkg -S /usr/bin/su", "", "dpkg-query: no path found matching pattern /usr/bin/su\n", fakeExitError{code: 1})
		sys.runner.set("/usr/bin/dpkg -S /bin/su", "util-linux: /bin/su\n", "", nil)
		if c := checkSetIDBinaries(context.Background(), sys); c.Status != StatusPass {
			t.Fatalf("got %+v, want pass", c)
		}
	})

	t.Run("linux/fail on a setgid file no package owns (rpm)", func(t *testing.T) {
		t.Parallel()
		sys := newSetIDSys("linux")
		sys.fs.addDir("/opt", 0o755, 0, 0)
		sys.fs.addSetIDFile("/opt/x/helper", 0o755|fs.ModeSetgid, 0, 0)
		sys.runner.setPath("rpm", "/usr/bin/rpm")
		sys.runner.set("/usr/bin/rpm -qf /opt/x/helper", "file /opt/x/helper is not owned by any package\n", "", fakeExitError{code: 1})
		c := checkSetIDBinaries(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "/opt/x/helper") || c.Fix == "" {
			t.Fatalf("got %+v, want fail", c)
		}
	})

	t.Run("linux/cannot run with no package manager", func(t *testing.T) {
		t.Parallel()
		sys := newSetIDSys("linux")
		sys.fs.addSetIDFile("/usr/bin/sudo", 0o755|fs.ModeSetuid, 0, 0)
		c := checkSetIDBinaries(context.Background(), sys)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "neither dpkg nor rpm") {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("linux/cannot run when the package query errors", func(t *testing.T) {
		t.Parallel()
		sys := newSetIDSys("linux")
		sys.fs.addSetIDFile("/usr/bin/sudo", 0o755|fs.ModeSetuid, 0, 0)
		sys.runner.setPath("dpkg", "/usr/bin/dpkg")
		sys.runner.set("/usr/bin/dpkg -S /usr/bin/sudo", "", "", context.DeadlineExceeded)
		if c := checkSetIDBinaries(context.Background(), sys); c.Status != StatusFail {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("darwin/fail on setid outside the sealed volume", func(t *testing.T) {
		t.Parallel()
		sys := newSetIDSys("darwin")
		sys.fs.addDir("/usr/local", 0o755, 0, 0)
		sys.fs.addSetIDFile("/usr/local/bin/tool", 0o755|fs.ModeSetuid, 0, 0)
		if c := checkSetIDBinaries(context.Background(), sys); c.Status != StatusFail || c.Fix == "" {
			t.Fatalf("got %+v, want fail", c)
		}
	})

	t.Run("darwin/pass with none", func(t *testing.T) {
		t.Parallel()
		if c := checkSetIDBinaries(context.Background(), newSetIDSys("darwin")); c.Status != StatusPass {
			t.Fatalf("got %+v, want pass", c)
		}
	})
}

func TestCheckServiceAccount(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	newSys := func(shell string) *fakeSystem {
		sys := isolatedLinuxFake(false)
		sys.runner.set("getent passwd weistack", "weistack:x:999:999:WeiStack:/var/lib/weistack:"+shell+"\n", "", nil)
		return sys
	}

	t.Run("linux/pass with nologin and unreadable keys", func(t *testing.T) {
		t.Parallel()
		if c := checkServiceAccount(ctx, newSys("/usr/sbin/nologin"), newSys("").marker, nil); c.Status != StatusPass {
			t.Fatalf("got %+v, want pass", c)
		}
	})

	t.Run("linux/pass with /bin/false", func(t *testing.T) {
		t.Parallel()
		sys := newSys("/bin/false")
		if c := checkServiceAccount(ctx, sys, sys.marker, nil); c.Status != StatusPass {
			t.Fatalf("got %+v, want pass", c)
		}
	})

	t.Run("linux/fail with a login shell", func(t *testing.T) {
		t.Parallel()
		sys := newSys("/bin/bash")
		c := checkServiceAccount(ctx, sys, sys.marker, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "/bin/bash") || c.Fix == "" {
			t.Fatalf("got %+v, want fail", c)
		}
	})

	t.Run("linux/fail when authorized_keys is readable", func(t *testing.T) {
		t.Parallel()
		sys := newSys("/usr/sbin/nologin")
		sys.fs.addDir("/home/ws", 0o755, 999, 999)
		sys.fs.addDir("/home/ws/.ssh", 0o755, 999, 999)
		sys.fs.addFile("/home/ws/.ssh/authorized_keys", 0o644, 999, 999, []byte("ssh-ed25519 AAAA"))
		sys.runner.set("getent passwd weistack", "weistack:x:999:999::/home/ws:/usr/sbin/nologin\n", "", nil)
		c := checkServiceAccount(ctx, sys, sys.marker, nil)
		if c.Status != StatusFail || !strings.Contains(c.Detail, "authorized_keys") {
			t.Fatalf("got %+v, want fail", c)
		}
	})

	t.Run("linux/cannot run when getent is missing", func(t *testing.T) {
		t.Parallel()
		sys := isolatedLinuxFake(false)
		if c := checkServiceAccount(ctx, sys, sys.marker, nil); c.Status != StatusFail || c.Fix != "" {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("linux/cannot run on unexpected getent output", func(t *testing.T) {
		t.Parallel()
		sys := newSys("/usr/sbin/nologin")
		sys.runner.set("getent passwd weistack", "garbage\n", "", nil)
		if c := checkServiceAccount(ctx, sys, sys.marker, nil); c.Status != StatusFail {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("cannot run without a marker", func(t *testing.T) {
		t.Parallel()
		sys := newSys("/usr/sbin/nologin")
		if c := checkServiceAccount(ctx, sys, service.Marker{}, errors.New("missing")); c.Status != StatusFail {
			t.Fatalf("got %+v, want fail (cannot run)", c)
		}
	})

	t.Run("darwin/pass and fail on UserShell", func(t *testing.T) {
		t.Parallel()
		sys := isolatedDarwinFake(false)
		sys.runner.set("/usr/bin/dscl . -read /Users/_weistack UserShell", "UserShell: /usr/bin/false\n", "", nil)
		if c := checkServiceAccount(ctx, sys, sys.marker, nil); c.Status != StatusPass {
			t.Fatalf("got %+v, want pass", c)
		}
		sys.runner.set("/usr/bin/dscl . -read /Users/_weistack UserShell", "UserShell: /bin/zsh\n", "", nil)
		if c := checkServiceAccount(ctx, sys, sys.marker, nil); c.Status != StatusFail || c.Fix == "" {
			t.Fatalf("got %+v, want fail", c)
		}
	})
}

// TestReportSeparatedNeedsEveryRoute proves that, with every direct check
// passing, any one failing route makes separated false.
func TestReportSeparatedNeedsEveryRoute(t *testing.T) {
	t.Parallel()
	srv := newHealthTestServer(t, LevelChecked, true, 4321)

	rep := Run(context.Background(), Options{System: withPassingRoutes(isolatedLinuxFake(false)), HTTPClient: srv.Client(), URL: srv.URL})
	for _, c := range rep.Checks {
		if c.Status != StatusPass {
			t.Fatalf("baseline check failed: %+v", c)
		}
	}
	if !rep.Separated || !rep.Meets(RequireSeparated) {
		t.Fatalf("baseline must be separated: %+v", rep)
	}

	breakers := map[string]func(*fakeSystem){
		"sudo": func(s *fakeSystem) { s.runner.set("sudo -n true", "", "", nil) },
		"polkit": func(s *fakeSystem) {
			s.runner.set("pkcheck --action-id org.freedesktop.policykit.exec --process 1234", "", "", nil)
		},
		"container-sockets": func(s *fakeSystem) {
			s.net = newFakeNet()
			s.net.setSocket("/var/run/docker.sock", nil)
		},
		"groups": func(s *fakeSystem) {
			s.ids = newFakeIDs(1001, "alice", "/home/alice")
			s.ids.addGroup(998, "docker")
		},
		"file-capabilities": func(s *fakeSystem) {
			s.fs.addFile("/usr/bin/tool", 0o755, 0, 0, []byte("ELF"))
			s.fs.setXattr("/usr/bin/tool", capabilityXattr, capXattr(1<<19, 0))
		},
		"setid-binaries": func(s *fakeSystem) {
			s.fs.addSetIDFile("/usr/local/bin/x", 0o755|fs.ModeSetuid, 0, 0)
			s.runner.setPath("dpkg", "/usr/bin/dpkg")
			s.runner.set("/usr/bin/dpkg -S /usr/local/bin/x", "", "", fakeExitError{code: 1})
		},
		"service-account": func(s *fakeSystem) {
			s.runner.set("getent passwd weistack", "weistack:x:999:999::/var/lib/weistack:/bin/bash\n", "", nil)
		},
	}
	for name, breakIt := range breakers {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sys := withPassingRoutes(isolatedLinuxFake(false))
			breakIt(sys)
			rep := Run(context.Background(), Options{System: sys, HTTPClient: srv.Client(), URL: srv.URL})
			if rep.Separated || rep.Meets(RequireSeparated) {
				t.Fatalf("separated must be false when %s fails", name)
			}
			var failed bool
			for _, c := range rep.Checks {
				if c.ID == name && c.Status == StatusFail {
					failed = true
				}
			}
			if !failed {
				t.Fatalf("route %s did not fail: %+v", name, rep.Checks)
			}
		})
	}
}

// TestFileCapabilitiesKnownHelper covers D2 (Copilot 041's alternative):
// snap-confine passes only at its path, owned by snapd, unmodified, with
// no capability beyond snapd's set.
func TestFileCapabilitiesKnownHelper(t *testing.T) {
	t.Parallel()
	const p = "/usr/lib/snapd/snap-confine"
	exit1 := fakeExitError{code: 1}
	setup := func(caps uint32) *fakeSystem {
		sys := newCapSys()
		sys.fs.addDir("/usr/lib", 0o755, 0, 0)
		sys.fs.addDir("/usr/lib/snapd", 0o755, 0, 0)
		sys.fs.addFile(p, 0o755, 0, 0, []byte("ELF"))
		sys.fs.setXattr(p, capabilityXattr, capXattr(caps, 0))
		sys.runner.setPath("dpkg", "/usr/bin/dpkg")
		sys.runner.set("/usr/bin/dpkg -S "+p, "snapd: "+p+"\n", "", nil)
		sys.runner.set("/usr/bin/dpkg --verify snapd", "", "", nil)
		return sys
	}
	for _, tc := range []struct {
		name   string
		caps   uint32
		mutate func(*fakeSystem)
		want   string
		detail string
	}{
		{"verified passes", snapConfineCaps, nil, StatusPass, "verified as its package installed it"},
		{"modified fails", snapConfineCaps, func(s *fakeSystem) {
			s.runner.set("/usr/bin/dpkg --verify snapd", "??5??????   "+p+"\n", "", exit1)
		}, StatusFail, "not as its package installed it"},
		{"another file of the package modified still passes", snapConfineCaps, func(s *fakeSystem) {
			s.runner.set("/usr/bin/dpkg --verify snapd", "??5?????? c /etc/apparmor.d/usr.lib.snapd.snap-confine.real\n", "", exit1)
		}, StatusPass, "verified"},
		{"owned by another package fails", snapConfineCaps, func(s *fakeSystem) {
			s.runner.set("/usr/bin/dpkg -S "+p, "evil: "+p+"\n", "", nil)
		}, StatusFail, "not as its package installed it"},
		{"in no package fails", snapConfineCaps, func(s *fakeSystem) {
			s.runner.set("/usr/bin/dpkg -S "+p, "", "dpkg-query: no path found\n", exit1)
		}, StatusFail, "not as its package installed it"},
		{"no dpkg cannot run", snapConfineCaps, func(s *fakeSystem) {
			s.runner.setPathErr("dpkg", errors.New("not found"))
		}, StatusFail, "cannot run"},
		{"an unreadable verifier line cannot run", snapConfineCaps, func(s *fakeSystem) {
			s.runner.set("/usr/bin/dpkg --verify snapd", "Datei geändert: "+p+"\n", "", exit1)
		}, StatusFail, "cannot run"},
		{"verifier warnings on stderr cannot run, even with exit 0", snapConfineCaps, func(s *fakeSystem) {
			s.runner.set("/usr/bin/dpkg --verify snapd", "", "dpkg: warning: cannot open /usr/lib/snapd/x: Permission denied\n", nil)
		}, StatusFail, "cannot run"},
		{"a missing helper fails", snapConfineCaps, func(s *fakeSystem) {
			s.runner.set("/usr/bin/dpkg --verify snapd", "missing     "+p+"\n", "", exit1)
		}, StatusFail, "not as its package installed it"},
		{"verify error cannot run", snapConfineCaps, func(s *fakeSystem) {
			s.runner.set("/usr/bin/dpkg --verify snapd", "", "dpkg: error: cannot access archive\n", fakeExitError{code: 2})
		}, StatusFail, "cannot run"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sys := setup(tc.caps)
			if tc.mutate != nil {
				tc.mutate(sys)
			}
			c := checkFileCapabilities(context.Background(), sys)
			if c.Status != tc.want || !strings.Contains(c.Detail, tc.detail) {
				t.Fatalf("got %+v, want %s containing %q", c, tc.want, tc.detail)
			}
		})
	}

	t.Run("a harmless extra capability still passes", func(t *testing.T) {
		t.Parallel()
		sys := setup(snapConfineCaps | 1<<13) // cap_net_raw
		if c := checkFileCapabilities(context.Background(), sys); c.Status != StatusPass {
			t.Fatalf("got %+v, want pass", c)
		}
	})

	t.Run("the same file elsewhere fails", func(t *testing.T) {
		t.Parallel()
		sys := newCapSys()
		sys.fs.addFile("/usr/bin/snap-confine", 0o755, 0, 0, []byte("ELF"))
		sys.fs.setXattr("/usr/bin/snap-confine", capabilityXattr, capXattr(snapConfineCaps, 0))
		if c := checkFileCapabilities(context.Background(), sys); c.Status != StatusFail {
			t.Fatalf("got %+v, want fail", c)
		}
	})
}

func TestParseMountinfo(t *testing.T) {
	t.Parallel()
	in := "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda rw\n" +
		"90 22 0:50 / /usr/lib/wsl/drivers ro,nosuid,nodev,noatime - 9p drivers ro\n" +
		"91 22 0:51 / /mnt/my\\040disk rw,nosuid - ext4 /dev/sdb rw\n"
	got := parseMountinfo(in)
	want := []Mount{{Point: "/"}, {Point: "/usr/lib/wsl/drivers", NoSUID: true}, {Point: "/mnt/my disk", NoSUID: true}}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("mount %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// newrole passes from either package that has it, unmodified.
func TestFileCapabilitiesNewrole(t *testing.T) {
	t.Parallel()
	const p = "/usr/bin/newrole"
	for _, tc := range []struct {
		pkg, verify, want string
		caps              uint32
	}{
		{"policycoreutils", "", StatusPass, newroleCaps | 1<<8 | 1<<29},
		{"policycoreutils-newrole", "", StatusPass, newroleCaps},
		{"evil", "", StatusFail, newroleCaps},
		{"policycoreutils", "S.5....T.    " + p + "\n", StatusFail, newroleCaps},
		{"policycoreutils", "", StatusFail, newroleCaps | 1<<7},
	} {
		sys := newCapSys()
		sys.fs.addFile(p, 0o755, 0, 0, []byte("ELF"))
		sys.fs.setXattr(p, capabilityXattr, capXattr(tc.caps, 0))
		sys.runner.setPath("rpm", "/usr/bin/rpm")
		sys.runner.set("/usr/bin/rpm -qf --queryformat %{NAME} "+p, tc.pkg, "", nil)
		var err error
		if tc.verify != "" {
			err = fakeExitError{code: 1}
		}
		sys.runner.set("/usr/bin/rpm -V "+tc.pkg, tc.verify, "", err)
		if got := checkFileCapabilities(context.Background(), sys); got.Status != tc.want {
			t.Errorf("%+v: %+v", tc, got)
		}
	}
}
