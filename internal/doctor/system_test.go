package doctor

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestSystemHasNoPtraceMethod(t *testing.T) {
	t.Parallel()

	sysType := reflect.TypeOf((*System)(nil)).Elem()
	if sysType.Kind() != reflect.Interface {
		t.Fatalf("System is %v, want interface", sysType.Kind())
	}
	if sysType.NumMethod() == 0 {
		t.Fatal("System interface has no methods")
	}
	for i := range sysType.NumMethod() {
		name := sysType.Method(i).Name
		lower := strings.ToLower(name)
		for _, forbidden := range []string{"ptrace", "task_for_pid", "taskforpid"} {
			if strings.Contains(lower, forbidden) {
				t.Errorf("System interface must not have a ptrace/task_for_pid method; found %q", name)
			}
		}
	}
}

func TestRoutesVersionAndList(t *testing.T) {
	t.Parallel()

	if RoutesVersion != 1 {
		t.Fatalf("RoutesVersion = %d, want 1", RoutesVersion)
	}
	want := []string{"sudo", "doas", "polkit", "container-sockets", "groups", "file-capabilities", "setid-binaries", "service-account", "server-process"}
	if !slices.Equal(Routes, want) {
		t.Fatalf("Routes = %v, want the nine §4.2 routes %v", Routes, want)
	}
}

func TestParseProcCapEff(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		input   string
		want    uint64
		wantErr bool
	}{
		{
			name:  "zero",
			input: "Name:\tweistack\nCapInh:\t0000000000000000\nCapEff:\t0000000000000000\n",
			want:  0,
		},
		{
			name:  "cap_sys_ptrace bit 19",
			input: "CapEff:\t0000000000080000\n",
			want:  1 << 19,
		},
		{
			name:  "full root mask",
			input: "CapEff:\t000001ffffffffff\n",
			want:  0x000001ffffffffff,
		},
		{
			name:    "missing line",
			input:   "Name:\tweistack\nUid:\t1001\t1001\t1001\t1001\n",
			wantErr: true,
		},
		{
			name:    "empty value",
			input:   "CapEff:\t   \n",
			wantErr: true,
		},
		{
			name:    "invalid hex",
			input:   "CapEff:\tzzzz\n",
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseProcCapEff([]byte(tc.input))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseProcCapEff(%q) = %x, want error", tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseProcCapEff(%q): %v", tc.input, err)
			}
			if got != tc.want {
				t.Fatalf("parseProcCapEff = %#x, want %#x", got, tc.want)
			}
		})
	}
}

func TestFakeFSPermissions(t *testing.T) {
	t.Parallel()

	fs := newFakeFS()
	fs.addDir("/var/lib/weistack", 0o700, 999, 999)
	fs.addDir("/var/lib/weistack/tls", 0o700, 999, 999)
	fs.addFile("/var/lib/weistack/tls/ca-key.pem", 0o600, 999, 999, []byte("secret"))
	fs.addDir("/var/lib/weistack/data", 0o700, 999, 999)
	fs.addFile("/var/lib/weistack/data/weistack.db", 0o600, 999, 999, []byte("db"))

	// Unprivileged user alice (1001) is denied by 0700 parent directory.
	if err := fs.openReadOnly("/var/lib/weistack/tls/ca-key.pem", 1001, nil); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("alice openReadOnly ca-key = %v, want EACCES", err)
	}
	if _, err := fs.openDir("/var/lib/weistack/data", 1001, nil); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("alice openDir data = %v, want EACCES", err)
	}
	if err := fs.accessWrite("/var/lib/weistack", 1001, nil); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("alice accessWrite state = %v, want EACCES", err)
	}

	// Root (0) and the service user (999) can open, list, and write.
	for _, uid := range []uint32{0, 999} {
		if err := fs.openReadOnly("/var/lib/weistack/tls/ca-key.pem", uid, nil); err != nil {
			t.Fatalf("uid %d openReadOnly ca-key = %v, want nil", uid, err)
		}
		entries, err := fs.openDir("/var/lib/weistack/data", uid, nil)
		if err != nil || !slices.Equal(entries, []string{"weistack.db"}) {
			t.Fatalf("uid %d openDir data = (%v, %v), want ([weistack.db], nil)", uid, entries, err)
		}
		if err := fs.accessWrite("/var/lib/weistack", uid, nil); err != nil {
			t.Fatalf("uid %d accessWrite state = %v, want nil", uid, err)
		}
	}

	// Missing file in accessible dir returns ENOENT.
	fs.addDir("/tmp/open", 0o755, 0, 0)
	if err := fs.openReadOnly("/tmp/open/missing", 1001, nil); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file err = %v, want ErrNotExist", err)
	}
}

func TestFakeProcAndRun(t *testing.T) {
	t.Parallel()

	proc := newFakeProc(1001, "alice")
	proc.addProcess(4321, 999)
	runner := newFakeRun()
	runner.set("systemctl show -p LimitCORE weistack.service", "LimitCORE=0\n", "", nil)

	sys := &fakeSystem{
		goos:   "linux",
		fs:     newFakeFS(),
		proc:   proc,
		runner: runner,
	}

	uid, name, err := sys.CurrentUser()
	if err != nil || uid != 1001 || name != "alice" {
		t.Fatalf("CurrentUser = (%d, %q, %v), want (1001, alice, nil)", uid, name, err)
	}
	if err := sys.OpenReadOnly("/proc/4321/environ"); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("OpenReadOnly environ = %v, want EACCES", err)
	}
	status, err := sys.ReadFile("/proc/4321/status")
	if err != nil || !strings.Contains(string(status), "Uid:\t999\t999\t999\t999") {
		t.Fatalf("ReadFile status = (%q, %v)", status, err)
	}
	out, _, err := sys.Run(context.Background(), "systemctl", "show", "-p", "LimitCORE", "weistack.service")
	if err != nil || string(out) != "LimitCORE=0\n" {
		t.Fatalf("Run systemctl = (%q, %v)", out, err)
	}
	if _, _, err := sys.Run(context.Background(), "missing-bin"); !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("missing command err = %v, want ErrNotFound", err)
	}
}

func TestRunWithTimeoutCancelled(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := runWithTimeout(ctx, time.Second, "true")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("runWithTimeout with cancelled ctx = %v, want context.Canceled", err)
	}
}

// #311: package-manager queries get the longer limit, by base name.
func TestCommandTimeout(t *testing.T) {
	for name, want := range map[string]time.Duration{
		"/usr/bin/dpkg": PackageCommandTimeout, "dpkg-query": PackageCommandTimeout, "/bin/rpm": PackageCommandTimeout,
		"/usr/bin/getcap": CommandTimeout, "sudo": CommandTimeout,
	} {
		if got := commandTimeout(name); got != want {
			t.Errorf("commandTimeout(%q) = %s, want %s", name, got, want)
		}
	}
}
