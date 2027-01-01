package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/doctor"
	"github.com/victor-akande/weistack/internal/service"
)

type cliFakeDoctorSystem struct {
	doctor.Reach
	goos          string
	uid           int
	username      string
	capEff        uint64
	marker        service.Marker
	markerErr     error
	openErrs      map[string]error
	openDirResult map[string][]string
	openDirErrs   map[string]error
	accessErrs    map[string]error
	files         map[string][]byte
	cmdOut        map[string]string
	cmdExit       map[string]string // command line -> stderr, exits 1
	now           time.Time
}

type cliExitError struct{ code int }

func (e cliExitError) Error() string { return "exit status " + strconv.Itoa(e.code) }
func (e cliExitError) ExitCode() int { return e.code }

func newIsolatedCLIDoctorSystem() *cliFakeDoctorSystem {
	return &cliFakeDoctorSystem{
		goos:     "linux",
		uid:      1001,
		username: "alice",
		marker: service.Marker{
			Format:   service.MarkerFormat,
			Platform: service.PlatformSystemd,
			User:     service.LinuxUser,
			UID:      999,
			GID:      999,
			StateDir: service.LinuxStateDir,
			Port:     8780,
		},
		openErrs: map[string]error{
			"/var/lib/weistack/tls/ca-key.pem":             &os.PathError{Op: "open", Path: "/var/lib/weistack/tls/ca-key.pem", Err: syscall.EACCES},
			"/var/lib/weistack/tls/lan-ca-key.pem":         &os.PathError{Op: "open", Path: "/var/lib/weistack/tls/lan-ca-key.pem", Err: syscall.EACCES},
			"/var/lib/weistack/tls/admin-credentials.json": &os.PathError{Op: "open", Path: "/var/lib/weistack/tls/admin-credentials.json", Err: syscall.EACCES},
			"/var/lib/weistack/data/vault-key.json":        &os.PathError{Op: "open", Path: "/var/lib/weistack/data/vault-key.json", Err: syscall.EACCES},
			"/var/lib/weistack/data/weistack.db":           &os.PathError{Op: "open", Path: "/var/lib/weistack/data/weistack.db", Err: syscall.EACCES},
			"/proc/4321/environ":                           &os.PathError{Op: "open", Path: "/proc/4321/environ", Err: syscall.EACCES},
		},
		openDirResult: map[string][]string{
			"/var/lib/systemd/coredump": {},
		},
		openDirErrs: map[string]error{
			"/var/lib/weistack/data": &os.PathError{Op: "open", Path: "/var/lib/weistack/data", Err: syscall.EACCES},
		},
		accessErrs: map[string]error{
			"/var/lib/weistack": &os.PathError{Op: "access", Path: "/var/lib/weistack", Err: syscall.EACCES},
		},
		files: map[string][]byte{
			"/proc/sys/kernel/yama/ptrace_scope": []byte("1\n"),
			"/proc/sys/kernel/core_pattern":      []byte("|/usr/lib/systemd/systemd-coredump %P\n"),
			"/proc/4321/status":                  []byte("Name:\tweistack\nUid:\t999\t999\t999\t999\n"),
		},
		cmdOut: map[string]string{
			"systemctl show -p LimitCORE weistack.service": "LimitCORE=0\n",
			"getent passwd weistack":                       "weistack:x:999:999:WeiStack:/var/lib/weistack:/usr/sbin/nologin\n",
		},
		cmdExit: map[string]string{
			"sudo -n true": "sudo: a password is required\n",
			"sudo -n -l":   "Sorry, user alice may not run sudo on host.\n",
			"pkcheck --action-id org.freedesktop.policykit.exec --process 1234":        "Not authorized.\n",
			"pkcheck --action-id org.freedesktop.systemd1.manage-units --process 1234": "Not authorized.\n",
		},
		now: time.Date(2026, 12, 18, 14, 30, 0, 0, time.UTC),
	}
}

func (f *cliFakeDoctorSystem) GOOS() string { return f.goos }

func (f *cliFakeDoctorSystem) OpenReadOnly(p string) error {
	if err, ok := f.openErrs[p]; ok {
		return err
	}
	return &os.PathError{Op: "open", Path: p, Err: syscall.ENOENT}
}

func (f *cliFakeDoctorSystem) OpenDir(p string) ([]string, error) {
	if err, ok := f.openDirErrs[p]; ok {
		return nil, err
	}
	if entries, ok := f.openDirResult[p]; ok {
		return entries, nil
	}
	return nil, &os.PathError{Op: "open", Path: p, Err: syscall.ENOENT}
}

func (f *cliFakeDoctorSystem) AccessWrite(p string) error {
	if err, ok := f.accessErrs[p]; ok {
		return err
	}
	return nil
}

func (f *cliFakeDoctorSystem) ReadFile(p string) ([]byte, error) {
	if data, ok := f.files[p]; ok {
		return data, nil
	}
	return nil, &os.PathError{Op: "open", Path: p, Err: syscall.ENOENT}
}

func (f *cliFakeDoctorSystem) Stat(p string) (doctor.FileStat, error) {
	if err, ok := f.openErrs[p]; ok {
		return doctor.FileStat{}, err
	}
	return doctor.FileStat{}, &os.PathError{Op: "stat", Path: p, Err: syscall.ENOENT}
}

func (f *cliFakeDoctorSystem) Lstat(p string) (doctor.FileStat, error) {
	if err, ok := f.openErrs[p]; ok {
		if err != nil {
			return doctor.FileStat{}, err
		}
		return doctor.FileStat{Mode: 0o600}, nil
	}
	if err, ok := f.openDirErrs[p]; ok {
		if err != nil {
			return doctor.FileStat{}, err
		}
		return doctor.FileStat{Mode: fs.ModeDir | 0o700, IsDir: true}, nil
	}
	if _, ok := f.files[p]; ok {
		return doctor.FileStat{Mode: 0o644}, nil
	}
	return doctor.FileStat{Mode: fs.ModeDir | 0o755, IsDir: true}, nil
}

func (f *cliFakeDoctorSystem) WalkDir(root string, fn func(string, doctor.FileStat, error) error) error {
	return fn(root, doctor.FileStat{}, &os.PathError{Op: "lstat", Path: root, Err: syscall.ENOENT})
}

func (f *cliFakeDoctorSystem) Mounts() ([]doctor.Mount, error) { return nil, nil }

func (f *cliFakeDoctorSystem) GetXattr(string, string) ([]byte, error) {
	return nil, syscall.ENODATA
}

func (f *cliFakeDoctorSystem) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	key := name
	if len(args) > 0 {
		key += " " + strings.Join(args, " ")
	}
	if out, ok := f.cmdOut[key]; ok {
		return []byte(out), nil, nil
	}
	if stderr, ok := f.cmdExit[key]; ok {
		return nil, []byte(stderr), cliExitError{code: 1}
	}
	return nil, nil, os.ErrNotExist
}

func (f *cliFakeDoctorSystem) LookPath(file string) (string, error) {
	return "", &exec.Error{Name: file, Err: exec.ErrNotFound}
}

func (f *cliFakeDoctorSystem) DialUnix(_ context.Context, socketPath string) error {
	return &os.PathError{Op: "dial", Path: socketPath, Err: syscall.ENOENT}
}

func (f *cliFakeDoctorSystem) CurrentUser() (int, string, error) {
	return f.uid, f.username, nil
}

func (f *cliFakeDoctorSystem) UserHomeDir() (string, error) {
	return "/home/" + f.username, nil
}

func (f *cliFakeDoctorSystem) EffectiveGroups() ([]int, error) {
	return []int{1001}, nil
}

func (f *cliFakeDoctorSystem) LookupGroupName(gid int) (string, error) {
	if gid == 1001 {
		return f.username, nil
	}
	return "", user.UnknownGroupIdError(strconv.Itoa(gid))
}

func (f *cliFakeDoctorSystem) EffectiveCaps() (uint64, error) {
	return f.capEff, nil
}

func (f *cliFakeDoctorSystem) PID() int { return 1234 }

func (f *cliFakeDoctorSystem) ReadMarker() (service.Marker, error) {
	if f.markerErr != nil {
		return service.Marker{}, f.markerErr
	}
	return f.marker, nil
}

func (f *cliFakeDoctorSystem) Now() time.Time { return f.now }

func runDoctorMain(t *testing.T, sys doctor.System, client *http.Client, vars map[string]string, args ...string) mainResult {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Main(context.Background(), Env{
		Args:   append([]string{"doctor"}, args...),
		Getenv: func(k string) string { return vars[k] },
		Stdout: &out,
		Stderr: &errOut,
		doctor: &doctorHooks{
			system: sys,
			client: client,
		},
	})
	return mainResult{
		code:   code,
		stdout: out.String(),
		stderr: errOut.String(),
	}
}

func newDoctorHealthServer(t *testing.T, serverView string, separatedUser bool, pid int) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_weistack/health" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "ok",
			"isolation": map[string]any{
				"server_view":    serverView,
				"separated_user": separatedUser,
				"verdict":        "unverified: run weistack doctor",
				"pid":            pid,
			},
		})
	}))
	t.Cleanup(ts.Close)
	return ts
}

func TestDoctorCLIUsageAndHelp(t *testing.T) {
	t.Parallel()

	sys := newIsolatedCLIDoctorSystem()

	// -h exits 0 and prints usage to stderr
	res := runDoctorMain(t, sys, nil, nil, "-h")
	if res.code != 0 || res.stdout != "" || !strings.Contains(res.stderr, "weistack doctor") || !strings.Contains(res.stderr, "-require") {
		t.Fatalf("doctor -h = %+v", res)
	}

	// Usage errors exit 2
	for _, args := range [][]string{
		{"-no-such-flag"},
		{"extra"},
		{"-output", "yaml"},
		{"-require", "total"},
		{"-url", "not-a-url"},
		{"-url", "   "},
		{"-url", "ftp://127.0.0.1:8780"},
		{"-url", "http://example.com:8780"},
		{"-url", "http://192.168.1.10:8780"},
		{"-url", "http://user:topsecret@127.0.0.1:8780"},
		{"-url", "http://user@localhost:8780"},
	} {
		r := runDoctorMain(t, sys, nil, nil, args...)
		if r.code != 2 || r.stdout != "" {
			t.Fatalf("doctor %v (text) = %+v, want exit 2", args, r)
		}
		if strings.Contains(r.stderr, "topsecret") {
			t.Fatalf("doctor %v leaked URL secret in stderr: %q", args, r.stderr)
		}
	}

	// JSON error envelope on usage error
	r := runDoctorMain(t, sys, nil, nil, "-require", "total", "-output", "json")
	if r.code != 2 || r.stdout != "" {
		t.Fatalf("doctor bad -require json = %+v, want exit 2", r)
	}
	errEnv := decodeOneJSON[expectedErrorEnvelope](t, r.stderr)
	if errEnv.Error.Kind != "usage" || errEnv.Error.ExitCode != 2 {
		t.Fatalf("doctor JSON usage error = %+v", errEnv)
	}
}

func TestDoctorCLIExitCodesAndOutput(t *testing.T) {
	t.Parallel()

	checkedSepSrv := newDoctorHealthServer(t, doctor.LevelChecked, true, 4321)
	openSrv := newDoctorHealthServer(t, doctor.LevelOpen, false, 4321)

	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedURL := "http://" + closedLn.Addr().String()
	_ = closedLn.Close()

	t.Run("checked with every check passing meets checked and separated", func(t *testing.T) {
		t.Parallel()
		sys := newIsolatedCLIDoctorSystem()
		for _, req := range []string{"", "checked", "separated"} {
			args := []string{"-url", checkedSepSrv.URL}
			if req != "" {
				args = append(args, "-require", req)
			}
			res := runDoctorMain(t, sys, checkedSepSrv.Client(), nil, args...)
			if res.code != 0 || res.stderr != "" {
				t.Fatalf("require=%q: code=%d stderr=%q stdout=%s", req, res.code, res.stderr, res.stdout)
			}
			if !strings.Contains(res.stdout, "level: Checked, separated\n") {
				t.Fatalf("stdout should report Checked, separated:\n%s", res.stdout)
			}
			if !strings.Contains(res.stdout, doctor.ClosingParagraph) {
				t.Fatalf("stdout missing closing paragraph:\n%s", res.stdout)
			}
		}

		resSepJSON := runDoctorMain(t, sys, checkedSepSrv.Client(), nil, "-url", checkedSepSrv.URL, "-output", "json", "-require", "separated")
		if resSepJSON.code != 0 {
			t.Fatalf("require separated (json) = %+v, want exit 0", resSepJSON)
		}
		repJSON := decodeOneJSON[doctor.Report](t, resSepJSON.stdout)
		if repJSON.Level != doctor.LevelChecked || !repJSON.Separated {
			t.Fatalf("require separated (json) report = %+v, want Checked/true", repJSON)
		}
	})

	t.Run("a failing route fails require separated but not require checked", func(t *testing.T) {
		t.Parallel()
		sys := newIsolatedCLIDoctorSystem()
		delete(sys.cmdExit, "sudo -n true")
		sys.cmdOut["sudo -n true"] = ""
		if res := runDoctorMain(t, sys, checkedSepSrv.Client(), nil, "-url", checkedSepSrv.URL, "-require", "checked"); res.code != 0 {
			t.Fatalf("require checked = %+v, want exit 0", res)
		}
		res := runDoctorMain(t, sys, checkedSepSrv.Client(), nil, "-url", checkedSepSrv.URL, "-require", "separated")
		if res.code != 1 || !strings.Contains(res.stdout, "level: Checked\n") || !strings.Contains(res.stdout, "sudo -n true succeeded") {
			t.Fatalf("require separated = %+v, want exit 1 naming sudo", res)
		}
	})

	t.Run("checked not separated passes require checked and fails require separated", func(t *testing.T) {
		t.Parallel()
		sys := newIsolatedCLIDoctorSystem()
		sys.openErrs["/var/lib/weistack/tls/ca-key.pem"] = nil // readable!

		if res := runDoctorMain(t, sys, checkedSepSrv.Client(), nil, "-url", checkedSepSrv.URL); res.code != 0 || res.stderr != "" {
			t.Fatalf("no require = %+v, want exit 0", res)
		}
		if res := runDoctorMain(t, sys, checkedSepSrv.Client(), nil, "-url", checkedSepSrv.URL, "-require", "checked"); res.code != 0 || res.stderr != "" {
			t.Fatalf("require checked = %+v, want exit 0", res)
		}
		res := runDoctorMain(t, sys, checkedSepSrv.Client(), nil, "-url", checkedSepSrv.URL, "-require", "separated")
		if res.code != 1 || !strings.Contains(res.stdout, "level: Checked\n") {
			t.Fatalf("require separated = %+v, want exit 1", res)
		}
	})

	t.Run("open fails require checked and separated", func(t *testing.T) {
		t.Parallel()
		sys := newIsolatedCLIDoctorSystem()
		if res := runDoctorMain(t, sys, openSrv.Client(), nil, "-url", openSrv.URL); res.code != 0 || res.stderr != "" {
			t.Fatalf("open no require = %+v, want exit 0", res)
		}
		if res := runDoctorMain(t, sys, openSrv.Client(), nil, "-url", openSrv.URL, "-require", "checked"); res.code != 1 || res.stderr != "" {
			t.Fatalf("open require checked = %+v, want exit 1", res)
		}
		if res := runDoctorMain(t, sys, openSrv.Client(), nil, "-url", openSrv.URL, "-require", "separated"); res.code != 1 {
			t.Fatalf("open require separated = %+v, want exit 1", res)
		}
	})

	t.Run("unreachable exits 1 and prints unknown report", func(t *testing.T) {
		t.Parallel()
		sys := newIsolatedCLIDoctorSystem()
		res := runDoctorMain(t, sys, nil, nil, "-url", closedURL, "-output", "json")
		if res.code != 1 || res.stderr != "" {
			t.Fatalf("unreachable json = %+v, want exit 1 and empty stderr", res)
		}
		got := decodeOneJSON[doctor.Report](t, res.stdout)
		if got.Level != doctor.LevelUnknown || got.Separated || len(got.Checks) == 0 {
			t.Fatalf("unreachable report = %+v", got)
		}
		for _, c := range got.Checks {
			if c.Status != doctor.StatusFail || c.Detail != doctor.UnreachableDetail {
				t.Errorf("check %s = %+v, want fail (%q)", c.ID, c, doctor.UnreachableDetail)
			}
		}
	})

	t.Run("JSON output shape and WEISTACK_OUTPUT env var", func(t *testing.T) {
		t.Parallel()
		sys := newIsolatedCLIDoctorSystem()
		res := runDoctorMain(t, sys, checkedSepSrv.Client(), map[string]string{"WEISTACK_OUTPUT": "json"}, "-url", checkedSepSrv.URL)
		if res.code != 0 || res.stderr != "" {
			t.Fatalf("WEISTACK_OUTPUT=json = %+v", res)
		}
		assertFieldOrder(t, res.stdout,
			"user", "uid", "checked_at", "level", "separated",
			"scope", "routes_version", "routes_checked", "checks",
		)
		if strings.Contains(res.stdout, "routes_complete") {
			t.Fatalf("JSON report must not have routes_complete:\n%s", res.stdout)
		}
		got := decodeOneJSON[doctor.Report](t, res.stdout)
		if got.User != "alice" || got.UID != 1001 || got.Level != doctor.LevelChecked || !got.Separated ||
			got.RoutesVersion != doctor.RoutesVersion || !slices.Equal(got.RoutesChecked, doctor.Routes) {
			t.Fatalf("JSON report = %+v", got)
		}
	})

	t.Run("Windows prints message and never claims separated", func(t *testing.T) {
		t.Parallel()
		sys := newIsolatedCLIDoctorSystem()
		sys.goos = "windows"
		sys.uid = -1
		sys.markerErr = os.ErrNotExist

		res := runDoctorMain(t, sys, checkedSepSrv.Client(), nil, "-url", checkedSepSrv.URL, "-require", "checked")
		if res.code != 0 || res.stderr != "" || !strings.Contains(res.stdout, doctor.WindowsNote) {
			t.Fatalf("windows require checked = %+v", res)
		}
		resSep := runDoctorMain(t, sys, checkedSepSrv.Client(), nil, "-url", checkedSepSrv.URL, "-require", "separated")
		if resSep.code != 1 || resSep.stderr != "" {
			t.Fatalf("windows require separated = %+v, want exit 1", resSep)
		}
	})
}

func TestDoctorAgainstLiveServer(t *testing.T) {
	t.Parallel()

	data, tls := t.TempDir(), t.TempDir()
	srvVars := persistVars(data)
	srvVars["WEISTACK_TLS_DIR"] = tls
	srvVars["WEISTACK_IAM"] = "enforce"
	inst := startInstance(t, srvVars)

	sys := newIsolatedCLIDoctorSystem()
	sys.markerErr = os.ErrNotExist
	res := runDoctorMain(t, sys, nil, nil, "-url", "http://"+inst.addr, "-output", "json", "-require", "checked")
	if res.code != 0 || res.stderr != "" {
		t.Fatalf("doctor against live server = %+v", res)
	}
	got := decodeOneJSON[doctor.Report](t, res.stdout)
	if got.Level != doctor.LevelChecked || got.Separated {
		t.Fatalf("live server report = %+v, want Checked/false", got)
	}
}
