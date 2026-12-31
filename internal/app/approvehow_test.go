package app

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/service"
)

// The command in a refusal is one for where WeiStack runs, and a client
// finds it in the message again.
func TestHowToApprove(t *testing.T) {
	orig := executable
	t.Cleanup(func() { executable = orig })
	const id = "ap-7k2m9qxw4tzb6c3d"
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: config.DefaultPort}
	terminal := config.Config{Host: config.DefaultHost}
	secret := madeUpPassword()
	for _, tc := range []struct {
		name    string
		cfg     config.Config
		addr    net.Addr
		src     fakeIsolationSource // of a service, if it has a marker
		exe     string
		vars    map[string]string
		want    string
		ownKeys bool
	}{
		{name: "terminal", cfg: terminal, want: "weistack approve " + id},
		{name: "windows", cfg: terminal, src: fakeIsolationSource{osName: "windows", marker: service.Marker{UID: 998, StateDir: "/s", Binary: "/usr/bin/weistack"}, uid: 998}, want: "weistack approve " + id},
		{name: "another port", cfg: terminal, addr: &net.TCPAddr{Port: 8790}, want: "weistack approve " + id + " -port 8790"},
		{name: "another host", cfg: config.Config{Host: "::1"}, addr: &net.TCPAddr{Port: 8790}, want: "weistack approve " + id + " -host ::1 -port 8790"},
		{name: "the image", cfg: config.Config{Host: "0.0.0.0", InContainer: true, TLSDir: "/data/tls"}, exe: "/weistack", vars: map[string]string{"WEISTACK_TLS_DIR": "/data/tls"}, want: "/weistack approve " + id},
		{name: "the image with -tls-dir", cfg: config.Config{Host: "0.0.0.0", InContainer: true, TLSDir: "/other"}, exe: "/weistack", vars: map[string]string{"WEISTACK_TLS_DIR": "/data/tls"}, want: "/weistack approve " + id, ownKeys: true},
		{name: "another image", cfg: config.Config{Host: "0.0.0.0", InContainer: true}, exe: "/usr/bin/weistack", want: "weistack approve " + id},
		{name: "/weistack in no container", cfg: terminal, exe: "/weistack", want: "weistack approve " + id},
		{name: "another TLS directory", cfg: config.Config{Host: config.DefaultHost, TLSDir: "/home/ann/tls"}, want: "weistack approve " + id, ownKeys: true},
		{name: "own keys", cfg: config.Config{Host: config.DefaultHost, AdminAccessKey: "ADMINKEY1", AdminSecretKey: secret}, want: "weistack approve " + id, ownKeys: true},
		{
			name: "Linux service", cfg: config.Config{Host: config.DefaultHost, TLSDir: filepath.Join(service.LinuxStateDir, "tls")}, addr: &net.TCPAddr{Port: 8790},
			src:  fakeIsolationSource{marker: service.Marker{UID: 998, StateDir: service.LinuxStateDir, Binary: "/usr/local/bin/weistack"}, uid: 998},
			want: "sudo /usr/local/bin/weistack approve " + id + " -service",
		},
		{
			name: "macOS service", cfg: config.Config{Host: config.DefaultHost, TLSDir: filepath.Join(service.DarwinStateDir, "tls")},
			src:  fakeIsolationSource{osName: "darwin", marker: service.Marker{UID: 850, StateDir: service.DarwinStateDir, Binary: "/usr/local/libexec/weistack/weistack"}, uid: 850},
			want: "sudo /usr/local/libexec/weistack/weistack approve " + id + " -service",
		},
	} {
		if tc.addr == nil {
			tc.addr = addr
		}
		executable = func() (string, error) { return tc.exe, nil }
		env := Env{Getenv: func(k string) string { return tc.vars[k] }}
		how := howToApprove(tc.cfg, env, isInstalledService(tc.cfg, tc.src), tc.src, tc.addr)
		if got := how.For(id); got != tc.want || how.OwnKeys != tc.ownKeys {
			t.Errorf("%s: %q, own keys %v; want %q, %v", tc.name, got, how.OwnKeys, tc.want, tc.ownKeys)
		}
		if got, ownKeys := approval.CommandIn(`waiting as `+id+`: "`+how.For(id)+`"`, id, "http://"+net.JoinHostPort(clientHost(tc.cfg), strconv.Itoa(tc.addr.(*net.TCPAddr).Port))); got != tc.want || ownKeys {
			t.Errorf("%s: a client reads %q, own keys %v", tc.name, got, ownKeys)
		}
	}
}

// wantHow is the whole answer to a call that waits, first and again.
func wantHow(t *testing.T, r *ruled, how string) {
	t.Helper()
	const again = " Send the same request again once it is approved."
	status, out := r.remove(t)
	id := waitsAs(out)
	how = strings.ReplaceAll(how, "ID", id)
	if want := "This request needs a person's approval. It is waiting as " + id + ": " + how + again; status != http.StatusForbidden || id == "" || serverErrorMessage([]byte(out)) != want {
		t.Errorf("needed: %d %s\nwant %s", status, out, want)
	}
	if _, out := r.remove(t); serverErrorMessage([]byte(out)) != "Approval "+id+" is still waiting for a person: "+how+again {
		t.Errorf("waiting: %s", out)
	}
}

// A server says the command with the port that it got, and not where its
// keys are.
func TestRefusalNamesTheCommand(t *testing.T) {
	const terminal = `where WeiStack runs, the administrator can approve it with "weistack approve ID -port `
	t.Run("terminal", func(t *testing.T) {
		tls := t.TempDir()
		applyRules(t, tls, vpcRule)
		r := startRuled(t, tls, t.TempDir()).populate(t)
		_, port, _ := net.SplitHostPort(r.inst.addr)
		wantHow(t, r, terminal+port+`" (`+approval.KeysNote+`).`)
	})
	t.Run("service", func(t *testing.T) {
		origIso, origWitness := newServerIsolationSource, approvalsRootWitness
		t.Cleanup(func() { newServerIsolationSource, approvalsRootWitness = origIso, origWitness })
		approvalsRootWitness = filepath.Join(t.TempDir(), "approvals.json")
		state := t.TempDir()
		tls := filepath.Join(state, "tls")
		if err := os.Mkdir(tls, 0o700); err != nil {
			t.Fatal(err)
		}
		applyRules(t, tls, vpcRule)
		newServerIsolationSource = func() isolationSource {
			return diskIsolationSource{fakeIsolationSource{marker: service.Marker{UID: 998, StateDir: state, Binary: "/usr/local/bin/weistack"}, uid: 998}}
		}
		r := startRuled(t, tls, t.TempDir()).populate(t)
		wantHow(t, r, `where WeiStack runs, the administrator can approve it with "sudo /usr/local/bin/weistack approve ID -service".`)
	})
}

// markerSystem is a system on which the service was installed with binary,
// or without one if that is empty.
func markerSystem(t *testing.T, goos, binary string) *service.System {
	t.Helper()
	raw, err := service.Marker{Format: service.MarkerFormat, Binary: binary}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return &service.System{
		GOOS: goos,
		Lstat: func(p string) (service.FileMeta, error) {
			switch {
			case binary == "":
				return service.FileMeta{}, os.ErrNotExist
			case p == service.MarkerPath:
				return service.FileMeta{Mode: 0o644}, nil
			}
			return service.FileMeta{Mode: os.ModeDir | 0o755}, nil
		},
		EvalSymlinks: func(p string) (string, error) { return p, nil },
		ReadFile:     func(string) ([]byte, error) { return raw, nil },
	}
}

// A user without the administrator's keys is told whose they are, and not
// that WeiStack does not run.
func TestApproveWithoutKeys(t *testing.T) {
	orig := newServiceSystem
	t.Cleanup(func() { newServiceSystem = orig })
	const none = "if WeiStack is running, give the -tls-dir that it was started with, as the user who started it; if not, start it first"
	for _, tc := range []struct{ name, goos, binary, way string }{
		{"terminal", "linux", "", none},
		{"windows", "windows", "/usr/bin/weistack", none},
		{"Linux service", "linux", "/usr/local/bin/weistack", "for the service, run: sudo /usr/local/bin/weistack CMD -service; for a WeiStack started from a terminal, give the -tls-dir that it was started with, as the user who started it"},
		{"macOS service", "darwin", "/usr/local/libexec/weistack/weistack", "for the service, run: sudo /usr/local/libexec/weistack/weistack CMD -service; for a WeiStack started from a terminal, give the -tls-dir that it was started with, as the user who started it"},
	} {
		newServiceSystem = func() *service.System { return markerSystem(t, tc.goos, tc.binary) }
		for _, unreadable := range []bool{false, true} {
			tls := t.TempDir()
			if unreadable {
				if runtime.GOOS == "windows" || os.Geteuid() == 0 {
					continue // every file can be read
				}
				if err := os.WriteFile(filepath.Join(tls, adminCredentialsFile), []byte("{}"), 0o000); err != nil {
					t.Fatal(err)
				}
			}
			for cmd, args := range map[string][]string{
				"approve ap-7k2m9qxw4tzb6c3d":       {"approve", "ap-7k2m9qxw4tzb6c3d"},
				"approve ap-7k2m9qxw4tzb6c3d -deny": {"approve", "-deny", "ap-7k2m9qxw4tzb6c3d"},
				"approvals status":                  {"approvals", "status"},
			} {
				var out bytes.Buffer
				code := Main(context.Background(), Env{
					Args: append(args, "-tls-dir", tls, "-port", noServerPort(t), "-output", "json"), Getenv: func(string) string { return "" }, Stdout: &out, Stderr: &out,
				})
				want := "no administrator keys that this user can read in " + tls + ": " + strings.ReplaceAll(tc.way, "CMD", cmd)
				wantCode := exitData
				if cmd == "approvals status" && !unreadable {
					wantCode = exitOK // it shows the record on disk
				}
				if code != wantCode || !strings.Contains(out.String(), want) {
					t.Errorf("%s, unreadable %v, %s: exit %d, %s\nwant %s", tc.name, unreadable, cmd, code, &out, want)
				}
			}
		}
	}
}
