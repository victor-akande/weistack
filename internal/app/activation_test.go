package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/netx"
)

type stubListener struct {
	addr   net.Addr
	closed bool
}

func (s *stubListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (s *stubListener) Close() error              { s.closed = true; return nil }
func (s *stubListener) Addr() net.Addr            { return s.addr }

func tcpStub(ip string, port int) *stubListener {
	return &stubListener{addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: port}}
}

func filteredEnv(extra map[string]string) []string {
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, "LISTEN_") || strings.HasPrefix(k, "WEISTACK_") ||
			k == "XDG_CONFIG_HOME" || k == "XDG_DATA_HOME" {
			continue
		}
		env = append(env, kv)
	}
	for k, v := range extra {
		env = append(env, k+"="+v)
	}
	return env
}

func helperCmd(t *testing.T, mode string, extra map[string]string, files ...*os.File) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	env := map[string]string{
		"WEISTACK_TEST_HELPER": mode,
		"XDG_CONFIG_HOME":      t.TempDir(),
		"XDG_DATA_HOME":        t.TempDir(),
	}
	for k, v := range extra {
		env[k] = v
	}
	cmd := exec.CommandContext(context.Background(), exe, "-test.run=^TestInheritedSocketsHelperProcess$")
	cmd.Env = filteredEnv(env)
	cmd.ExtraFiles = files
	return cmd
}

func listenLoopbackPair(t *testing.T) (v4 *net.TCPListener, v6 *net.TCPListener, port int) {
	t.Helper()
	for range 10 {
		l4, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen tcp4: %v", err)
		}
		p := l4.Addr().(*net.TCPAddr).Port
		if !netx.HasIPv6Loopback() {
			return l4.(*net.TCPListener), nil, p
		}
		l6, err := net.Listen("tcp6", net.JoinHostPort("::1", strconv.Itoa(p)))
		if err != nil {
			_ = l4.Close()
			continue
		}
		return l4.(*net.TCPListener), l6.(*net.TCPListener), p
	}
	t.Fatal("could not bind matching 127.0.0.1 and [::1] ports")
	return nil, nil, 0
}

func tcpFile(t *testing.T, ln *net.TCPListener) *os.File {
	t.Helper()
	f, err := ln.File()
	if err != nil {
		t.Fatalf("listener.File: %v", err)
	}
	return f
}

func TestInheritedSocketsHelperProcess(t *testing.T) {
	mode := os.Getenv("WEISTACK_TEST_HELPER")
	if mode == "" {
		return
	}

	switch mode {
	case "sockets":
		t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
		got, err := inheritedSockets(os.Getenv, os.Getpid())
		if err != nil {
			t.Fatalf("inheritedSockets: %v", err)
		}
		defer closeListenerMap(got)
		for _, k := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
			if v := os.Getenv(k); v != "" {
				t.Fatalf("%s = %q, want unset", k, v)
			}
		}
		addrs := map[string][]string{}
		for name, group := range got {
			for _, ln := range group {
				addrs[name] = append(addrs[name], ln.Addr().String())
			}
		}
		raw, err := json.Marshal(addrs)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = os.Stdout.WriteString("RESULT:" + string(raw) + "\n")

	case "wrong-pid":
		got, err := inheritedSockets(os.Getenv, os.Getpid())
		if err != nil || got != nil {
			t.Fatalf("inheritedSockets with mismatched LISTEN_PID = (%v, %v), want (nil, nil)", got, err)
		}
		for _, k := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
			if os.Getenv(k) == "" {
				t.Fatalf("%s was unset on LISTEN_PID mismatch", k)
			}
		}

	case "invalid-env":
		t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
		got, err := inheritedSockets(os.Getenv, os.Getpid())
		if err == nil {
			closeListenerMap(got)
			t.Fatal("inheritedSockets succeeded on invalid env")
		}
		for _, k := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
			if v := os.Getenv(k); v != "" {
				t.Fatalf("%s = %q, want unset even on error", k, v)
			}
		}

	case "close-on-error":
		// Wait until the parent closes its copies of the descriptors.
		_, _ = io.ReadAll(os.Stdin)
		t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
		got, err := inheritedSockets(os.Getenv, os.Getpid())
		if err == nil {
			closeListenerMap(got)
			t.Fatal("inheritedSockets succeeded with a non-TCP descriptor")
		}
		addr := os.Getenv("WEISTACK_TEST_TCP_ADDR")
		if conn, dialErr := net.DialTimeout("tcp4", addr, 200*time.Millisecond); dialErr == nil {
			_ = conn.Close()
			t.Fatalf("listener on %s is still accepting connections after inheritedSockets error", addr)
		}
		rebound, bindErr := net.Listen("tcp4", addr)
		if bindErr != nil {
			t.Fatalf("could not rebind %s after inheritedSockets error (listener leaked): %v", addr, bindErr)
		}
		_ = rebound.Close()

	case "page":
		t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
		vars := map[string]string{
			"WEISTACK_REQUIRE_SOCKETS": "1", "WEISTACK_IAM": "enforce", "WEISTACK_TLS_DIR": os.Getenv("WEISTACK_TEST_TLS_DIR"),
			"WEISTACK_PORT": os.Getenv("WEISTACK_TEST_PORT"), "WEISTACK_APPROVALS_PORT": os.Getenv("WEISTACK_TEST_PAGE_PORT"),
		}
		for _, k := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
			vars[k] = os.Getenv(k)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var logged bytes.Buffer
		ready, done := make(chan struct{}), make(chan error, 1)
		go func() {
			done <- Run(ctx, Env{
				Getenv: func(k string) string { return vars[k] }, Stdout: &logged, Stderr: io.Discard,
				OnReady: func(net.Addr) { close(ready) },
			})
		}()
		select {
		case <-ready:
		case err := <-done:
			t.Fatalf("Run: %v", err)
		}
		opened := 0
		for _, host := range []string{"127.0.0.1", "::1"} {
			req, err := http.NewRequest(http.MethodGet, "http://"+net.JoinHostPort(host, vars["WEISTACK_APPROVALS_PORT"])+"/enroll", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = "localhost:" + vars["WEISTACK_APPROVALS_PORT"]
			if res, err := http.DefaultClient.Do(req); err == nil {
				_ = res.Body.Close()
				if res.StatusCode == http.StatusOK {
					opened++
				}
			}
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("Run: %v", err)
		}
		_, _ = fmt.Fprintf(os.Stdout, "OPENED:%d\n%s", opened, logged.String())

	case "serve":
		t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
		port := os.Getenv("WEISTACK_TEST_PORT")
		lanPort := os.Getenv("WEISTACK_TEST_LAN_PORT")
		tlsDir := os.Getenv("WEISTACK_TEST_TLS_DIR")

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ready := make(chan net.Addr, 1)
		lanReady := make(chan net.Addr, 1)
		done := make(chan error, 1)

		envMap := map[string]string{
			"LISTEN_PID":               os.Getenv("LISTEN_PID"),
			"LISTEN_FDS":               os.Getenv("LISTEN_FDS"),
			"LISTEN_FDNAMES":           os.Getenv("LISTEN_FDNAMES"),
			"WEISTACK_REQUIRE_SOCKETS": "1",
			"WEISTACK_PORT":            port,
			"WEISTACK_LAN":             "1",
			"WEISTACK_LAN_PORT":        lanPort,
			"WEISTACK_TLS_DIR":         tlsDir,
			"WEISTACK_LIFECYCLE_DELAY": "0",
		}
		go func() {
			done <- Run(ctx, Env{
				Getenv:  func(k string) string { return envMap[k] },
				Stdout:  io.Discard,
				Stderr:  io.Discard,
				OnReady: func(a net.Addr) { ready <- a },
				OnLAN:   func(a net.Addr) { lanReady <- a },
			})
		}()

		select {
		case a := <-ready:
			want := net.JoinHostPort("127.0.0.1", port)
			if a.String() != want {
				cancel()
				t.Fatalf("OnReady addr = %q, want %q (127.0.0.1 must be sorted first)", a.String(), want)
			}
		case err := <-done:
			t.Fatalf("Run exited before ready: %v", err)
		case <-time.After(10 * time.Second):
			cancel()
			t.Fatal("server did not become ready")
		}
		<-lanReady

		// Loopback IPv4 serves HTTP.
		res, err := http.Get("http://" + net.JoinHostPort("127.0.0.1", port) + "/_weistack/health")
		if err != nil {
			cancel()
			t.Fatalf("GET IPv4 loopback: %v", err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK {
			cancel()
			t.Fatalf("IPv4 health status = %d", res.StatusCode)
		}

		// Loopback IPv6 also serves HTTP when present.
		if netx.HasIPv6Loopback() {
			res6, err := http.Get("http://" + net.JoinHostPort("::1", port) + "/_weistack/health")
			if err != nil {
				cancel()
				t.Fatalf("GET IPv6 loopback: %v", err)
			}
			_ = res6.Body.Close()
			if res6.StatusCode != http.StatusOK {
				cancel()
				t.Fatalf("IPv6 health status = %d", res6.StatusCode)
			}
		}

		// Inherited LAN listener is wrapped with TLS + client filter.
		lanPEM, err := os.ReadFile(filepath.Join(tlsDir, "lan-ca.pem"))
		if err != nil {
			cancel()
			t.Fatalf("read lan-ca.pem: %v", err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(lanPEM)
		lanClient := &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}},
		}
		lanRes, err := lanClient.Get("https://" + net.JoinHostPort("127.0.0.1", lanPort) + "/_weistack/health")
		if err != nil {
			cancel()
			t.Fatalf("GET inherited LAN over HTTPS: %v", err)
		}
		_ = lanRes.Body.Close()
		if lanRes.StatusCode != http.StatusOK {
			cancel()
			t.Fatalf("LAN health status = %d", lanRes.StatusCode)
		}
		plainRes, err := http.Get("http://" + net.JoinHostPort("127.0.0.1", lanPort) + "/_weistack/health")
		if err != nil {
			cancel()
			t.Fatalf("plain HTTP on LAN port: %v", err)
		}
		_ = plainRes.Body.Close()
		if plainRes.StatusCode != http.StatusBadRequest {
			cancel()
			t.Fatalf("plain HTTP on LAN port = %d, want 400", plainRes.StatusCode)
		}

		cancel()
		if err := <-done; err != nil {
			t.Fatalf("clean shutdown returned %v", err)
		}

	case "require-missing-v6":
		t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
		port := os.Getenv("WEISTACK_TEST_PORT")
		tlsDir := os.Getenv("WEISTACK_TEST_TLS_DIR")
		envMap := map[string]string{
			"LISTEN_PID":               os.Getenv("LISTEN_PID"),
			"LISTEN_FDS":               os.Getenv("LISTEN_FDS"),
			"LISTEN_FDNAMES":           os.Getenv("LISTEN_FDNAMES"),
			"WEISTACK_REQUIRE_SOCKETS": "1",
			"WEISTACK_PORT":            port,
			"WEISTACK_TLS_DIR":         tlsDir,
			"WEISTACK_LIFECYCLE_DELAY": "0",
		}
		err := Run(context.Background(), Env{
			Getenv: func(k string) string { return envMap[k] },
			Stdout: io.Discard,
			Stderr: io.Discard,
		})
		const wantSuffix = "the host now has IPv6 loopback: run sudo /usr/local/bin/weistack service install again"
		if err == nil || !strings.HasSuffix(err.Error(), wantSuffix) {
			t.Fatalf("err = %v, want suffix %q", err, wantSuffix)
		}
		if code := ExitCode(err); code != exitData {
			t.Fatalf("ExitCode = %d, want %d", code, exitData)
		}

	default:
		t.Fatalf("unknown helper mode %q", mode)
	}
}

func TestInheritedSockets(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("systemd socket activation is Unix-only")
	}
	t.Parallel()

	l1, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l1.Close()
	l2, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()

	f1 := tcpFile(t, l1.(*net.TCPListener))
	defer f1.Close()
	f2 := tcpFile(t, l2.(*net.TCPListener))
	defer f2.Close()

	cmd := helperCmd(t, "sockets", map[string]string{
		"LISTEN_FDS":     "2",
		"LISTEN_FDNAMES": "loopback:lan",
	}, f1, f2)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper failed: %v\n%s", err, out)
	}

	var got map[string][]string
	for _, line := range strings.Split(string(out), "\n") {
		if raw, ok := strings.CutPrefix(line, "RESULT:"); ok {
			if err := json.Unmarshal([]byte(raw), &got); err != nil {
				t.Fatalf("unmarshal %q: %v", raw, err)
			}
		}
	}
	if len(got["loopback"]) != 1 || got["loopback"][0] != l1.Addr().String() {
		t.Errorf("loopback = %v, want [%s]", got["loopback"], l1.Addr())
	}
	if len(got["lan"]) != 1 || got["lan"][0] != l2.Addr().String() {
		t.Errorf("lan = %v, want [%s]", got["lan"], l2.Addr())
	}
}

func TestInheritedSocketsPIDMismatch(t *testing.T) {
	t.Parallel()

	if got, err := inheritedSockets(nil, os.Getpid()); got != nil || err != nil {
		t.Fatalf("nil getenv = (%v, %v), want (nil, nil)", got, err)
	}
	for _, pidVal := range []string{"", "not-a-pid", strconv.Itoa(os.Getpid() + 99999)} {
		got, err := inheritedSockets(func(k string) string {
			if k == "LISTEN_PID" {
				return pidVal
			}
			return "1"
		}, os.Getpid())
		if got != nil || err != nil {
			t.Errorf("LISTEN_PID=%q: got (%v, %v), want (nil, nil)", pidVal, got, err)
		}
	}

	if runtime.GOOS == "windows" {
		return
	}
	cmd := helperCmd(t, "wrong-pid", map[string]string{
		"LISTEN_PID":     "1",
		"LISTEN_FDS":     "1",
		"LISTEN_FDNAMES": "loopback",
	})
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("wrong-pid helper failed: %v\n%s", err, out)
	}
}

func TestInheritedSocketsInvalidEnv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("systemd socket activation is Unix-only")
	}
	t.Parallel()

	cases := []struct {
		name  string
		fds   string
		names string
	}{
		{"zero fds", "0", "loopback"},
		{"negative fds", "-1", "loopback"},
		{"non-numeric fds", "abc", "loopback"},
		{"empty fds", "", "loopback"},
		{"empty names", "1", ""},
		{"name count mismatch", "2", "loopback"},
		{"empty name segment", "2", "loopback:"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cmd := helperCmd(t, "invalid-env", map[string]string{
				"LISTEN_FDS":     tc.fds,
				"LISTEN_FDNAMES": tc.names,
			})
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("helper failed: %v\n%s", err, out)
			}
		})
	}
}

func TestInheritedSocketsClosesOnError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("systemd socket activation is Unix-only")
	}
	t.Parallel()

	for _, kind := range []string{"pipe", "unix-listener"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()

			tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			tcpAddr := tcpLn.Addr().String()
			tcpF := tcpFile(t, tcpLn.(*net.TCPListener))
			_ = tcpLn.Close()

			var badF *os.File
			if kind == "pipe" {
				pr, pw, err := os.Pipe()
				if err != nil {
					_ = tcpF.Close()
					t.Fatal(err)
				}
				defer pw.Close()
				badF = pr
			} else {
				sockPath := filepath.Join(t.TempDir(), "s.sock")
				uLn, err := net.Listen("unix", sockPath)
				if err != nil {
					_ = tcpF.Close()
					t.Fatal(err)
				}
				uf, err := uLn.(*net.UnixListener).File()
				_ = uLn.Close()
				if err != nil {
					_ = tcpF.Close()
					t.Fatal(err)
				}
				badF = uf
			}

			cmd := helperCmd(t, "close-on-error", map[string]string{
				"LISTEN_FDS":             "2",
				"LISTEN_FDNAMES":         "loopback:lan",
				"WEISTACK_TEST_TCP_ADDR": tcpAddr,
			}, tcpF, badF)
			stdin, err := cmd.StdinPipe()
			if err != nil {
				_ = tcpF.Close()
				_ = badF.Close()
				t.Fatal(err)
			}
			var out strings.Builder
			cmd.Stdout = &out
			cmd.Stderr = &out
			if err := cmd.Start(); err != nil {
				_ = tcpF.Close()
				_ = badF.Close()
				t.Fatalf("start helper: %v", err)
			}
			// Release parent's copies so only the child holds the sockets.
			_ = tcpF.Close()
			_ = badF.Close()
			_ = stdin.Close()

			if err := cmd.Wait(); err != nil {
				t.Fatalf("helper failed: %v\n%s", err, out.String())
			}
		})
	}
}

func TestInheritedSocketsServe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("systemd socket activation is Unix-only")
	}
	t.Parallel()

	v4, v6, port := listenLoopbackPair(t)
	defer v4.Close()
	if v6 != nil {
		defer v6.Close()
	}
	lanLn, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer lanLn.Close()
	lanPort := lanLn.Addr().(*net.TCPAddr).Port

	var files []*os.File
	var names []string
	// Put [::1] before 127.0.0.1 to prove 127.0.0.1 is sorted first.
	if v6 != nil {
		f6 := tcpFile(t, v6)
		defer f6.Close()
		files = append(files, f6)
		names = append(names, "loopback")
	}
	f4 := tcpFile(t, v4)
	defer f4.Close()
	files = append(files, f4)
	names = append(names, "loopback")

	fLAN := tcpFile(t, lanLn.(*net.TCPListener))
	defer fLAN.Close()
	files = append(files, fLAN)
	names = append(names, "lan")

	cmd := helperCmd(t, "serve", map[string]string{
		"LISTEN_FDS":             strconv.Itoa(len(files)),
		"LISTEN_FDNAMES":         strings.Join(names, ":"),
		"WEISTACK_TEST_PORT":     strconv.Itoa(port),
		"WEISTACK_TEST_LAN_PORT": strconv.Itoa(lanPort),
		"WEISTACK_TEST_TLS_DIR":  t.TempDir(),
	}, files...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("serve helper failed: %v\n%s", err, out)
	}
}

// The service opens the approval page on its own socket. Without one, it
// runs and says how to get it, and takes no port that is not held for it.
func TestInheritedApprovalPage(t *testing.T) {
	t.Parallel()
	for _, held := range []bool{true, false} {
		t.Run(fmt.Sprintf("held %t", held), func(t *testing.T) {
			t.Parallel()
			var files []*os.File
			var names []string
			add := func(name string, listeners ...*net.TCPListener) {
				for _, l := range listeners {
					if l != nil {
						files, names = append(files, tcpFile(t, l)), append(names, name)
						_ = l.Close()
					}
				}
			}
			v4, v6, port := listenLoopbackPair(t)
			page4, page6, pagePort := listenLoopbackPair(t)
			add("loopback", v4, v6)
			want := 0
			if held {
				add("approvals", page4, page6)
				want = len(files) / 2
			} else {
				_ = page4.Close()
				if page6 != nil {
					_ = page6.Close()
				}
			}
			out, err := helperCmd(t, "page", map[string]string{
				"LISTEN_FDS": strconv.Itoa(len(files)), "LISTEN_FDNAMES": strings.Join(names, ":"),
				"WEISTACK_TEST_PORT": strconv.Itoa(port), "WEISTACK_TEST_PAGE_PORT": strconv.Itoa(pagePort), "WEISTACK_TEST_TLS_DIR": t.TempDir(),
			}, files...).CombinedOutput()
			if err != nil || !strings.Contains(string(out), fmt.Sprintf("OPENED:%d\n", want)) {
				t.Fatalf("%v, want %d opened:\n%s", err, want, out)
			}
			if says := strings.Contains(string(out), "a socket named approvals"); says == held {
				t.Errorf("says that the socket is missing: %v\n%s", says, out)
			}
		})
	}
}

func TestInheritedSocketsRequireRefusals(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())

	// WEISTACK_REQUIRE_SOCKETS=1 without any inherited sockets.
	tlsDir := t.TempDir()
	err := Run(context.Background(), Env{
		Getenv: func(k string) string {
			return map[string]string{
				"WEISTACK_REQUIRE_SOCKETS": "1",
				"WEISTACK_PORT":            "8780",
				"WEISTACK_TLS_DIR":         tlsDir,
				"WEISTACK_LIFECYCLE_DELAY": "0",
			}[k]
		},
		Stdout: io.Discard,
		Stderr: io.Discard,
	})
	if err == nil || err.Error() != errRequireSocketsMessage {
		t.Fatalf("err = %v, want %q", err, errRequireSocketsMessage)
	}
	if code := ExitCode(err); code != exitData {
		t.Fatalf("ExitCode = %d, want %d", code, exitData)
	}

	// Missing ::1 when the host has IPv6 loopback.
	if runtime.GOOS == "windows" || !netx.HasIPv6Loopback() {
		return
	}
	l4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l4.Close()
	f4 := tcpFile(t, l4.(*net.TCPListener))
	defer f4.Close()

	cmd := helperCmd(t, "require-missing-v6", map[string]string{
		"LISTEN_FDS":            "1",
		"LISTEN_FDNAMES":        "loopback",
		"WEISTACK_TEST_PORT":    strconv.Itoa(l4.Addr().(*net.TCPAddr).Port),
		"WEISTACK_TEST_TLS_DIR": t.TempDir(),
	}, f4)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("missing-v6 helper failed: %v\n%s", err, out)
	}
}

func TestValidateInheritedSockets(t *testing.T) {
	t.Parallel()

	baseCfg := config.Config{Port: 8780, LANPort: 8781}

	t.Run("sorts 127.0.0.1 before ::1", func(t *testing.T) {
		t.Parallel()
		v6 := tcpStub("::1", 8780)
		v4 := tcpStub("127.0.0.1", 8780)
		lb, lan, _, err := validateInheritedSockets(map[string][]net.Listener{
			"loopback": {v6, v4},
		}, baseCfg, true)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(lb) != 2 || lb[0] != v4 || lb[1] != v6 {
			t.Fatalf("loopback order = %v, want [127.0.0.1, ::1]", lb)
		}
		if len(lan) != 0 {
			t.Fatalf("lan = %v, want empty", lan)
		}
	})

	t.Run("ipv4 only when host lacks ipv6", func(t *testing.T) {
		t.Parallel()
		v4 := tcpStub("127.0.0.1", 8780)
		lb, _, _, err := validateInheritedSockets(map[string][]net.Listener{
			"loopback": {v4},
		}, baseCfg, false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(lb) != 1 || lb[0] != v4 {
			t.Fatalf("loopback = %v, want [127.0.0.1]", lb)
		}
	})

	t.Run("with lan socket", func(t *testing.T) {
		t.Parallel()
		cfg := baseCfg
		cfg.LAN = true
		v4 := tcpStub("127.0.0.1", 8780)
		lanSock := tcpStub("::", 8781)
		lb, lan, _, err := validateInheritedSockets(map[string][]net.Listener{
			"loopback": {v4},
			"lan":      {lanSock},
		}, cfg, false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(lb) != 1 || len(lan) != 1 || lan[0] != lanSock {
			t.Fatalf("got lb=%v lan=%v", lb, lan)
		}
	})

	t.Run("with the approval page's socket", func(t *testing.T) {
		t.Parallel()
		cfg := baseCfg
		cfg.ApprovalsPort = 8782
		v4, v6 := tcpStub("127.0.0.1", 8782), tcpStub("::1", 8782)
		sockets := map[string][]net.Listener{
			"loopback":  {tcpStub("127.0.0.1", 8780), tcpStub("::1", 8780)},
			"approvals": {v6, v4},
		}
		lb, _, page, err := validateInheritedSockets(sockets, cfg, true)
		if err != nil || len(lb) != 2 || len(page) != 2 || page[0] != v4 || page[1] != v6 {
			t.Fatalf("lb=%v page=%v err=%v", lb, page, err)
		}
		for want, group := range map[string][]net.Listener{
			"approvals sockets do not include [::1]:8782":     {v4},
			"approvals sockets do not include 127.0.0.1:8782": {v6},
			"approvals socket listens on 0.0.0.0:8782":        {tcpStub("0.0.0.0", 8782)},
			"approvals socket listens on 127.0.0.1:9000, wan": {tcpStub("127.0.0.1", 9000)},
			"duplicate inherited approvals socket":            {v4, v4, v6},
		} {
			sockets["approvals"] = group
			if _, _, _, err := validateInheritedSockets(sockets, cfg, true); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%v, want %q", err, want)
			}
		}
	})

	refusals := []struct {
		name       string
		sockets    map[string][]net.Listener
		cfg        config.Config
		hasIPv6    bool
		wantSub    string
		wantSuffix string
	}{
		{
			name:    "unknown socket name",
			sockets: map[string][]net.Listener{"loopback": {tcpStub("127.0.0.1", 8780)}, "other": {tcpStub("127.0.0.1", 9000)}},
			cfg:     baseCfg,
			wantSub: `unexpected inherited socket name "other"`,
		},
		{
			name:       "missing ipv6 when host has ipv6",
			sockets:    map[string][]net.Listener{"loopback": {tcpStub("127.0.0.1", 8780)}},
			cfg:        baseCfg,
			hasIPv6:    true,
			wantSuffix: "the host now has IPv6 loopback: run sudo /usr/local/bin/weistack service install again",
		},
		{
			name:    "missing ipv4 loopback",
			sockets: map[string][]net.Listener{"loopback": {tcpStub("::1", 8780)}},
			cfg:     baseCfg,
			hasIPv6: true,
			wantSub: "127.0.0.1:8780",
		},
		{
			name:    "wrong loopback port",
			sockets: map[string][]net.Listener{"loopback": {tcpStub("127.0.0.1", 9999)}},
			cfg:     baseCfg,
			wantSub: "want port 8780",
		},
		{
			name:    "wrong loopback address",
			sockets: map[string][]net.Listener{"loopback": {tcpStub("0.0.0.0", 8780)}},
			cfg:     baseCfg,
			wantSub: "want 127.0.0.1:8780 or [::1]:8780",
		},
		{
			name:    "duplicate ipv4 loopback",
			sockets: map[string][]net.Listener{"loopback": {tcpStub("127.0.0.1", 8780), tcpStub("127.0.0.1", 8780)}},
			cfg:     baseCfg,
			wantSub: "duplicate",
		},
		{
			name:    "duplicate ipv6 loopback",
			sockets: map[string][]net.Listener{"loopback": {tcpStub("127.0.0.1", 8780), tcpStub("::1", 8780), tcpStub("::1", 8780)}},
			cfg:     baseCfg,
			hasIPv6: true,
			wantSub: "duplicate",
		},
		{
			name:    "unexpected lan socket when lan disabled",
			sockets: map[string][]net.Listener{"loopback": {tcpStub("127.0.0.1", 8780)}, "lan": {tcpStub("::", 8781)}},
			cfg:     baseCfg,
			wantSub: "-lan is not enabled",
		},
		{
			name:    "missing lan socket when lan enabled",
			sockets: map[string][]net.Listener{"loopback": {tcpStub("127.0.0.1", 8780)}},
			cfg:     config.Config{Port: 8780, LAN: true, LANPort: 8781},
			wantSub: "missing inherited lan socket",
		},
		{
			name:    "wrong lan port",
			sockets: map[string][]net.Listener{"loopback": {tcpStub("127.0.0.1", 8780)}, "lan": {tcpStub("::", 9999)}},
			cfg:     config.Config{Port: 8780, LAN: true, LANPort: 8781},
			wantSub: "want port 8781",
		},
		{
			name:    "service ports forbidden",
			sockets: map[string][]net.Listener{"loopback": {tcpStub("127.0.0.1", 8780)}},
			cfg:     config.Config{Port: 8780, ServicePorts: map[string]int{"obs": 9000}},
			wantSub: "-service-ports",
		},
	}

	for _, tc := range refusals {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, _, err := validateInheritedSockets(tc.sockets, tc.cfg, tc.hasIPv6)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if tc.wantSub != "" && !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("err = %q, want substring %q", err.Error(), tc.wantSub)
			}
			if tc.wantSuffix != "" && !strings.HasSuffix(err.Error(), tc.wantSuffix) {
				t.Errorf("err = %q, want suffix %q", err.Error(), tc.wantSuffix)
			}
		})
	}
}

func TestRequireLoopback(t *testing.T) {
	if !netx.HasIPv6Loopback() {
		t.Skip("no IPv6 loopback on this host")
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())

	// Occupy [::1]:port while leaving 127.0.0.1:port free.
	var busyV6 net.Listener
	var port int
	for range 10 {
		l6, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Fatalf("listen tcp6: %v", err)
		}
		p := l6.Addr().(*net.TCPAddr).Port
		probe4, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)))
		if err != nil {
			_ = l6.Close()
			continue
		}
		_ = probe4.Close()
		busyV6 = l6
		port = p
		break
	}
	if busyV6 == nil {
		t.Fatal("could not reserve a port busy on [::1] and free on 127.0.0.1")
	}
	defer busyV6.Close()

	cfg := config.Config{Host: config.DefaultHost, Port: port}
	log := slog.New(slog.DiscardHandler)

	// With requireLoopback=true and hasIPv6=true, listen fails and closes 127.0.0.1.
	if _, err := listenWithIPv6(context.Background(), cfg, port, true, func() bool { return true }, log); err == nil || !strings.Contains(err.Error(), "[::1]") {
		t.Fatalf("listenWithIPv6(require=true, hasIPv6=true) = %v, want [::1] error", err)
	}
	probe, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatalf("127.0.0.1:%d was leaked after failed IPv6 bind: %v", port, err)
	}
	_ = probe.Close()

	// With requireLoopback=true and hasIPv6=false, a failed [::1] bind is ignored.
	lns, err := listenWithIPv6(context.Background(), cfg, port, true, func() bool { return false }, log)
	if err != nil {
		t.Fatalf("listenWithIPv6(require=true, hasIPv6=false) = %v", err)
	}
	for _, l := range lns {
		_ = l.Close()
	}

	// End-to-end Run with WEISTACK_REQUIRE_LOOPBACK=1 fails.
	tlsDir := t.TempDir()
	err = Run(context.Background(), Env{
		Getenv: func(k string) string {
			return map[string]string{
				"WEISTACK_REQUIRE_LOOPBACK": "1",
				"WEISTACK_PORT":             strconv.Itoa(port),
				"WEISTACK_TLS_DIR":          tlsDir,
				"WEISTACK_LIFECYCLE_DELAY":  "0",
			}[k]
		},
		Stdout: io.Discard,
		Stderr: io.Discard,
	})
	if err == nil || !strings.Contains(err.Error(), "[::1]") {
		t.Fatalf("Run with WEISTACK_REQUIRE_LOOPBACK=1 returned %v, want [::1] error", err)
	}

	// Without WEISTACK_REQUIRE_LOOPBACK, Run succeeds on 127.0.0.1 alone.
	inst := startInstance(t, map[string]string{"WEISTACK_PORT": strconv.Itoa(port)})
	status, _ := inst.get(t, "/_weistack/health")
	if status != http.StatusOK {
		t.Fatalf("health without WEISTACK_REQUIRE_LOOPBACK = %d", status)
	}
}
