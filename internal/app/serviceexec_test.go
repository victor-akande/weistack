//go:build unix

package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/backup"
	"github.com/victor-akande/weistack/internal/core/agents"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/service"
	"github.com/victor-akande/weistack/internal/tlsca"
)

type serviceTestHarness struct {
	stateDir    string
	binPath     string
	binBytes    []byte
	binSHA256   string
	marker      service.Marker
	markerBytes []byte
	sys         *service.System
	cmds        [][]string
	proveCalls  int
	proveErr    error
	cmdErr      map[string]error
}

func newServiceTestHarness(t *testing.T, port int, lan bool) *serviceTestHarness {
	t.Helper()
	stateDir := t.TempDir()
	for _, sub := range []string{"data", "tls"} {
		if err := os.MkdirAll(filepath.Join(stateDir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	binPath := filepath.Join(t.TempDir(), "weistack")
	binBytes := []byte("#!/bin/sh\nfake weistack binary\n")
	if err := os.WriteFile(binPath, binBytes, 0o755); err != nil { //nolint:gosec // test binary
		t.Fatal(err)
	}
	resolvedBin, err := filepath.EvalSymlinks(binPath)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(binBytes)
	binSHA := hex.EncodeToString(sum[:])

	files := []string{service.LinuxUnitPath, service.LinuxSocketPath}
	serverFlags := []string{fmt.Sprintf("-port=%d", port)}
	var lanPort int
	if lan {
		files = append(files, service.LinuxLANSocketPath)
		lanPort = port + 1
		serverFlags = append(serverFlags, "-lan", fmt.Sprintf("-lan-port=%d", lanPort), "-lan-names=svc.example.lan")
	}

	m := service.Marker{
		Format:       service.MarkerFormat,
		Version:      "0.7.0",
		Platform:     service.PlatformSystemd,
		User:         service.LinuxUser,
		UID:          998,
		GID:          998,
		StateDir:     stateDir,
		Binary:       resolvedBin,
		BinarySHA256: binSHA,
		Files:        files,
		Port:         port,
		LAN:          lan,
		LANPort:      lanPort,
		IPv6Loopback: false,
		Region:       "ap-southeast-1",
		ProxyDomains: []string{"myhuaweicloud.com"},
		ProxyBypass:  config.DefaultProxyBypass,
		ServerFlags:  serverFlags,
		Installed:    time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC),
		Updated:      time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC),
	}
	markerBytes, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	h := &serviceTestHarness{
		stateDir:    stateDir,
		binPath:     resolvedBin,
		binBytes:    binBytes,
		binSHA256:   binSHA,
		marker:      m,
		markerBytes: markerBytes,
		cmdErr:      map[string]error{},
	}

	h.sys = &service.System{
		GOOS:       "linux",
		RootUID:    0,
		EUID:       func() int { return 0 },
		Getenv:     func(string) string { return "" },
		Executable: func() (string, error) { return h.binPath, nil },
		Lstat: func(p string) (service.FileMeta, error) {
			switch p {
			case "/", "/etc", "/etc/weistack", "/usr", "/usr/bin", "/bin":
				return service.FileMeta{Mode: fs.ModeDir | 0o755, UID: 0}, nil
			case "/usr/bin/systemctl", "/bin/launchctl":
				return service.FileMeta{Mode: 0o755, UID: 0}, nil
			case service.MarkerPath:
				return service.FileMeta{Mode: 0o644, UID: 0}, nil
			default:
				return service.FileMeta{}, os.ErrNotExist
			}
		},
		Stat: func(_ string) (service.FileMeta, error) {
			return service.FileMeta{}, os.ErrNotExist
		},
		EvalSymlinks: func(p string) (string, error) { return p, nil },
		ReadFile: func(p string) ([]byte, error) {
			switch p {
			case service.MarkerPath:
				return h.markerBytes, nil
			case h.binPath:
				return h.binBytes, nil
			default:
				return os.ReadFile(p)
			}
		},
		ReadServiceFileFn: func(p string, _ uint32) ([]byte, error) {
			return os.ReadFile(p)
		},
		RunCmd: func(_ context.Context, p string, args, _ []string) ([]byte, []byte, error) {
			full := append([]string{p}, args...)
			h.cmds = append(h.cmds, full)
			key := strings.Join(full, " ")
			if err := h.cmdErr[key]; err != nil {
				return nil, []byte(err.Error()), err
			}
			return nil, nil, nil
		},
		Now: func() time.Time { return time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC) },
		ProveFn: func(_ context.Context, _ service.Target, readCA func() ([]byte, error)) (string, error) {
			h.proveCalls++
			if h.proveErr != nil {
				return "", h.proveErr
			}
			if _, err := readCA(); err != nil {
				return "", err
			}
			return "weistack.myhuaweicloud.com", nil
		},
	}

	origSys := newServiceSystem
	origUID := serviceGetUID
	origNoDump := serviceNoDump
	origDrop := serviceCheckDroppedRoot
	origUmask := serviceSetUmask
	origTerm := serviceIsTerminal
	origRunChild := serviceRunChild
	t.Cleanup(func() {
		newServiceSystem = origSys
		serviceGetUID = origUID
		serviceNoDump = origNoDump
		serviceCheckDroppedRoot = origDrop
		serviceSetUmask = origUmask
		serviceIsTerminal = origTerm
		serviceRunChild = origRunChild
	})

	newServiceSystem = func() *service.System { return h.sys }
	serviceNoDump = func() error { return nil }
	serviceCheckDroppedRoot = func(uint32) error { return nil }
	serviceSetUmask = func(int) {}
	serviceIsTerminal = func(io.Writer) bool { return false }

	return h
}

func (h *serviceTestHarness) wireInProcessChild() {
	serviceRunChild = func(ctx context.Context, _ string, args []string, uid, _ uint32, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
		prevUID := serviceGetUID
		serviceGetUID = func() int { return int(uid) }
		defer func() { serviceGetUID = prevUID }()

		in := stdin
		if in == nil {
			in = bytes.NewReader(nil)
		}
		code := Main(ctx, Env{
			Args:   args,
			Getenv: func(string) string { return "" },
			Stdout: stdout,
			Stderr: stderr,
			stdin:  in,
		})
		return code, nil
	}
}

func startRealServiceServer(t *testing.T, stateDir string, lan bool) (port int, stop func()) {
	t.Helper()
	args := []string{
		"-persist",
		"-iam=enforce",
		"-log-format=json",
		"-data-dir=" + filepath.Join(stateDir, "data"),
		"-tls-dir=" + filepath.Join(stateDir, "tls"),
		"-proxy-passthrough=none",
		"-port=0",
	}
	if lan {
		args = append(args, "-lan", "-lan-port=0", "-lan-names=svc.example.lan")
	}

	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Env{
			Args:    args,
			Getenv:  func(string) string { return "" },
			Stdout:  io.Discard,
			Stderr:  io.Discard,
			OnReady: func(addr net.Addr) { ready <- addr },
		})
	}()

	select {
	case addr := <-ready:
		port = addr.(*net.TCPAddr).Port
	case err := <-done:
		cancel()
		t.Fatalf("server exited before ready: %v", err)
	case <-time.After(15 * time.Second):
		cancel()
		t.Fatal("timed out waiting for server ready")
	}

	return port, func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("server exit error: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("timed out stopping server")
		}
	}
}

func TestServiceRolesByUIDAndBinaryChecks(t *testing.T) {
	h := newServiceTestHarness(t, 8780, false)

	t.Run("other-uid-refused", func(t *testing.T) {
		serviceGetUID = func() int { return 1000 }
		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"ca", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != exitData {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitData, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "-service needs root: sudo "+h.binPath) {
			t.Errorf("unexpected stderr: %q", errBuf.String())
		}
	})

	t.Run("nil-getenv-accepted", func(t *testing.T) {
		serviceGetUID = func() int { return 1000 }
		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"version", "-service"},
			Getenv: nil,
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != exitUsage {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitUsage, errBuf.String())
		}
	})

	t.Run("wrong-binary-path-refused", func(t *testing.T) {
		serviceGetUID = func() int { return 0 }
		origExe := h.sys.Executable
		h.sys.Executable = func() (string, error) { return "/tmp/other-weistack", nil }
		defer func() { h.sys.Executable = origExe }()

		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"ca", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != exitData {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitData, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "this weistack is not the service's binary: run "+h.binPath+" instead") {
			t.Errorf("unexpected stderr: %q", errBuf.String())
		}
	})

	t.Run("modified-binary-hash-refused", func(t *testing.T) {
		serviceGetUID = func() int { return int(h.marker.UID) }
		origBytes := h.binBytes
		h.binBytes = []byte("tampered")
		defer func() { h.binBytes = origBytes }()

		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"ca", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != exitData {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitData, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "the binary changed since install: run sudo "+h.binPath+" service install to upgrade") {
			t.Errorf("unexpected stderr: %q", errBuf.String())
		}
	})
}

func TestServiceRefusalsBothRoles(t *testing.T) {
	h := newServiceTestHarness(t, 8780, false)

	cases := []struct {
		name    string
		args    []string
		wantSub string
	}{
		{
			name:    "unsupported-command",
			args:    []string{"version", "-service"},
			wantSub: "-service applies to ca, credentials, admin, approve, approvals, backup, restore, audit, agent and obs",
		},
		{
			name:    "approvals-rules-apply-path",
			args:    []string{"approvals", "rules", "apply", "/tmp/rules.json", "-service"},
			wantSub: "approvals rules apply -service requires - as FILE (read the rules from stdin)",
		},
		{
			name:    "approvals-rules-apply-missing-file",
			args:    []string{"approvals", "rules", "apply", "-service"},
			wantSub: "approvals rules apply -service requires - as FILE (read the rules from stdin)",
		},
		{
			name:    "approvals-rules-test-offline",
			args:    []string{"approvals", "rules", "test", "-f", "/tmp/r.json", "-service"},
			wantSub: "-service applies to approvals rules apply and rules show",
		},
		{
			name:    "approvals-rules-starter-offline",
			args:    []string{"approvals", "rules", "starter", "-service"},
			wantSub: "-service applies to approvals rules apply and rules show",
		},
		{
			name:    "approvals-server-flag",
			args:    []string{"approvals", "status", "-port", "9999", "-service"},
			wantSub: "drop -port",
		},
		{
			name:    "approve-server-flag",
			args:    []string{"approve", "ap-1234", "-tls-dir", "/tmp/x", "-service"},
			wantSub: "drop -tls-dir",
		},
		{
			name:    "server-flag-port",
			args:    []string{"admin", "GET", "services", "-port", "9999", "-service"},
			wantSub: "drop -port",
		},
		{
			name:    "obs-adopt-server-flag",
			args:    []string{"obs", "adopt", "-all", "-port", "9999", "-service"},
			wantSub: "drop -port",
		},
		{
			name:    "server-flag-tls-dir",
			args:    []string{"ca", "-tls-dir", "/tmp/x", "-service"},
			wantSub: "drop -tls-dir",
		},
		{
			name:    "lan-on-non-ca",
			args:    []string{"credentials", "-lan", "-service"},
			wantSub: "drop -lan",
		},
		{
			name:    "ca-lan-when-marker-no-lan",
			args:    []string{"ca", "-lan", "-service"},
			wantSub: "this service runs without -lan, so it has no LAN CA",
		},
		{
			name:    "agents-dir-refused",
			args:    []string{"agent", "list", "-agents-dir", "/tmp/a", "-service"},
			wantSub: "-agents-dir",
		},
		{
			name:    "policy-file-not-dash",
			args:    []string{"agent", "create", "bot", "-policy-file", "/tmp/p.json", "-service"},
			wantSub: "-policy-file must be -",
		},
		{
			name:    "backup-missing-file",
			args:    []string{"backup", "-service"},
			wantSub: "backup -service requires -",
		},
		{
			name:    "backup-file-path",
			args:    []string{"backup", "/tmp/out.tar.gz", "-service"},
			wantSub: "backup -service requires -",
		},
		{
			name:    "restore-file-path",
			args:    []string{"restore", "/tmp/in.tar.gz", "-service"},
			wantSub: "restore -service requires -",
		},
		{
			name:    "agent-create-output-json",
			args:    []string{"agent", "create", "bot", "-policy", "readonly", "-output", "json", "-service"},
			wantSub: "cannot be used with -output json",
		},
	}

	for _, role := range []struct {
		name string
		uid  int
	}{
		{"parent", 0},
		{"child", int(h.marker.UID)},
	} {
		for _, tc := range cases {
			t.Run(role.name+"/"+tc.name, func(t *testing.T) {
				serviceGetUID = func() int { return role.uid }
				var out, errBuf bytes.Buffer
				code := Main(context.Background(), Env{
					Args:   tc.args,
					Stdout: &out,
					Stderr: &errBuf,
				})
				if code != exitUsage {
					t.Fatalf("code = %d, want %d (stderr=%q)", code, exitUsage, errBuf.String())
				}
				if !strings.Contains(errBuf.String(), tc.wantSub) {
					t.Errorf("stderr = %q, want substring %q", errBuf.String(), tc.wantSub)
				}
			})
		}
	}
}

func TestServiceStepValidation(t *testing.T) {
	h := newServiceTestHarness(t, 8780, false)

	t.Run("parent-refuses-service-step", func(t *testing.T) {
		serviceGetUID = func() int { return 0 }
		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"restore", "-", "-service", "-service-step=unpack:20261218T120000Z"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != exitUsage {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitUsage, errBuf.String())
		}
	})

	t.Run("child-refuses-bad-stamp", func(t *testing.T) {
		serviceGetUID = func() int { return int(h.marker.UID) }
		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"restore", "-", "-service", "-service-step=swap:../bad"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != exitUsage {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitUsage, errBuf.String())
		}
	})

	t.Run("child-refuses-step-on-non-restore", func(t *testing.T) {
		serviceGetUID = func() int { return int(h.marker.UID) }
		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"ca", "-service", "-service-step=swap:20261218T120000Z"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != exitUsage {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitUsage, errBuf.String())
		}
	})

	t.Run("child-accepts-valid-step-and-stamp", func(t *testing.T) {
		serviceGetUID = func() int { return int(h.marker.UID) }
		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"restore", "-", "-service", "-service-step=swap:20261218T120000Z"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		// No restoring/before dirs exist yet, so swap returns exit 5 "nothing to swap".
		if code != exitData {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitData, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "nothing to swap for 20261218T120000Z") {
			t.Errorf("unexpected stderr: %q", errBuf.String())
		}
	})
}

func TestServiceTerminalRefusalAndChildCmdSpec(t *testing.T) {
	h := newServiceTestHarness(t, 8780, false)

	t.Run("terminal-refused-for-backup-and-agent-create", func(t *testing.T) {
		serviceGetUID = func() int { return 0 }
		serviceIsTerminal = func(io.Writer) bool { return true }

		for _, args := range [][]string{
			{"backup", "-", "-service"},
			{"agent", "create", "bot", "-policy", "readonly", "-service"},
		} {
			var out, errBuf bytes.Buffer
			code := Main(context.Background(), Env{
				Args:   args,
				Stdout: &out,
				Stderr: &errBuf,
			})
			if code != exitUsage {
				t.Errorf("%v: code = %d, want %d (stderr=%q)", args, code, exitUsage, errBuf.String())
			}
		}
	})

	t.Run("child-cmd-empty-env-root-dir-devnull-stdin", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		cmd, cleanup, err := buildServiceChildCmd(context.Background(), h.binPath, []string{"ca", "-service"}, 998, 998, nil, &out, &errBuf)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()

		if cmd.Env == nil || len(cmd.Env) != 0 {
			t.Errorf("cmd.Env = %#v, want non-nil empty slice", cmd.Env)
		}
		if cmd.Dir != "/" {
			t.Errorf("cmd.Dir = %q, want /", cmd.Dir)
		}
		if cmd.SysProcAttr == nil || cmd.SysProcAttr.Credential == nil {
			t.Fatal("missing SysProcAttr.Credential")
		}
		cred := cmd.SysProcAttr.Credential
		if cred.Uid != 998 || cred.Gid != 998 || len(cred.Groups) != 0 {
			t.Errorf("unexpected credential: %+v", cred)
		}
		f, ok := cmd.Stdin.(*os.File)
		if !ok || f.Name() != os.DevNull {
			t.Errorf("cmd.Stdin = %T (%v), want %s", cmd.Stdin, cmd.Stdin, os.DevNull)
		}
	})

	t.Run("failing-child-output-json-single-envelope", func(t *testing.T) {
		h.wireInProcessChild()
		serviceGetUID = func() int { return 0 }
		var out, errBuf bytes.Buffer
		// credentials without admin keys exits 5 with one JSON object on stderr.
		code := Main(context.Background(), Env{
			Args:   []string{"credentials", "-service", "-output", "json"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != exitData {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitData, errBuf.String())
		}
		dec := json.NewDecoder(bytes.NewReader(errBuf.Bytes()))
		var envResp jsonErrorEnvelope
		if err := dec.Decode(&envResp); err != nil {
			t.Fatalf("expected valid JSON error on stderr: %v (raw=%q)", err, errBuf.String())
		}
		var second any
		if err := dec.Decode(&second); !errors.Is(err, io.EOF) {
			t.Fatalf("expected exactly one JSON object on stderr, got trailing data (err=%v, raw=%q)", err, errBuf.String())
		}
		if envResp.Error.ExitCode != exitData {
			t.Errorf("exit_code = %d, want %d", envResp.Error.ExitCode, exitData)
		}
	})
}

func TestServiceEndToEndBehindProxy(t *testing.T) {
	h := newServiceTestHarness(t, 0, true)
	port, stop := startRealServiceServer(t, h.stateDir, true)
	defer stop()

	// Update marker with actual bound port.
	h.marker.Port = port
	h.marker.ServerFlags = []string{
		"-lan",
		"-lan-names=svc.example.lan",
		fmt.Sprintf("-port=%d", port),
	}
	var err error
	h.markerBytes, err = h.marker.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	h.wireInProcessChild()

	t.Run("ca-drops-lan-and-ca-lan-returns-lan-ca", func(t *testing.T) {
		serviceGetUID = func() int { return 0 }
		var proxyOut, proxyErr bytes.Buffer
		if code := Main(context.Background(), Env{
			Args:   []string{"ca", "-service"},
			Stdout: &proxyOut,
			Stderr: &proxyErr,
		}); code != exitOK {
			t.Fatalf("ca -service code = %d (stderr=%q)", code, proxyErr.String())
		}
		if !strings.Contains(proxyErr.String(), tlsca.CertFile) {
			t.Errorf("ca -service stderr = %q, want %s", proxyErr.String(), tlsca.CertFile)
		}

		var lanOut, lanErr bytes.Buffer
		if code := Main(context.Background(), Env{
			Args:   []string{"ca", "-lan", "-service"},
			Stdout: &lanOut,
			Stderr: &lanErr,
		}); code != exitOK {
			t.Fatalf("ca -lan -service code = %d (stderr=%q)", code, lanErr.String())
		}
		if !strings.Contains(lanErr.String(), tlsca.LANCertFile) {
			t.Errorf("ca -lan -service stderr = %q, want %s", lanErr.String(), tlsca.LANCertFile)
		}
		if bytes.Equal(proxyOut.Bytes(), lanOut.Bytes()) {
			t.Error("expected proxy CA and LAN CA to differ")
		}
	})

	t.Run("agent-create-stdout-and-revoke-keeps-files", func(t *testing.T) {
		serviceGetUID = func() int { return 0 }
		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"agent", "create", "builder", "-policy", "readonly", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != exitOK {
			t.Fatalf("agent create code = %d (stderr=%q)", code, errBuf.String())
		}
		var af agents.File
		if err := json.Unmarshal(out.Bytes(), &af); err != nil {
			t.Fatalf("invalid agent JSON on stdout: %v (stdout=%q)", err, out.String())
		}
		wantEndpoint := fmt.Sprintf("http://127.0.0.1:%d", port)
		if af.Endpoint != wantEndpoint {
			t.Errorf("af.Endpoint = %q, want %q", af.Endpoint, wantEndpoint)
		}
		if af.Name != "builder" || af.AccessKey == "" || af.SecretKey == "" {
			t.Errorf("unexpected agent file: %+v", af)
		}
		if !strings.Contains(errBuf.String(), "agent builder created") {
			t.Errorf("expected summary on stderr, got %q", errBuf.String())
		}
		// Ensure no file was written under <state>/agents.
		if _, err := os.Stat(filepath.Join(h.stateDir, "agents", "builder.json")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected no agent file in state dir, err=%v", err)
		}

		// Custom policy from stdin via -policy-file -.
		var customOut, customErr bytes.Buffer
		policy := `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:vpcs:list"]}]}`
		code = Main(context.Background(), Env{
			Args:   []string{"agent", "create", "reader", "-policy-file", "-", "-service"},
			Stdout: &customOut,
			Stderr: &customErr,
			stdin:  strings.NewReader(policy),
		})
		if code != exitOK {
			t.Fatalf("agent create -policy-file - code = %d (stderr=%q)", code, customErr.String())
		}
		var customAF agents.File
		if err := json.Unmarshal(customOut.Bytes(), &customAF); err != nil {
			t.Fatalf("invalid custom agent JSON: %v", err)
		}
		if customAF.Policy != "custom" {
			t.Errorf("customAF.Policy = %q, want custom", customAF.Policy)
		}

		// Revoke must not remove any file and must tell operator on stderr.
		sentinelDir := filepath.Join(h.stateDir, "agents")
		if err := os.MkdirAll(sentinelDir, 0o700); err != nil {
			t.Fatal(err)
		}
		sentinel := filepath.Join(sentinelDir, "builder.json")
		if err := os.WriteFile(sentinel, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		var revOut, revErr bytes.Buffer
		code = Main(context.Background(), Env{
			Args:   []string{"agent", "revoke", "builder", "-now", "-service"},
			Stdout: &revOut,
			Stderr: &revErr,
		})
		if code != exitOK {
			t.Fatalf("agent revoke code = %d (stderr=%q)", code, revErr.String())
		}
		if !strings.Contains(revErr.String(), "remove the agent file from the agent's OS user") {
			t.Errorf("expected revoke hint on stderr, got %q", revErr.String())
		}
		if _, err := os.Stat(sentinel); err != nil {
			t.Errorf("revoke -service must not remove files, err=%v", err)
		}
	})

	t.Run("ca-rotate-keeps-lan-names-and-restarts", func(t *testing.T) {
		serviceGetUID = func() int { return 0 }
		h.cmds = nil
		h.proveCalls = 0

		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"ca", "rotate", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != exitOK {
			t.Fatalf("ca rotate code = %d (stderr=%q)", code, errBuf.String())
		}
		// Verify restart and proof ran.
		if !slices.ContainsFunc(h.cmds, func(c []string) bool {
			return len(c) == 3 && c[0] == "/usr/bin/systemctl" && c[1] == "restart" && c[2] == "weistack.service"
		}) {
			t.Errorf("expected systemctl restart weistack.service, got cmds: %v", h.cmds)
		}
		if h.proveCalls != 1 {
			t.Errorf("proveCalls = %d, want 1", h.proveCalls)
		}
		// Verify new LAN CA still permits svc.example.lan from -lan-names.
		lanCA, err := tlsca.LoadLAN(filepath.Join(h.stateDir, "tls"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !lanCA.Permits("svc.example.lan") {
			t.Errorf("rotated LAN CA does not permit svc.example.lan: %v", lanCA.Names())
		}
	})
}

func TestServiceClientDetectsSquatterAndDownServer(t *testing.T) {
	// Start a plain HTTP server that answers 501 to CONNECT (simulating a port squatter).
	squatter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "not a proxy", http.StatusNotImplemented)
	}))
	defer squatter.Close()
	sqPort := squatter.Listener.Addr().(*net.TCPAddr).Port

	h := newServiceTestHarness(t, sqPort, false)
	// Seed a real CA and admin credentials in stateDir/tls.
	tlsDir := filepath.Join(h.stateDir, "tls")
	if _, err := tlsca.Load(tlsDir, "myhuaweicloud.com"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadAdmin(config.Config{TLSDir: tlsDir}, nil); err != nil {
		// Create admin credentials via credentials -create.
		var cOut, cErr bytes.Buffer
		if code := Main(context.Background(), Env{
			Args:   []string{"credentials", "-create", "-tls-dir=" + tlsDir},
			Stdout: &cOut,
			Stderr: &cErr,
		}); code != exitOK {
			t.Fatalf("credentials -create failed: %d (%s)", code, cErr.String())
		}
	}

	t.Run("squatter-exits-5-with-ca-key-message", func(t *testing.T) {
		serviceGetUID = func() int { return int(h.marker.UID) }
		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"admin", "GET", "services", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != exitData {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitData, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "is not WeiStack holding its CA key") {
			t.Errorf("stderr = %q, want CA key refusal", errBuf.String())
		}
	})

	t.Run("closed-port-exits-3-unreachable", func(t *testing.T) {
		squatter.Close()
		serviceGetUID = func() int { return int(h.marker.UID) }
		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"admin", "GET", "services", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != exitUnreachable {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitUnreachable, errBuf.String())
		}
	})
}

func makeTestArchive(t *testing.T, withVaultKey bool) []byte {
	t.Helper()
	srcDir := t.TempDir()
	bolt, err := store.OpenBolt(filepath.Join(srcDir, databaseFile))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bolt.Close() }()

	if withVaultKey {
		cfg := config.Config{Persist: true, DataDir: srcDir}
		if _, err := loadVault(cfg); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	_, err = backup.Write(&buf, backup.Source{
		Dir:      srcDir,
		Database: databaseFile,
		Snapshot: bolt.Snapshot,
		VaultKey: vaultKeyFile,
		Version:  "0.7.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestServiceRestoreFlowCorruptNoKeyAndUndo(t *testing.T) {
	t.Run("corrupt-archive-leaves-data-untouched", func(t *testing.T) {
		h := newServiceTestHarness(t, 8780, false)
		h.wireInProcessChild()
		sentinel := filepath.Join(h.stateDir, "data", "sentinel.txt")
		if err := os.WriteFile(sentinel, []byte("original"), 0o600); err != nil {
			t.Fatal(err)
		}

		serviceGetUID = func() int { return 0 }
		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"restore", "-", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
			stdin:  strings.NewReader("not-a-valid-tar-gz"),
		})
		if code != exitData {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitData, errBuf.String())
		}
		if len(h.cmds) != 0 {
			t.Errorf("corrupt archive must not stop service, cmds=%v", h.cmds)
		}
		got, err := os.ReadFile(sentinel)
		if err != nil || string(got) != "original" {
			t.Errorf("data modified: got=%q err=%v", got, err)
		}
	})

	t.Run("archive-without-vault-key-refused", func(t *testing.T) {
		h := newServiceTestHarness(t, 8780, false)
		h.wireInProcessChild()
		archive := makeTestArchive(t, false)
		sentinel := filepath.Join(h.stateDir, "data", "sentinel.txt")
		if err := os.WriteFile(sentinel, []byte("original"), 0o600); err != nil {
			t.Fatal(err)
		}

		serviceGetUID = func() int { return 0 }
		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"restore", "-", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
			stdin:  bytes.NewReader(archive),
		})
		if code != exitData {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitData, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "the archive holds no vault key") {
			t.Errorf("unexpected stderr: %q", errBuf.String())
		}
		if len(h.cmds) != 0 {
			t.Errorf("no-vault-key archive must not stop service, cmds=%v", h.cmds)
		}
	})

	t.Run("failed-start-undoes-swap-and-keeps-failed-dir", func(t *testing.T) {
		h := newServiceTestHarness(t, 8780, false)
		h.wireInProcessChild()
		archive := makeTestArchive(t, true)
		sentinel := filepath.Join(h.stateDir, "data", "sentinel.txt")
		if err := os.WriteFile(sentinel, []byte("original"), 0o600); err != nil {
			t.Fatal(err)
		}

		// Fail the first proof (after forward swap), succeed on the second (after undo).
		calls := 0
		h.sys.ProveFn = func(_ context.Context, _ service.Target, _ func() ([]byte, error)) (string, error) {
			calls++
			if calls == 1 {
				return "", &service.Error{Kind: service.KindData, Err: errors.New("restored server crashed")}
			}
			return "weistack.myhuaweicloud.com", nil
		}

		serviceGetUID = func() int { return 0 }
		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"restore", "-", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
			stdin:  bytes.NewReader(archive),
		})
		if code != exitData {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitData, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "the restored data did not start; the old data is back") {
			t.Errorf("unexpected stderr: %q", errBuf.String())
		}
		got, err := os.ReadFile(sentinel)
		if err != nil || string(got) != "original" {
			t.Errorf("old data was not restored: got=%q err=%v", got, err)
		}
		if _, err := os.Stat(filepath.Join(h.stateDir, "data.failed-restore-20261218T120000Z")); err != nil {
			t.Errorf("expected data.failed-restore-20261218T120000Z to exist: %v", err)
		}
	})

	t.Run("full-restore-and-review-json-single-object", func(t *testing.T) {
		h := newServiceTestHarness(t, 0, false)
		port, stop := startRealServiceServer(t, h.stateDir, false)
		defer stop()

		h.marker.Port = port
		h.marker.ServerFlags = []string{fmt.Sprintf("-port=%d", port)}
		var err error
		h.markerBytes, err = h.marker.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		h.wireInProcessChild()

		// Take a backup from the running server via backup - -service.
		serviceGetUID = func() int { return 0 }
		var backupBuf, backupErr bytes.Buffer
		if code := Main(context.Background(), Env{
			Args:   []string{"backup", "-", "-service"},
			Stdout: &backupBuf,
			Stderr: &backupErr,
		}); code != exitOK {
			t.Fatalf("backup - -service failed: %d (%s)", code, backupErr.String())
		}

		// Restore it with -output json. Because the server keeps running in-process
		// in this test, stub swap to leave live bolt open while checking review + JSON.
		origRun := serviceRunChild
		serviceRunChild = func(ctx context.Context, bin string, args []string, uid, gid uint32, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
			for _, a := range args {
				if strings.HasPrefix(a, "-service-step=swap:") {
					return exitOK, nil
				}
			}
			return origRun(ctx, bin, args, uid, gid, stdin, stdout, stderr)
		}

		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"restore", "-", "-service", "-output", "json"},
			Stdout: &out,
			Stderr: &errBuf,
			stdin:  bytes.NewReader(backupBuf.Bytes()),
		})
		if code != exitOK {
			t.Fatalf("restore - -service -output json failed: %d (stderr=%q)", code, errBuf.String())
		}
		if errBuf.Len() != 0 {
			t.Errorf("expected empty stderr on JSON restore success, got %q", errBuf.String())
		}
		var rev reviewJSONOutput
		dec := json.NewDecoder(bytes.NewReader(out.Bytes()))
		if err := dec.Decode(&rev); err != nil {
			t.Fatalf("invalid review JSON on stdout: %v (stdout=%q)", err, out.String())
		}
		var trailing any
		if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
			t.Fatalf("expected exactly one JSON object on stdout, got trailing: %q", out.String())
		}
		if rev.Stamp != "20261218T120000Z" || rev.Accounts < 1 || !rev.OtherAccountsReviewed {
			t.Errorf("unexpected review JSON: %+v", rev)
		}
		if _, err := os.Stat(filepath.Join(h.stateDir, "review-pending.json")); err != nil {
			t.Errorf("expected review-pending.json: %v", err)
		}
	})
}

func TestOutFlagExclusiveModeAndSymlinkRefusal(t *testing.T) {
	// Ensure umask 022 so we prove -out still creates mode 0600.
	oldUmask := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(oldUmask) })

	h := newServiceTestHarness(t, 0, false)
	port, stop := startRealServiceServer(t, h.stateDir, false)
	defer stop()

	h.marker.Port = port
	h.marker.ServerFlags = []string{fmt.Sprintf("-port=%d", port)}
	var err error
	h.markerBytes, err = h.marker.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	h.wireInProcessChild()

	outDir := t.TempDir()

	t.Run("backup-service-out-creates-0600-under-umask-022", func(t *testing.T) {
		serviceGetUID = func() int { return 0 }
		var out, errBuf bytes.Buffer
		serviceIsTerminal = func(w io.Writer) bool { return w == &out } // operator stdout is a terminal, opened -out file is not

		dest := filepath.Join(outDir, "backup-service.tar.gz")
		code := Main(context.Background(), Env{
			Args:   []string{"backup", "-out", dest, "-service"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != exitOK {
			t.Fatalf("backup -out -service code = %d (stderr=%q)", code, errBuf.String())
		}
		info, err := os.Lstat(dest)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("mode = %04o, want 0600", info.Mode().Perm())
		}
		if info.Size() == 0 {
			t.Error("expected non-empty archive")
		}
	})

	t.Run("agent-create-service-out-creates-0600-and-refuses-existing-and-symlink", func(t *testing.T) {
		serviceGetUID = func() int { return 0 }
		serviceIsTerminal = func(io.Writer) bool { return true }

		dest := filepath.Join(outDir, "agent-service.json")
		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"agent", "create", "outbot", "-policy", "readonly", "-out", dest, "-service"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != exitOK {
			t.Fatalf("agent create -out -service code = %d (stderr=%q)", code, errBuf.String())
		}
		info, err := os.Lstat(dest)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("mode = %04o, want 0600", info.Mode().Perm())
		}
		raw, err := os.ReadFile(dest)
		if err != nil {
			t.Fatal(err)
		}
		var af agents.File
		if err := json.Unmarshal(raw, &af); err != nil {
			t.Fatalf("invalid agent file JSON: %v", err)
		}
		if af.Name != "outbot" {
			t.Errorf("af.Name = %q, want outbot", af.Name)
		}

		// Refuses existing file without overwriting it.
		var existOut, existErr bytes.Buffer
		code = Main(context.Background(), Env{
			Args:   []string{"agent", "create", "outbot2", "-policy", "readonly", "-out", dest, "-service"},
			Stdout: &existOut,
			Stderr: &existErr,
		})
		if code != exitData {
			t.Fatalf("existing file code = %d, want %d (stderr=%q)", code, exitData, existErr.String())
		}
		after, err := os.ReadFile(dest)
		if err != nil || !bytes.Equal(raw, after) {
			t.Error("existing file was modified on refusal")
		}

		// Refuses symlink (dangling and pointing to a target).
		target := filepath.Join(outDir, "target.txt")
		if err := os.WriteFile(target, []byte("keep"), 0o644); err != nil {
			t.Fatal(err)
		}
		sym := filepath.Join(outDir, "link.json")
		if err := os.Symlink(target, sym); err != nil {
			t.Fatal(err)
		}
		var symOut, symErr bytes.Buffer
		code = Main(context.Background(), Env{
			Args:   []string{"agent", "create", "outbot3", "-policy", "readonly", "-out", sym, "-service"},
			Stdout: &symOut,
			Stderr: &symErr,
		})
		if code != exitData {
			t.Fatalf("symlink code = %d, want %d (stderr=%q)", code, exitData, symErr.String())
		}
		gotTarget, err := os.ReadFile(target)
		if err != nil || string(gotTarget) != "keep" {
			t.Error("symlink target was modified")
		}

		dangling := filepath.Join(outDir, "dangling.json")
		if err := os.Symlink(filepath.Join(outDir, "nonexistent"), dangling); err != nil {
			t.Fatal(err)
		}
		var dangOut, dangErr bytes.Buffer
		code = Main(context.Background(), Env{
			Args:   []string{"backup", "-out", dangling, "-service"},
			Stdout: &dangOut,
			Stderr: &dangErr,
		})
		if code != exitData {
			t.Fatalf("dangling symlink code = %d, want %d (stderr=%q)", code, exitData, dangErr.String())
		}
	})

	t.Run("child-refuses-out-flag", func(t *testing.T) {
		serviceGetUID = func() int { return int(h.marker.UID) }
		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"backup", "-out", filepath.Join(outDir, "x.tar.gz"), "-service"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != exitUsage {
			t.Fatalf("child -out code = %d, want %d (stderr=%q)", code, exitUsage, errBuf.String())
		}
	})

	t.Run("non-service-backup-and-agent-create-out-and-terminal", func(t *testing.T) {
		serviceIsTerminal = func(io.Writer) bool { return true }
		var tOut, tErr bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"backup", "-", "-data-dir=" + filepath.Join(h.stateDir, "data"), fmt.Sprintf("-port=%d", port), "-tls-dir=" + filepath.Join(h.stateDir, "tls")},
			Getenv: func(string) string { return "" },
			Stdout: &tOut,
			Stderr: &tErr,
		})
		if code != exitUsage {
			t.Fatalf("backup - to terminal code = %d, want %d (stderr=%q)", code, exitUsage, tErr.String())
		}

		serviceIsTerminal = func(io.Writer) bool { return false }
		directBackup := filepath.Join(outDir, "direct.tar.gz")
		var bOut, bErr bytes.Buffer
		code = Main(context.Background(), Env{
			Args:   []string{"backup", "-out", directBackup, "-data-dir=" + filepath.Join(h.stateDir, "data"), fmt.Sprintf("-port=%d", port), "-tls-dir=" + filepath.Join(h.stateDir, "tls")},
			Getenv: func(string) string { return "" },
			Stdout: &bOut,
			Stderr: &bErr,
		})
		if code != exitOK {
			t.Fatalf("direct backup -out code = %d (stderr=%q)", code, bErr.String())
		}
		if info, err := os.Lstat(directBackup); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("direct backup mode = %v, err=%v; want 0600", info, err)
		}

		directAgent := filepath.Join(outDir, "direct-agent.json")
		var aOut, aErr bytes.Buffer
		code = Main(context.Background(), Env{
			Args:   []string{"agent", "create", "directbot", "-policy", "readonly", "-out", directAgent, fmt.Sprintf("-port=%d", port), "-tls-dir=" + filepath.Join(h.stateDir, "tls")},
			Getenv: func(string) string { return "" },
			Stdout: &aOut,
			Stderr: &aErr,
		})
		if code != exitOK {
			t.Fatalf("direct agent create -out code = %d (stderr=%q)", code, aErr.String())
		}
		if info, err := os.Lstat(directAgent); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("direct agent mode = %v, err=%v; want 0600", info, err)
		}
	})
}

func TestServiceApprovalsStdinForwarding(t *testing.T) {
	h := newServiceTestHarness(t, 8780, false)
	serviceGetUID = func() int { return 0 }

	cases := []struct {
		name      string
		args      []string
		wantStdin bool
	}{
		{"approve", []string{"approve", "ap-1234", "-service"}, true},
		{"approve-deny", []string{"approve", "ap-1234", "-deny", "-service"}, false},
		{"approve-deny-false", []string{"approve", "ap-1234", "-deny=false", "-service"}, true},
		{"approvals-init", []string{"approvals", "init", "-service"}, false},
		{"approvals-init-reset", []string{"approvals", "init", "-reset", "-service"}, true},
		{"approvals-status", []string{"approvals", "status", "-service"}, false},
		{"approvals-rules-show", []string{"approvals", "rules", "show", "-service"}, false},
		{"approvals-rules-apply-stdin", []string{"approvals", "rules", "apply", "-", "-service"}, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotStdin bool
			serviceRunChild = func(_ context.Context, _ string, _ []string, _, _ uint32, stdin io.Reader, _, _ io.Writer) (int, error) {
				gotStdin = stdin != nil
				return exitOK, nil
			}
			var out, errBuf bytes.Buffer
			code := Main(context.Background(), Env{
				Args:   tc.args,
				Stdout: &out,
				Stderr: &errBuf,
				stdin:  strings.NewReader("yes\n"),
			})
			if code != exitOK {
				t.Fatalf("code = %d, want 0 (stderr=%q)", code, errBuf.String())
			}
			if gotStdin != tc.wantStdin {
				t.Errorf("stdin forwarded = %v, want %v", gotStdin, tc.wantStdin)
			}
		})
	}
	_ = h
}
