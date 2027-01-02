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
	"github.com/victor-akande/weistack/internal/core/authority"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/service"
	"github.com/victor-akande/weistack/internal/tlsca"
)

type serviceTestHarness struct {
	stateDir    string
	etcRoot     string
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
	writeErr    map[string]error
	removeErr   map[string]error
}

func (h *serviceTestHarness) hostPath(p string) string {
	return filepath.Join(h.etcRoot, filepath.FromSlash(strings.TrimPrefix(p, "/")))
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

	files := []string{service.LinuxUnitPath, service.LinuxSocketPath, service.LinuxApprovalsSocketPath}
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

	etcRoot := t.TempDir()
	for _, d := range []string{"etc/weistack", "etc/systemd/system"} {
		if err := os.MkdirAll(filepath.Join(etcRoot, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	h := &serviceTestHarness{
		stateDir:    stateDir,
		etcRoot:     etcRoot,
		binPath:     resolvedBin,
		binBytes:    binBytes,
		binSHA256:   binSHA,
		marker:      m,
		markerBytes: markerBytes,
		cmdErr:      map[string]error{},
		writeErr:    map[string]error{},
		removeErr:   map[string]error{},
	}

	h.sys = &service.System{
		GOOS:       "linux",
		RootUID:    0,
		EUID:       func() int { return 0 },
		Getenv:     func(string) string { return "" },
		Executable: func() (string, error) { return h.binPath, nil },
		Lstat: func(p string) (service.FileMeta, error) {
			switch p {
			case "/", "/usr", "/usr/bin", "/bin":
				return service.FileMeta{Mode: fs.ModeDir | 0o755, UID: 0}, nil
			case "/usr/bin/systemctl", "/bin/launchctl":
				return service.FileMeta{Mode: 0o755, UID: 0}, nil
			case service.MarkerPath:
				return service.FileMeta{Mode: 0o644, UID: 0}, nil
			}
			if strings.HasPrefix(p, "/etc") {
				info, err := os.Lstat(h.hostPath(p))
				if err != nil {
					return service.FileMeta{}, err
				}
				return service.FileMeta{Mode: info.Mode(), UID: 0, GID: 0}, nil
			}
			return service.FileMeta{}, os.ErrNotExist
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
				if strings.HasPrefix(p, "/etc") {
					return os.ReadFile(h.hostPath(p))
				}
				return os.ReadFile(p)
			}
		},
		ReadServiceFileFn: func(p string, _ uint32) ([]byte, error) {
			return os.ReadFile(p)
		},
		MkdirAll: func(p string, perm fs.FileMode) error {
			if strings.HasPrefix(p, "/etc") {
				return os.MkdirAll(h.hostPath(p), perm)
			}
			return os.MkdirAll(p, perm)
		},
		Chown: func(_ string, _, _ int) error { return nil },
		Chmod: func(p string, perm fs.FileMode) error {
			if strings.HasPrefix(p, "/etc") {
				return os.Chmod(h.hostPath(p), perm)
			}
			return os.Chmod(p, perm)
		},
		WriteExclusiveFile: func(p string, data []byte, perm fs.FileMode, _, _ int) error {
			for target, err := range h.writeErr {
				if p == target || (filepath.Dir(p) == filepath.Dir(target) && strings.HasPrefix(filepath.Base(p), "."+filepath.Base(target)+".tmp.")) {
					return err
				}
			}
			hp := p
			if strings.HasPrefix(p, "/etc") {
				hp = h.hostPath(p)
			}
			f, err := os.OpenFile(hp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm) //nolint:gosec // test temp dir
			if err != nil {
				return err
			}
			if _, err := f.Write(data); err != nil {
				_ = f.Close()
				_ = os.Remove(hp)
				return err
			}
			if err := f.Chmod(perm); err != nil {
				_ = f.Close()
				_ = os.Remove(hp)
				return err
			}
			return f.Close()
		},
		Rename: func(oldp, newp string) error {
			if strings.HasPrefix(oldp, "/etc") {
				oldp = h.hostPath(oldp)
			}
			if strings.HasPrefix(newp, "/etc") {
				newp = h.hostPath(newp)
			}
			return os.Rename(oldp, newp)
		},
		Remove: func(p string) error {
			if err := h.removeErr[p]; err != nil {
				return err
			}
			if strings.HasPrefix(p, "/etc") {
				return os.Remove(h.hostPath(p))
			}
			return os.Remove(p)
		},
		ReadDir: func(p string) ([]fs.DirEntry, error) {
			if strings.HasPrefix(p, "/etc") {
				return os.ReadDir(h.hostPath(p))
			}
			return os.ReadDir(p)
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
	origLook := serviceLookApprovals
	t.Cleanup(func() {
		newServiceSystem = origSys
		serviceGetUID = origUID
		serviceNoDump = origNoDump
		serviceCheckDroppedRoot = origDrop
		serviceSetUmask = origUmask
		serviceIsTerminal = origTerm
		serviceRunChild = origRunChild
		serviceLookApprovals = origLook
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

	t.Run("archive-with-a-wrong-checksum-leaves-data-untouched", func(t *testing.T) {
		h := newServiceTestHarness(t, 8780, false)
		h.wireInProcessChild()
		archive := makeTestArchive(t, true)
		archive[len(archive)-8] ^= 1

		serviceGetUID = func() int { return 0 }
		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"restore", "-", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
			stdin:  bytes.NewReader(archive),
		})
		if code != exitData || !strings.Contains(errBuf.String(), "damaged or cut off") {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitData, errBuf.String())
		}
		if len(h.cmds) != 0 {
			t.Errorf("a damaged archive must not stop service, cmds=%v", h.cmds)
		}
		if left, _ := filepath.Glob(filepath.Join(h.stateDir, "*restoring-*")); len(left) != 0 {
			t.Errorf("left %v", left)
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
			Args:   []string{"backup", "-out", dest, "-allow-missing", "-service"},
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

// TestServiceApproverIsWhoRanSudo: the child runs as the service's user, so
// the parent says who will approve.
func TestServiceApproverIsWhoRanSudo(t *testing.T) {
	newServiceTestHarness(t, 8780, false)
	serviceGetUID = func() int { return 0 }
	before := serviceSudoUser
	t.Cleanup(func() { serviceSudoUser = before })
	for _, tt := range []struct {
		sudo string
		args []string
		want string // in the child's arguments, or "" for a refusal
	}{
		{"ada", []string{"enroll"}, "-approver=ada"},
		{"ada", []string{"recover"}, "-approver=ada"},
		{"ada", []string{"enroll", "-approver", "ben"}, "-approver ben"},
		{"", []string{"recover", "-approver=ben"}, "-approver=ben"},
		{"", []string{"enroll"}, ""},
		{"root", []string{"recover"}, ""},
	} {
		serviceSudoUser = func() string { return tt.sudo }
		got := ""
		serviceRunChild = func(_ context.Context, _ string, args []string, _, _ uint32, _ io.Reader, _, _ io.Writer) (int, error) {
			got = strings.Join(args, " ")
			return exitOK, nil
		}
		var out, errOut bytes.Buffer
		code := Main(t.Context(), Env{Args: append(append([]string{"approvals"}, tt.args...), "-service"), Stdout: &out, Stderr: &errOut})
		if tt.want == "" {
			if code != exitUsage || got != "" || !strings.Contains(errOut.String(), "-approver USER") {
				t.Errorf("%+v: exit %d, child %q, %q", tt, code, got, errOut.String())
			}
			continue
		}
		if code != exitOK || !strings.Contains(got, tt.want) || strings.Count(got, "-approver") != 1 {
			t.Errorf("%+v: exit %d, child %q, %q", tt, code, got, errOut.String())
		}
	}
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
		{"approvals-enroll", []string{"approvals", "enroll", "-approver", "victor", "-service"}, false},
		{"approvals-list", []string{"approvals", "list", "-service"}, false},
		{"approvals-revoke", []string{"approvals", "revoke", "0123", "-service"}, false},
		{"approvals-recover", []string{"approvals", "recover", "-approver=victor", "-service"}, false},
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

func TestDropInFollowsTheRecord(t *testing.T) {
	dropInDir := filepath.Dir(service.LinuxApprovalsDropIn)
	countReloads := func(cmds [][]string) int {
		n := 0
		for _, c := range cmds {
			if slices.Equal(c, []string{"/usr/bin/systemctl", "daemon-reload"}) {
				n++
			}
		}
		return n
	}
	hasRestart := func(cmds [][]string) bool {
		for _, c := range cmds {
			if len(c) >= 2 && c[1] == "restart" {
				return true
			}
		}
		return false
	}

	t.Run("exit-0-with-record", func(t *testing.T) {
		h := newServiceTestHarness(t, 8780, false)
		serviceGetUID = func() int { return 0 }
		var dropInBeforeChild bool
		serviceRunChild = func(_ context.Context, _ string, _ []string, _, _ uint32, _ io.Reader, _, _ io.Writer) (int, error) {
			if _, err := os.Lstat(h.hostPath(service.LinuxApprovalsDropIn)); err == nil {
				dropInBeforeChild = true
			}
			if err := os.Mkdir(filepath.Join(h.stateDir, "tls", authority.DirName), 0o700); err != nil {
				t.Fatal(err)
			}
			return exitOK, nil
		}

		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"approvals", "rules", "apply", "-", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
			stdin:  strings.NewReader(testApprovalRules),
		})
		if code != exitOK {
			t.Fatalf("code = %d, want 0 (stderr=%q)", code, errBuf.String())
		}
		if !dropInBeforeChild {
			t.Error("expected drop-in to be written before child ran")
		}
		if countReloads(h.cmds) != 1 {
			t.Errorf("daemon-reload count = %d, want 1 (cmds=%v)", countReloads(h.cmds), h.cmds)
		}
		if hasRestart(h.cmds) {
			t.Errorf("service must not be restarted, cmds=%v", h.cmds)
		}
		gotDropIn, err := os.ReadFile(h.hostPath(service.LinuxApprovalsDropIn))
		if err != nil {
			t.Fatalf("drop-in missing: %v", err)
		}
		wantDropIn, err := service.RenderSystemdApprovalsDropIn(h.binPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotDropIn, wantDropIn) {
			t.Errorf("drop-in mismatch:\ngot:\n%s\nwant:\n%s", gotDropIn, wantDropIn)
		}
		witness, err := os.ReadFile(h.hostPath(service.ApprovalsPath))
		if err != nil {
			t.Fatalf("root witness missing: %v", err)
		}
		if string(witness) != "{\"format\":1}\n" {
			t.Errorf("root witness = %q, want %q", witness, "{\"format\":1}\n")
		}
	})

	t.Run("exit-5-with-record-still-writes-witness-and-keeps-dropin", func(t *testing.T) {
		h := newServiceTestHarness(t, 8780, false)
		serviceGetUID = func() int { return 0 }
		serviceRunChild = func(_ context.Context, _ string, _ []string, _, _ uint32, _ io.Reader, _, _ io.Writer) (int, error) {
			if err := os.WriteFile(filepath.Join(h.stateDir, "tls", authority.WitnessName), []byte("{\"format\":1}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return exitData, nil
		}

		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"approvals", "rules", "apply", "-", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
			stdin:  strings.NewReader(testApprovalRules),
		})
		if code != exitData {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitData, errBuf.String())
		}
		if _, err := os.Lstat(h.hostPath(service.LinuxApprovalsDropIn)); err != nil {
			t.Errorf("drop-in must be kept on exit 5 with record: %v", err)
		}
		if _, err := os.Lstat(h.hostPath(service.ApprovalsPath)); err != nil {
			t.Errorf("root witness must be written on exit 5 with record: %v", err)
		}
		if countReloads(h.cmds) != 1 {
			t.Errorf("daemon-reload count = %d, want 1", countReloads(h.cmds))
		}
	})

	t.Run("exit-1-without-record-and-no-prior-dropin-removes-dropin-and-reloads", func(t *testing.T) {
		h := newServiceTestHarness(t, 8780, false)
		serviceGetUID = func() int { return 0 }
		serviceRunChild = func(_ context.Context, _ string, _ []string, _, _ uint32, _ io.Reader, _, _ io.Writer) (int, error) {
			return exitInternal, nil
		}

		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"approvals", "init", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != exitInternal {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitInternal, errBuf.String())
		}
		if _, err := os.Lstat(h.hostPath(service.LinuxApprovalsDropIn)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("drop-in must be removed when step 1 created it and nothing was saved: %v", err)
		}
		if _, err := os.Lstat(h.hostPath(dropInDir)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("empty drop-in directory created by step 1 must be removed: %v", err)
		}
		if _, err := os.Lstat(h.hostPath(service.ApprovalsPath)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("root witness must not be written when nothing was saved: %v", err)
		}
		if countReloads(h.cmds) != 2 {
			t.Errorf("daemon-reload count = %d, want 2 (create + cleanup)", countReloads(h.cmds))
		}
	})

	t.Run("exit-1-without-record-and-prior-dropin-keeps-dropin", func(t *testing.T) {
		h := newServiceTestHarness(t, 8780, false)
		serviceGetUID = func() int { return 0 }
		if err := os.MkdirAll(h.hostPath(dropInDir), 0o755); err != nil {
			t.Fatal(err)
		}
		wantDropIn, err := service.RenderSystemdApprovalsDropIn(h.binPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(h.hostPath(service.LinuxApprovalsDropIn), wantDropIn, 0o644); err != nil {
			t.Fatal(err)
		}
		serviceRunChild = func(_ context.Context, _ string, _ []string, _, _ uint32, _ io.Reader, _, _ io.Writer) (int, error) {
			return exitInternal, nil
		}

		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"approvals", "init", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != exitInternal {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitInternal, errBuf.String())
		}
		if _, err := os.Lstat(h.hostPath(service.LinuxApprovalsDropIn)); err != nil {
			t.Errorf("pre-existing drop-in must be kept: %v", err)
		}
		if _, err := os.Lstat(h.hostPath(service.ApprovalsPath)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("root witness must not be written without a record: %v", err)
		}
		if countReloads(h.cmds) != 1 {
			t.Errorf("daemon-reload count = %d, want 1 (no removal reload)", countReloads(h.cmds))
		}
	})

	t.Run("exit-1-with-older-record-writes-witness-and-keeps-dropin", func(t *testing.T) {
		h := newServiceTestHarness(t, 8780, false)
		serviceGetUID = func() int { return 0 }
		if err := os.Mkdir(filepath.Join(h.stateDir, "tls", authority.DirName), 0o700); err != nil {
			t.Fatal(err)
		}
		serviceRunChild = func(_ context.Context, _ string, _ []string, _, _ uint32, _ io.Reader, _, _ io.Writer) (int, error) {
			return exitInternal, nil
		}

		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"approvals", "init", "-reset", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
			stdin:  strings.NewReader("no\n"),
		})
		if code != exitInternal {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitInternal, errBuf.String())
		}
		if _, err := os.Lstat(h.hostPath(service.LinuxApprovalsDropIn)); err != nil {
			t.Errorf("drop-in must be kept with older record: %v", err)
		}
		if _, err := os.Lstat(h.hostPath(service.ApprovalsPath)); err != nil {
			t.Errorf("root witness must be written with older record: %v", err)
		}
	})

	t.Run("failed-look-and-failed-child-keep-dropin-without-witness", func(t *testing.T) {
		h := newServiceTestHarness(t, 8780, false)
		serviceGetUID = func() int { return 0 }

		// Plant a symlink at <stateDir>/tls pointing to an empty directory.
		// Root must not follow it: openat with O_NOFOLLOW fails with ELOOP.
		emptyTarget := t.TempDir()
		tlsPath := filepath.Join(h.stateDir, "tls")
		if err := os.RemoveAll(tlsPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(emptyTarget, tlsPath); err != nil {
			t.Fatal(err)
		}

		serviceRunChild = func(_ context.Context, _ string, _ []string, _, _ uint32, _ io.Reader, _, _ io.Writer) (int, error) {
			return exitInternal, nil
		}

		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"approvals", "init", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != exitInternal {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitInternal, errBuf.String())
		}
		if _, err := os.Lstat(h.hostPath(service.LinuxApprovalsDropIn)); err != nil {
			t.Errorf("drop-in must be kept when look fails: %v", err)
		}
		if _, err := os.Lstat(h.hostPath(service.ApprovalsPath)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a witness without a record would stop the service: %v", err)
		}
		if !strings.Contains(errBuf.String(), "could not see whether approvals are in use") || !strings.Contains(errBuf.String(), tlsPath) {
			t.Errorf("stderr must say why the look failed, got: %q", errBuf.String())
		}
	})

	t.Run("step-1-reload-failure-rolls-back-and-skips-child", func(t *testing.T) {
		h := newServiceTestHarness(t, 8780, false)
		serviceGetUID = func() int { return 0 }
		h.cmdErr["/usr/bin/systemctl daemon-reload"] = errors.New("reload failed")
		childRan := false
		serviceRunChild = func(_ context.Context, _ string, _ []string, _, _ uint32, _ io.Reader, _, _ io.Writer) (int, error) {
			childRan = true
			return exitOK, nil
		}

		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"approvals", "init", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code == exitOK {
			t.Fatalf("expected non-zero exit when step 1 fails")
		}
		if childRan {
			t.Error("child must not run when step 1 fails")
		}
		if _, err := os.Lstat(h.hostPath(service.LinuxApprovalsDropIn)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("step 1 failure must leave no new drop-in: %v", err)
		}
		if _, err := os.Lstat(h.hostPath(dropInDir)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("step 1 failure must leave no new drop-in dir: %v", err)
		}
		if _, err := os.Lstat(h.hostPath(service.ApprovalsPath)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("step 1 failure must leave no root witness: %v", err)
		}
	})

	t.Run("step-1-update-reload-failure-restores-previous-dropin", func(t *testing.T) {
		h := newServiceTestHarness(t, 8780, false)
		serviceGetUID = func() int { return 0 }
		if err := os.MkdirAll(h.hostPath(dropInDir), 0o755); err != nil {
			t.Fatal(err)
		}
		oldContent := []byte("[Service]\nExecStartPre=/old/weistack approvals check\n")
		if err := os.WriteFile(h.hostPath(service.LinuxApprovalsDropIn), oldContent, 0o644); err != nil {
			t.Fatal(err)
		}
		h.cmdErr["/usr/bin/systemctl daemon-reload"] = errors.New("reload failed")
		childRan := false
		serviceRunChild = func(_ context.Context, _ string, _ []string, _, _ uint32, _ io.Reader, _, _ io.Writer) (int, error) {
			childRan = true
			return exitOK, nil
		}

		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"approvals", "init", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code == exitOK {
			t.Fatal("expected non-zero exit on step 1 reload failure")
		}
		if childRan {
			t.Error("child must not run when step 1 fails")
		}
		got, err := os.ReadFile(h.hostPath(service.LinuxApprovalsDropIn))
		if err != nil {
			t.Fatalf("previous drop-in missing: %v", err)
		}
		if !bytes.Equal(got, oldContent) {
			t.Errorf("drop-in not restored: got %q, want %q", got, oldContent)
		}
	})

	t.Run("step-3-witness-write-failure-after-good-child-exits-1", func(t *testing.T) {
		h := newServiceTestHarness(t, 8780, false)
		serviceGetUID = func() int { return 0 }
		h.writeErr[service.ApprovalsPath] = errors.New("read-only filesystem")
		serviceRunChild = func(_ context.Context, _ string, _ []string, _, _ uint32, _ io.Reader, _, _ io.Writer) (int, error) {
			if err := os.Mkdir(filepath.Join(h.stateDir, "tls", authority.DirName), 0o700); err != nil {
				t.Fatal(err)
			}
			return exitOK, nil
		}

		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"approvals", "init", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != exitInternal {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitInternal, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), service.ApprovalsPath) {
			t.Errorf("stderr must name %s, got: %q", service.ApprovalsPath, errBuf.String())
		}
	})

	t.Run("step-3-cleanup-failure-after-good-child-exits-1", func(t *testing.T) {
		h := newServiceTestHarness(t, 8780, false)
		serviceGetUID = func() int { return 0 }
		h.removeErr[service.LinuxApprovalsDropIn] = errors.New("permission denied")
		serviceRunChild = func(_ context.Context, _ string, _ []string, _, _ uint32, _ io.Reader, _, _ io.Writer) (int, error) {
			return exitOK, nil
		}

		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"approvals", "init", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != exitInternal {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitInternal, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), service.LinuxApprovalsDropIn) {
			t.Errorf("stderr must name %s, got: %q", service.LinuxApprovalsDropIn, errBuf.String())
		}
	})

	t.Run("step-3-restores-dropin-removed-concurrently", func(t *testing.T) {
		h := newServiceTestHarness(t, 8780, false)
		serviceGetUID = func() int { return 0 }
		serviceRunChild = func(_ context.Context, _ string, _ []string, _, _ uint32, _ io.Reader, _, _ io.Writer) (int, error) {
			// Simulate a concurrent run removing the drop-in while this child saves rules.
			if err := os.Remove(h.hostPath(service.LinuxApprovalsDropIn)); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(h.stateDir, "tls", authority.DirName), 0o700); err != nil {
				t.Fatal(err)
			}
			return exitOK, nil
		}

		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"approvals", "rules", "apply", "-", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
			stdin:  strings.NewReader(testApprovalRules),
		})
		if code != exitOK {
			t.Fatalf("code = %d, want 0 (stderr=%q)", code, errBuf.String())
		}
		gotDropIn, err := os.ReadFile(h.hostPath(service.LinuxApprovalsDropIn))
		if err != nil {
			t.Fatalf("step 3 must rewrite drop-in removed during child run: %v", err)
		}
		wantDropIn, err := service.RenderSystemdApprovalsDropIn(h.binPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotDropIn, wantDropIn) {
			t.Errorf("restored drop-in mismatch:\ngot:\n%s\nwant:\n%s", gotDropIn, wantDropIn)
		}
		if countReloads(h.cmds) != 2 {
			t.Errorf("daemon-reload count = %d, want 2 (step 1 + step 3 rewrite)", countReloads(h.cmds))
		}
		if _, err := os.Lstat(h.hostPath(service.ApprovalsPath)); err != nil {
			t.Errorf("root witness missing: %v", err)
		}
	})

	t.Run("step-3-dropin-rewrite-failure-after-good-child-exits-1", func(t *testing.T) {
		h := newServiceTestHarness(t, 8780, false)
		serviceGetUID = func() int { return 0 }
		serviceRunChild = func(_ context.Context, _ string, _ []string, _, _ uint32, _ io.Reader, _, _ io.Writer) (int, error) {
			if err := os.Remove(h.hostPath(service.LinuxApprovalsDropIn)); err != nil {
				t.Fatal(err)
			}
			h.writeErr[service.LinuxApprovalsDropIn] = errors.New("read-only filesystem")
			if err := os.Mkdir(filepath.Join(h.stateDir, "tls", authority.DirName), 0o700); err != nil {
				t.Fatal(err)
			}
			return exitOK, nil
		}

		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"approvals", "rules", "apply", "-", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
			stdin:  strings.NewReader(testApprovalRules),
		})
		if code != exitInternal {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitInternal, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), service.LinuxApprovalsDropIn) {
			t.Errorf("stderr must name %s, got: %q", service.LinuxApprovalsDropIn, errBuf.String())
		}
	})

	t.Run("launchd-writes-witness-without-dropin", func(t *testing.T) {
		h := newServiceTestHarness(t, 8780, false)
		h.marker.Platform = service.PlatformLaunchd
		h.marker.User = service.DarwinUser
		h.marker.Files = []string{service.DarwinPlistPath}
		var err error
		h.markerBytes, err = h.marker.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		serviceGetUID = func() int { return 0 }
		serviceRunChild = func(_ context.Context, _ string, _ []string, _, _ uint32, _ io.Reader, _, _ io.Writer) (int, error) {
			if err := os.Mkdir(filepath.Join(h.stateDir, "tls", authority.DirName), 0o700); err != nil {
				t.Fatal(err)
			}
			return exitOK, nil
		}

		var out, errBuf bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"approvals", "init", "-service"},
			Stdout: &out,
			Stderr: &errBuf,
		})
		if code != exitOK {
			t.Fatalf("code = %d, want 0 (stderr=%q)", code, errBuf.String())
		}
		if len(h.cmds) != 0 {
			t.Errorf("launchd must not run systemctl, got cmds=%v", h.cmds)
		}
		if _, err := os.Lstat(h.hostPath(service.LinuxApprovalsDropIn)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("launchd must not write Linux drop-in: %v", err)
		}
		if _, err := os.Lstat(h.hostPath(service.ApprovalsPath)); err != nil {
			t.Errorf("launchd must write root witness: %v", err)
		}
	})
}

// approvalsParent runs a command as root's parent, with child in the place of
// the service user's process.
func approvalsParent(t *testing.T, child func() (int, error), args ...string) (code int, stderr string) {
	t.Helper()
	serviceGetUID = func() int { return 0 }
	serviceRunChild = func(context.Context, string, []string, uint32, uint32, io.Reader, io.Writer, io.Writer) (int, error) {
		return child()
	}
	return approvalsParentAgain(args...)
}

func approvalsParentAgain(args ...string) (code int, stderr string) {
	var out, errOut bytes.Buffer
	code = Main(context.Background(), Env{
		Args: append(append([]string{"approvals"}, args...), "-service"), Stdout: &out, Stderr: &errOut,
		stdin: strings.NewReader(testApprovalRules),
	})
	return code, errOut.String()
}

func (h *serviceTestHarness) has(p string) bool {
	_, err := os.Lstat(h.hostPath(p))
	return err == nil
}

func (h *serviceTestHarness) reloads() (n int) {
	for _, c := range h.cmds {
		if slices.Equal(c, []string{"/usr/bin/systemctl", "daemon-reload"}) {
			n++
		}
	}
	return n
}

func (h *serviceTestHarness) save(t *testing.T) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(h.stateDir, "tls", authority.DirName), 0o700); err != nil {
		t.Fatal(err)
	}
}

// failReload lets the nth daemon-reload fail.
func (h *serviceTestHarness) failReload(nth int) {
	run := h.sys.RunCmd
	h.sys.RunCmd = func(ctx context.Context, p string, args, env []string) ([]byte, []byte, error) {
		out, stderr, err := run(ctx, p, args, env)
		if slices.Equal(args, []string{"daemon-reload"}) && h.reloads() == nth {
			err = errors.New("no reload")
		}
		return out, stderr, err
	}
}

// A service of an older version has no port for the approval page. A code
// is no use there, and recover would remove every passkey for nothing.
func TestEnrollNeedsTheApprovalsSocket(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*service.Marker)
		want string // in the error, or "" when the command runs
	}{
		{"the socket is there", func(*service.Marker) {}, ""},
		{"an older version", func(m *service.Marker) {
			m.Files = m.Files[:2]
			m.ServerFlags = []string{"-lan", "-proxy-bypass=a.{region}.example"}
		}, " service install -- -lan '-proxy-bypass=a.{region}.example' first, and then this command again"},
		{"-approvals=deny", func(m *service.Marker) {
			m.Files = m.Files[:2]
			m.ServerFlags = []string{"-approvals=deny"}
		}, "runs with -approvals=deny"},
		{"macOS has no sockets", func(m *service.Marker) {
			m.Files, m.Platform = []string{service.DarwinPlistPath}, service.PlatformLaunchd
		}, ""},
	} {
		for _, command := range []string{"enroll", "recover"} {
			t.Run(tc.name+"/"+command, func(t *testing.T) {
				h := newServiceTestHarness(t, 8780, false)
				tc.edit(&h.marker)
				h.markerBytes, _ = h.marker.Marshal()
				ran := false
				code, errOut := approvalsParent(t, func() (int, error) { ran = true; return exitOK, nil }, command, "-approver", "ada")
				if ran != (tc.want == "") || !strings.Contains(errOut, tc.want) || (code == exitOK) != ran {
					t.Errorf("exit %d, ran %v, %q", code, ran, errOut)
				}
				if tc.want != "" && h.has(service.LinuxApprovalsDropIn) {
					t.Error("left a drop-in")
				}
			})
		}
	}
}

// TestEnrollMayMakeTheRecord: the first command of all may be enroll.
func TestEnrollMayMakeTheRecord(t *testing.T) {
	h := newServiceTestHarness(t, 8780, false)
	code, errOut := approvalsParent(t, func() (int, error) { h.save(t); return exitOK, nil }, "enroll", "-approver", "ada")
	if code != exitOK || !h.has(service.ApprovalsPath) || !h.has(service.LinuxApprovalsDropIn) {
		t.Errorf("exit %d, %q, witness %t, drop-in %t", code, errOut, h.has(service.ApprovalsPath), h.has(service.LinuxApprovalsDropIn))
	}
}

// Two runs at once: the first saves nothing and takes its drop-in back, the
// second saves rules. Whichever comes first, the drop-in is there at the end.
func TestDropInOfTwoRunsAtOnce(t *testing.T) {
	const saves, savesNothing = "saves", "saves nothing"
	for _, tc := range []struct {
		name string
		// hook says where in the first run the second one runs, whole.
		hook func(h *serviceTestHarness, second func())
	}{
		{"after the first look", func(_ *serviceTestHarness, second func()) {
			look := serviceLookApprovals
			serviceLookApprovals = func(dir string) (bool, error) {
				in, err := look(dir)
				second()
				return in, err
			}
		}},
		{"after the removal", func(h *serviceTestHarness, second func()) {
			remove := h.sys.Remove
			h.sys.Remove = func(p string) error {
				err := remove(p)
				if p == service.LinuxApprovalsDropIn {
					second()
				}
				return err
			}
		}},
		{"after the second look", func(_ *serviceTestHarness, second func()) {
			look, n := serviceLookApprovals, 0
			serviceLookApprovals = func(dir string) (bool, error) {
				in, err := look(dir)
				if n++; n == 2 {
					second()
				}
				return in, err
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newServiceTestHarness(t, 8780, false)
			run, ran := savesNothing, false
			tc.hook(h, func() {
				if ran {
					return
				}
				ran, run = true, saves
				if code, errOut := approvalsParentAgain("rules", "apply", "-"); code != exitOK || errOut != "" {
					t.Errorf("the second run: exit %d, %q", code, errOut)
				}
			})
			code, errOut := approvalsParent(t, func() (int, error) {
				if run == saves {
					h.save(t)
					return exitOK, nil
				}
				return exitUsage, nil
			}, "rules", "apply", "-")
			if code != exitUsage || errOut != "" || !ran {
				t.Errorf("the first run: exit %d, %q, second ran: %v", code, errOut, ran)
			}
			if !h.has(service.LinuxApprovalsDropIn) || !h.has(service.ApprovalsPath) {
				t.Errorf("rules without safeguards: drop-in %v, witness %v", h.has(service.LinuxApprovalsDropIn), h.has(service.ApprovalsPath))
			}
			if last := h.cmds[len(h.cmds)-1]; !slices.Equal(last, []string{"/usr/bin/systemctl", "daemon-reload"}) {
				t.Errorf("the last command is %v, want a reload", last)
			}
		})
	}
}

// The look after a removal puts the drop-in back for each thing it can find.
func TestDropInComesBack(t *testing.T) {
	for _, tc := range []struct {
		name  string
		after func(t *testing.T, h *serviceTestHarness)
		want  string // on stderr
	}{
		{"a record", func(t *testing.T, h *serviceTestHarness) { h.save(t) }, ""},
		{"root's witness", func(t *testing.T, h *serviceTestHarness) {
			if err := os.WriteFile(h.hostPath(service.ApprovalsPath), nil, 0o644); err != nil {
				t.Error(err)
			}
		}, ""},
		{"a look that fails", func(*testing.T, *serviceTestHarness) {
			serviceLookApprovals = func(string) (bool, error) { return true, errors.New("no look") }
		}, "no look"},
	} {
		for _, step := range []string{"step 1", "step 3"} {
			t.Run(tc.name+", "+step, func(t *testing.T) {
				h := newServiceTestHarness(t, 8780, false)
				remove := h.sys.Remove
				h.sys.Remove = func(p string) error {
					err := remove(p)
					if p == service.LinuxApprovalsDropIn {
						tc.after(t, h)
					}
					return err
				}
				if step == "step 1" {
					h.failReload(1)
				}
				childRan := false
				code, errOut := approvalsParent(t, func() (int, error) { childRan = true; return exitUsage, nil }, "init")
				if childRan != (step == "step 3") || code == exitOK {
					t.Errorf("exit %d, child ran: %v", code, childRan)
				}
				if !h.has(service.LinuxApprovalsDropIn) {
					t.Error("the drop-in did not come back")
				}
				if h.reloads() != 2 {
					t.Errorf("%d reloads, want 2", h.reloads())
				}
				if !strings.Contains(errOut, tc.want) {
					t.Errorf("stderr %q, want %q in it", errOut, tc.want)
				}
			})
		}
	}
}

func TestFailedLookAfterGoodChild(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want bool
	}{
		{"it saved a record", []string{"init"}, true},
		{"it printed its usage", []string{"init", "-h"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newServiceTestHarness(t, 8780, false)
			serviceLookApprovals = func(string) (bool, error) { return true, errors.New("no look") }
			code, errOut := approvalsParent(t, func() (int, error) { return exitOK, nil }, tc.args...)
			if code != exitOK || !strings.Contains(errOut, "no look") {
				t.Errorf("exit %d, %q", code, errOut)
			}
			if !h.has(service.LinuxApprovalsDropIn) || h.has(service.ApprovalsPath) != tc.want {
				t.Errorf("drop-in %v, witness %v, want true and %v", h.has(service.LinuxApprovalsDropIn), h.has(service.ApprovalsPath), tc.want)
			}
		})
	}
}

func TestLookServiceApprovals(t *testing.T) {
	setup := func(t *testing.T) (state, tls string) {
		state = filepath.Join(t.TempDir(), "state")
		tls = filepath.Join(state, "tls")
		if err := os.MkdirAll(tls, 0o700); err != nil {
			t.Fatal(err)
		}
		return state, tls
	}
	t.Run("nothing", func(t *testing.T) {
		state, _ := setup(t)
		if in, err := lookServiceApprovals(state); in || err != nil {
			t.Errorf("in use %v, %v", in, err)
		}
	})
	for _, name := range []string{authority.DirName, authority.WitnessName} {
		t.Run("symlink at "+name, func(t *testing.T) {
			state, tls := setup(t)
			if err := os.Symlink(filepath.Join(state, "nowhere"), filepath.Join(tls, name)); err != nil {
				t.Fatal(err)
			}
			if in, err := lookServiceApprovals(state); !in || err != nil {
				t.Errorf("in use %v, %v; want true: the link itself is there", in, err)
			}
		})
	}
	t.Run("symlink at the state directory", func(t *testing.T) {
		state, _ := setup(t)
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(state, link); err != nil {
			t.Fatal(err)
		}
		if in, err := lookServiceApprovals(link); !in || err == nil {
			t.Errorf("in use %v, %v; want true and an error", in, err)
		}
	})
	t.Run("entries that cannot be seen", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root sees every entry")
		}
		state, tls := setup(t)
		if err := os.Chmod(tls, 0o600); err != nil { // it opens, and nothing in it does
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(tls, 0o700) })
		if in, err := lookServiceApprovals(state); !in || err == nil {
			t.Errorf("in use %v, %v; want true and an error", in, err)
		}
	})
}

func TestApprovalsParentReportsFailures(t *testing.T) {
	t.Run("a person's empty directory stays, as it was", func(t *testing.T) {
		h := newServiceTestHarness(t, 8780, false)
		dir := h.hostPath(filepath.Dir(service.LinuxApprovalsDropIn))
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		h.sys.Chown = func(p string, _, _ int) error { t.Errorf("chown %s", p); return nil }
		if code, errOut := approvalsParent(t, func() (int, error) { return exitUsage, nil }, "init"); code != exitUsage || errOut != "" {
			t.Errorf("exit %d, %q", code, errOut)
		}
		if info, err := os.Lstat(dir); err != nil || info.Mode().Perm() != 0o700 {
			t.Errorf("the directory: %v, %v; want it with mode 0700", info, err)
		}
		if h.has(service.LinuxApprovalsDropIn) {
			t.Error("the drop-in stays")
		}
	})
	t.Run("step 3 fails after a failed child", func(t *testing.T) {
		h := newServiceTestHarness(t, 8780, false)
		h.writeErr[service.ApprovalsPath] = errors.New("read-only filesystem")
		code, errOut := approvalsParent(t, func() (int, error) { h.save(t); return exitData, nil }, "init")
		if code != exitData || !strings.Contains(errOut, "read-only filesystem") {
			t.Errorf("exit %d, %q", code, errOut)
		}
	})
	t.Run("the child does not start", func(t *testing.T) {
		newServiceTestHarness(t, 8780, false)
		code, errOut := approvalsParent(t, func() (int, error) { return 0, errors.New("no such program") }, "init")
		if code == exitOK || !strings.Contains(errOut, "no such program") {
			t.Errorf("exit %d, %q", code, errOut)
		}
	})
	t.Run("the reload of step 3 fails", func(t *testing.T) {
		for name, child := range map[string]func(t *testing.T, h *serviceTestHarness) (int, error){
			"after a removal": func(*testing.T, *serviceTestHarness) (int, error) { return exitOK, nil },
			"after a write": func(t *testing.T, h *serviceTestHarness) (int, error) {
				h.save(t)
				return exitOK, os.Remove(h.hostPath(service.LinuxApprovalsDropIn))
			},
		} {
			h := newServiceTestHarness(t, 8780, false)
			h.failReload(2)
			code, errOut := approvalsParent(t, func() (int, error) { return child(t, h) }, "init")
			if code != exitInternal || !strings.Contains(errOut, "no reload") {
				t.Errorf("%s: exit %d, %q", name, code, errOut)
			}
		}
	})
	t.Run("no systemctl", func(t *testing.T) {
		h := newServiceTestHarness(t, 8780, false)
		lstat := h.sys.Lstat
		h.sys.Lstat = func(p string) (service.FileMeta, error) {
			if filepath.Base(p) == "systemctl" {
				return service.FileMeta{}, os.ErrNotExist
			}
			return lstat(p)
		}
		h.sys.WriteExclusiveFile = func(p string, _ []byte, _ fs.FileMode, _, _ int) error {
			t.Errorf("it wrote %s", p)
			return errors.New("no writes")
		}
		code, errOut := approvalsParent(t, func() (int, error) { t.Error("the child ran"); return exitOK, nil }, "init")
		if code == exitOK || !strings.Contains(errOut, "systemctl") {
			t.Errorf("exit %d, %q", code, errOut)
		}
	})
}

// markerOfV07 is what service install of v0.7.0 writes for binary.
const markerOfV07 = `{
  "format": 1,
  "version": "0.7.0",
  "platform": "systemd",
  "user": "weistack",
  "uid": 998,
  "gid": 998,
  "state_dir": "/var/lib/weistack",
  "log_dir": "",
  "binary": %q,
  "binary_sha256": %q,
  "files": [
    "/etc/systemd/system/weistack.service",
    "/etc/systemd/system/weistack.socket"
  ],
  "port": 8780,
  "lan": false,
  "lan_port": 8781,
  "ipv6_loopback": true,
  "region": "ap-southeast-1",
  "proxy_domains": [
    "myhuaweicloud.com"
  ],
  "proxy_bypass": [],
  "server_flags": [],
  "installed": "2026-12-19T10:00:00Z",
  "updated": "2026-12-19T10:00:00Z"
}
`

func TestApprovalsCheckComparesTheBinary(t *testing.T) {
	h := newServiceTestHarness(t, 8780, false)
	dir := filepath.Dir(h.binPath)
	other, link, hard := filepath.Join(dir, "weistack-0.7"), filepath.Join(dir, "link"), filepath.Join(dir, "hard")
	if err := os.WriteFile(other, []byte("older"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.Symlink(h.binPath, link), os.Link(h.binPath, hard)); err != nil {
		t.Fatal(err)
	}
	h.sys.EvalSymlinks = func(p string) (string, error) {
		if strings.HasPrefix(p, "/etc") {
			return p, nil
		}
		return filepath.EvalSymlinks(p)
	}
	check := func() (int, string) {
		var out bytes.Buffer
		code := Main(context.Background(), Env{Args: []string{"approvals", "check"}, Stdout: &out, Stderr: &out})
		return code, out.String()
	}
	for _, tc := range []struct {
		name, binary, exe string
		fails             bool
	}{
		{name: "the same file", binary: h.binPath, exe: h.binPath},
		{name: "started by a symlink", binary: h.binPath, exe: link},
		{name: "the marker names a symlink", binary: link, exe: h.binPath},
		{name: "another name of the same file", binary: hard, exe: h.binPath},
		{name: "another path", binary: other, exe: h.binPath, fails: true},
		{name: "another path, started by a symlink", binary: other, exe: link, fails: true},
		{name: "another path that is gone", binary: filepath.Join(dir, "gone"), exe: h.binPath, fails: true},
		{name: "this file cannot be found", binary: other, exe: filepath.Join(dir, "gone")},
	} {
		h.markerBytes = fmt.Appendf(nil, markerOfV07, tc.binary, strings.Repeat("a", 64))
		h.sys.Executable = func() (string, error) { return tc.exe, nil }
		code, out := check()
		if !tc.fails {
			if code != exitOK || out != "" {
				t.Errorf("%s: exit %d, %q", tc.name, code, out)
			}
			continue
		}
		for _, want := range []string{tc.binary, "installed again from another path", "sudo " + h.binPath + " service install", "remove " + service.LinuxApprovalsDropIn} {
			if code != exitData || !strings.Contains(out, want) {
				t.Errorf("%s: exit %d, %q; want exit %d and %q", tc.name, code, out, exitData, want)
			}
		}
	}

	h.sys.Executable = func() (string, error) { return h.binPath, nil }
	h.markerBytes = []byte("{")
	if code, out := check(); code != exitOK || out != "" {
		t.Errorf("a damaged marker: exit %d, %q", code, out)
	}
	lstat := h.sys.Lstat
	h.sys.Lstat = func(p string) (service.FileMeta, error) {
		if p == service.MarkerPath {
			return service.FileMeta{}, os.ErrNotExist
		}
		return lstat(p)
	}
	if code, out := check(); code != exitOK || out != "" {
		t.Errorf("no marker: exit %d, %q", code, out)
	}
}

func TestDowngradeNoteOfTheService(t *testing.T) {
	for platform, want := range map[string]string{
		service.PlatformSystemd: downgradeNoteSystemd,
		service.PlatformLaunchd: downgradeNote,
	} {
		tls, port := filepath.Join(t.TempDir(), "tls"), noServerPort(t)
		orig := approvalsRootWitness
		t.Cleanup(func() { approvalsRootWitness = orig })
		approvalsRootWitness = filepath.Join(t.TempDir(), "approvals.json")
		var out, errOut bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"approvals", "rules", "apply", "-"},
			Getenv: func(k string) string { return map[string]string{"WEISTACK_TLS_DIR": tls, "WEISTACK_PORT": port}[k] },
			Stdout: &out, Stderr: &errOut, stdin: strings.NewReader(testApprovalRules),
			service: &serviceRuntime{marker: service.Marker{Platform: platform}},
		})
		if code != exitOK || !strings.Contains(out.String(), want) {
			t.Errorf("%s: exit %d, %q, %q; want %q", platform, code, &out, &errOut, want)
		}
	}
}

func TestStopAndStartNameEverySocket(t *testing.T) {
	h := newServiceTestHarness(t, 8780, true)
	if err := stopService(t.Context(), h.sys, h.marker); err != nil {
		t.Fatal(err)
	}
	if err := startService(t.Context(), h.sys, h.marker, nil); err != nil {
		t.Fatal(err)
	}
	sockets := []string{"weistack.socket", "weistack-lan.socket", "weistack-approvals.socket"}
	want := [][]string{
		append([]string{"/usr/bin/systemctl", "stop", "weistack.service"}, sockets...),
		{"/usr/bin/systemctl", "start", sockets[2]},
		{"/usr/bin/systemctl", "start", sockets[0], sockets[1], "weistack.service"},
	}
	if !slices.EqualFunc(h.cmds, want, slices.Equal[[]string]) {
		t.Errorf("ran %v, want %v", h.cmds, want)
	}
}

// Without the port of the approval page the service still starts.
func TestStartWithoutTheApprovalPage(t *testing.T) {
	h := newServiceTestHarness(t, 8780, true)
	run := h.sys.RunCmd
	h.sys.RunCmd = func(ctx context.Context, p string, args, env []string) ([]byte, []byte, error) {
		if slices.Contains(args, service.LinuxApprovalsSocket) {
			return nil, []byte("Address already in use"), errors.New("exit status 1")
		}
		return run(ctx, p, args, env)
	}
	var warned bytes.Buffer
	if err := startService(t.Context(), h.sys, h.marker, &warned); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(warned.String(), "approval page is not open") || len(h.cmds) != 1 || !slices.Contains(h.cmds[0], "weistack.service") {
		t.Errorf("says %q, ran %v", &warned, h.cmds)
	}
}
