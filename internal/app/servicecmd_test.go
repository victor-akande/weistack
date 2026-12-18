package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/service"
)

func TestServiceErrorMapping(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		err      error
		wantCode int
		wantKind string
		wantHint string
	}{
		{
			name:     "usage",
			err:      &service.Error{Kind: service.KindUsage, Hint: "drop -host", Err: errors.New("bad flag")},
			wantCode: exitUsage,
			wantKind: "usage",
			wantHint: "drop -host",
		},
		{
			name:     "unreachable",
			err:      &service.Error{Kind: service.KindUnreachable, Err: errors.New("dial failed")},
			wantCode: exitUnreachable,
			wantKind: "unreachable",
		},
		{
			name:     "data",
			err:      &service.Error{Kind: service.KindData, Hint: "run it as root: sudo /usr/local/bin/weistack service install", Err: errors.New("not root")},
			wantCode: exitData,
			wantKind: "data",
			wantHint: "run it as root: sudo /usr/local/bin/weistack service install",
		},
		{
			name:     "internal",
			err:      &service.Error{Kind: service.KindInternal, Err: errors.New("boom")},
			wantCode: exitInternal,
			wantKind: "internal",
		},
		{
			name:     "non-service-error",
			err:      errors.New("plain error"),
			wantCode: exitInternal,
			wantKind: "internal",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mapped := serviceError(tc.err)
			if got := ExitCode(mapped); got != tc.wantCode {
				t.Errorf("ExitCode() = %d, want %d", got, tc.wantCode)
			}
			var ee *exitError
			if !errors.As(mapped, &ee) {
				t.Fatalf("mapped error is %T, want *exitError", mapped)
			}
			if ee.kind != tc.wantKind {
				t.Errorf("kind = %q, want %q", ee.kind, tc.wantKind)
			}
			if ee.hint != tc.wantHint {
				t.Errorf("hint = %q, want %q", ee.hint, tc.wantHint)
			}
		})
	}
	if serviceError(nil) != nil {
		t.Error("serviceError(nil) != nil")
	}
}

func TestServiceCommandUsageAndFlags(t *testing.T) {
	t.Run("missing-subcommand", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"service"},
			Stdout: &stdout,
			Stderr: &stderr,
		})
		if code != exitUsage {
			t.Errorf("code = %d, want %d (stderr=%q)", code, exitUsage, stderr.String())
		}
	})

	t.Run("unknown-subcommand", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"service", "restart"},
			Stdout: &stdout,
			Stderr: &stderr,
		})
		if code != exitUsage {
			t.Errorf("code = %d, want %d", code, exitUsage)
		}
	})

	t.Run("help", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"service", "-h"},
			Stdout: &stdout,
			Stderr: &stderr,
		})
		if code != exitOK {
			t.Errorf("code = %d, want %d", code, exitOK)
		}
		lines := strings.Split(strings.TrimRight(stderr.String(), "\n"), "\n")
		if len(lines) < 3 {
			t.Fatalf("expected multi-line help output, got %q", stderr.String())
		}
		if !strings.Contains(lines[0], "root") || !strings.Contains(lines[0], "sudo weistack service install") {
			t.Errorf("first line should state root requirement and sudo command, got %q", lines[0])
		}
		summary := lines[1] + "\n" + lines[2]
		if !strings.Contains(summary, "service user") || !strings.Contains(summary, "/etc/weistack/service.json") {
			t.Errorf("expected two-line summary of system changes, got %q", summary)
		}
		if !strings.Contains(stderr.String(), "weistack service install") {
			t.Errorf("help missing install line: %q", stderr.String())
		}
	})

	t.Run("install-help", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"service", "install", "-h"},
			Stdout: &stdout,
			Stderr: &stderr,
		})
		if code != exitOK {
			t.Errorf("code = %d, want %d", code, exitOK)
		}
		lines := strings.Split(strings.TrimRight(stderr.String(), "\n"), "\n")
		if len(lines) < 3 {
			t.Fatalf("expected multi-line help output, got %q", stderr.String())
		}
		if !strings.Contains(lines[0], "root") || !strings.Contains(lines[0], "sudo weistack service install") {
			t.Errorf("first line should state root requirement and sudo command, got %q", lines[0])
		}
		summary := lines[1] + "\n" + lines[2]
		if !strings.Contains(summary, "service user") || !strings.Contains(summary, "/etc/weistack/service.json") {
			t.Errorf("expected two-line summary of system changes, got %q", summary)
		}
		if !strings.Contains(stderr.String(), "-print") {
			t.Errorf("install help missing -print flag: %q", stderr.String())
		}
	})

	t.Run("install-positional-without-double-dash", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"service", "install", "extra"},
			Stdout: &stdout,
			Stderr: &stderr,
		})
		if code != exitUsage {
			t.Errorf("code = %d, want %d (stderr=%q)", code, exitUsage, stderr.String())
		}
	})

	t.Run("install-invalid-output-format", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"service", "install", "-output", "yaml"},
			Stdout: &stdout,
			Stderr: &stderr,
		})
		if code != exitUsage {
			t.Errorf("code = %d, want %d", code, exitUsage)
		}
	})

	t.Run("install-refused-server-flag-json-envelope", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"service", "install", "-print", "-output", "json", "--", "-host=0.0.0.0"},
			Stdout: &stdout,
			Stderr: &stderr,
		})
		if code != exitUsage {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitUsage, stderr.String())
		}
		var envResp jsonErrorEnvelope
		if err := json.Unmarshal(stderr.Bytes(), &envResp); err != nil {
			t.Fatalf("invalid JSON error on stderr: %v (raw=%q)", err, stderr.String())
		}
		if envResp.Error.Kind != "usage" || envResp.Error.ExitCode != exitUsage {
			t.Errorf("unexpected error envelope: %+v", envResp)
		}
		if !strings.Contains(envResp.Error.Message, "-host cannot be used with the service") {
			t.Errorf("unexpected message: %q", envResp.Error.Message)
		}
	})
}

func TestServiceInstallAndUninstallPrintJSON(t *testing.T) {
	orig := newServiceSystem
	t.Cleanup(func() { newServiceSystem = orig })

	marker := service.Marker{
		Format:       service.MarkerFormat,
		Version:      "0.7.0",
		Platform:     service.PlatformSystemd,
		User:         service.LinuxUser,
		UID:          998,
		GID:          998,
		StateDir:     service.LinuxStateDir,
		Binary:       "/usr/local/bin/weistack",
		BinarySHA256: strings.Repeat("a", 64),
		Files:        []string{service.LinuxUnitPath, service.LinuxSocketPath},
		Port:         8780,
		LAN:          false,
		IPv6Loopback: true,
		Region:       "ap-southeast-1",
		ProxyDomains: []string{"myhuaweicloud.com"},
		ProxyBypass:  []string{},
		ServerFlags:  []string{},
		Installed:    time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC),
		Updated:      time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC),
	}
	markerBytes, err := marker.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	makeFakeSys := func(withMarker bool) *service.System {
		return &service.System{
			GOOS:    "linux",
			RootUID: 0,
			EUID:    func() int { return 1000 },
			Getenv:  func(string) string { return "" },
			Executable: func() (string, error) {
				return "/usr/local/bin/weistack", nil
			},
			Lstat: func(p string) (service.FileMeta, error) {
				switch p {
				case "/", "/etc", "/etc/weistack", "/usr", "/usr/bin", "/usr/sbin", "/usr/local", "/usr/local/bin", "/run", "/run/systemd", "/run/systemd/system":
					return service.FileMeta{Mode: fs.ModeDir | 0o755, UID: 0}, nil
				case "/usr/bin/systemctl", "/usr/sbin/useradd", "/usr/sbin/userdel", "/usr/local/bin/weistack":
					return service.FileMeta{Mode: 0o755, UID: 0}, nil
				case service.MarkerPath:
					if withMarker {
						return service.FileMeta{Mode: 0o644, UID: 0}, nil
					}
					return service.FileMeta{}, os.ErrNotExist
				default:
					return service.FileMeta{}, os.ErrNotExist
				}
			},
			Stat: func(p string) (service.FileMeta, error) {
				if p == "/run/systemd/system" {
					return service.FileMeta{Mode: fs.ModeDir | 0o755, UID: 0}, nil
				}
				return service.FileMeta{}, os.ErrNotExist
			},
			EvalSymlinks: func(p string) (string, error) { return p, nil },
			ReadFile: func(p string) ([]byte, error) {
				switch p {
				case service.MarkerPath:
					if withMarker {
						return markerBytes, nil
					}
					return nil, os.ErrNotExist
				case "/usr/local/bin/weistack":
					return []byte("fake-bin"), nil
				case "/etc/passwd":
					return []byte("root:x:0:0:root:/root:/bin/bash\n"), nil
				case "/etc/group":
					return []byte("root:x:0:\n"), nil
				default:
					return nil, os.ErrNotExist
				}
			},
			RunCmd: func(_ context.Context, p string, args, _ []string) ([]byte, []byte, error) {
				if p == "/usr/bin/systemctl" && len(args) == 1 && args[0] == "--version" {
					return []byte("systemd 255 (255.4)\n"), nil, nil
				}
				return nil, nil, nil
			},
			HasIPv6Loopback: func() bool { return true },
			Now:             func() time.Time { return time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC) },
			VerifyBinary:    func(_ string, _ service.FileMeta) error { return nil },
		}
	}

	t.Run("uninstall-missing-marker-exit-data", func(t *testing.T) {
		newServiceSystem = func() *service.System { return makeFakeSys(false) }
		var stdout, stderr bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"service", "uninstall"},
			Stdout: &stdout,
			Stderr: &stderr,
		})
		if code != exitData {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitData, stderr.String())
		}
		if !strings.Contains(stderr.String(), "no WeiStack service is installed") {
			t.Errorf("unexpected stderr: %q", stderr.String())
		}
	})

	t.Run("uninstall-print-json", func(t *testing.T) {
		newServiceSystem = func() *service.System { return makeFakeSys(true) }
		var stdout, stderr bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"service", "uninstall", "-print", "-output", "json"},
			Stdout: &stdout,
			Stderr: &stderr,
		})
		if code != exitOK {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitOK, stderr.String())
		}
		var plan service.PrintPlan
		if err := json.Unmarshal(stdout.Bytes(), &plan); err != nil {
			t.Fatalf("invalid PrintPlan JSON: %v (stdout=%q)", err, stdout.String())
		}
		if len(plan.Files) != 0 {
			t.Errorf("expected empty files, got %d", len(plan.Files))
		}
		if len(plan.Remove) != 2 {
			t.Errorf("expected 2 remove entries, got %v", plan.Remove)
		}
	})

	t.Run("install-print-json", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("linux install test")
		}
		newServiceSystem = func() *service.System { return makeFakeSys(false) }
		var stdout, stderr bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"service", "install", "-print", "-output", "json", "--", "-lan"},
			Stdout: &stdout,
			Stderr: &stderr,
		})
		if code != exitOK {
			t.Fatalf("code = %d, want %d (stderr=%q)", code, exitOK, stderr.String())
		}
		var plan service.PrintPlan
		if err := json.Unmarshal(stdout.Bytes(), &plan); err != nil {
			t.Fatalf("invalid PrintPlan JSON: %v (stdout=%q)", err, stdout.String())
		}
		if len(plan.Files) != 4 {
			t.Errorf("expected 4 planned files, got %d", len(plan.Files))
		}
	})
}
