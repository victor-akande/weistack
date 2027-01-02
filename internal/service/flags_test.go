package service

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/victor-akande/weistack/internal/core/config"
)

func TestEveryFlagIsClassified(t *testing.T) {
	t.Parallel()

	fixedSet := make(map[string]bool, len(Fixed))
	for _, f := range Fixed {
		if fixedSet[f.Name] {
			t.Errorf("flag %q appears twice in Fixed", f.Name)
		}
		fixedSet[f.Name] = true
		if fixedReasons[f.Name] == "" {
			t.Errorf("fixed flag %q has no refusal reason", f.Name)
		}
	}

	names := config.FlagNames()
	known := make(map[string]bool, len(names))
	for _, name := range names {
		known[name] = true
		var lists []string
		if fixedSet[name] {
			lists = append(lists, "Fixed")
		}
		if reason, ok := Allowed[name]; ok {
			lists = append(lists, "Allowed")
			if reason == "" {
				t.Errorf("allowed flag %q has empty reason", name)
			}
		}
		if reason, ok := Refused[name]; ok {
			lists = append(lists, "Refused")
			if reason == "" {
				t.Errorf("refused flag %q has empty reason", name)
			}
		}
		if len(lists) != 1 {
			t.Errorf("flag %q must be in exactly one list, found in %v", name, lists)
		}
	}

	for name := range fixedSet {
		if !known[name] {
			t.Errorf("Fixed contains unknown flag %q", name)
		}
	}
	for name := range Allowed {
		if !known[name] {
			t.Errorf("Allowed contains unknown flag %q", name)
		}
	}
	for name := range Refused {
		if !known[name] {
			t.Errorf("Refused contains unknown flag %q", name)
		}
	}
}

func TestFixedOrderAndServerArgs(t *testing.T) {
	t.Parallel()

	wantOrder := []string{"persist", "iam", "log-format", "data-dir", "tls-dir", "proxy-passthrough"}
	gotOrder := make([]string, len(Fixed))
	for i, f := range Fixed {
		gotOrder[i] = f.Name
	}
	if !slices.Equal(gotOrder, wantOrder) {
		t.Fatalf("Fixed order = %v, want %v", gotOrder, wantOrder)
	}

	linuxArgs := ServerArgs("/var/lib/weistack", []string{"-lan", "-port=9000"})
	wantLinux := []string{
		"-persist",
		"-iam=enforce",
		"-log-format=json",
		"-data-dir=/var/lib/weistack/data",
		"-tls-dir=/var/lib/weistack/tls",
		"-proxy-passthrough=none",
		"-lan",
		"-port=9000",
	}
	if !slices.Equal(linuxArgs, wantLinux) {
		t.Fatalf("ServerArgs(linux) = %v, want %v", linuxArgs, wantLinux)
	}

	macArgs := ServerArgs("/Library/Application Support/WeiStack", nil)
	wantMac := []string{
		"-persist",
		"-iam=enforce",
		"-log-format=json",
		"-data-dir=/Library/Application Support/WeiStack/data",
		"-tls-dir=/Library/Application Support/WeiStack/tls",
		"-proxy-passthrough=none",
	}
	if !slices.Equal(macArgs, wantMac) {
		t.Fatalf("ServerArgs(darwin) = %v, want %v", macArgs, wantMac)
	}
}

func TestParseServerFlagsRefusesFixedAndRefused(t *testing.T) {
	t.Parallel()

	sampleArg := func(name string) []string {
		if boolFlags[name] {
			return []string{"-" + name}
		}
		return []string{"-" + name, "value"}
	}

	for _, f := range Fixed {
		t.Run("fixed/"+f.Name, func(t *testing.T) {
			t.Parallel()
			_, _, err := ParseServerFlags(sampleArg(f.Name))
			wantMsg := fmt.Sprintf("-%s cannot be used with the service: %s", f.Name, fixedReasons[f.Name])
			assertUsageError(t, err, wantMsg)
		})
	}

	for name, reason := range Refused {
		t.Run("refused/"+name, func(t *testing.T) {
			t.Parallel()
			_, _, err := ParseServerFlags(sampleArg(name))
			wantMsg := fmt.Sprintf("-%s cannot be used with the service: %s", name, reason)
			assertUsageError(t, err, wantMsg)
		})
	}

	t.Run("first refused in order wins", func(t *testing.T) {
		t.Parallel()
		_, _, err := ParseServerFlags([]string{"-lan", "-output=json", "-host=0.0.0.0", "-persist"})
		wantMsg := fmt.Sprintf("-output cannot be used with the service: %s", Refused["output"])
		assertUsageError(t, err, wantMsg)
	})

	t.Run("fixed bool with =false is still refused", func(t *testing.T) {
		t.Parallel()
		_, _, err := ParseServerFlags([]string{"-persist=false"})
		wantMsg := fmt.Sprintf("-persist cannot be used with the service: %s", fixedReasons["persist"])
		assertUsageError(t, err, wantMsg)
	})
}

func TestParseServerFlagsZeroPortsRefused(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "port zero space",
			args: []string{"-port", "0"},
			want: "-port cannot be used with the service: a service needs a fixed port",
		},
		{
			name: "port zero equals",
			args: []string{"--port=0"},
			want: "-port cannot be used with the service: a service needs a fixed port",
		},
		{
			name: "approvals-port zero",
			args: []string{"-approvals-port=0"},
			want: "-approvals-port cannot be 0 with the service: a service needs a fixed port",
		},
		{
			name: "approvals-port is the port",
			args: []string{"-port=8782"},
			want: "port 8782 is also the port of the approval page: give the page another one with -approvals-port",
		},
		{
			name: "approvals-port is the lan-port",
			args: []string{"-lan", "-approvals-port=8781"},
			want: "port 8781 is also the port of the approval page: give the page another one with -approvals-port",
		},
		{
			name: "lan-port zero alone",
			args: []string{"-lan-port", "0"},
			want: "-lan-port cannot be used with the service: a service needs a fixed port",
		},
		{
			name: "lan-port zero with lan",
			args: []string{"-lan", "-lan-port=0"},
			want: "-lan-port cannot be used with the service: a service needs a fixed port",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, err := ParseServerFlags(tc.args)
			assertUsageError(t, err, tc.want)
		})
	}
}

func TestParseServerFlagsNormalization(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		args     []string
		wantNorm []string
		checkCfg func(t *testing.T, cfg config.Config)
	}{
		{
			name:     "empty",
			args:     nil,
			wantNorm: nil,
			checkCfg: func(t *testing.T, cfg config.Config) {
				if cfg.Port != config.DefaultPort {
					t.Errorf("Port = %d, want %d", cfg.Port, config.DefaultPort)
				}
				if cfg.LAN {
					t.Errorf("LAN = true, want false")
				}
			},
		},
		{
			name:     "sorted and normalized syntax",
			args:     []string{"--region", "eu-west-1", "-port", "9000", "-lan-names=build.example.lan", "-lan"},
			wantNorm: []string{"-lan", "-lan-names=build.example.lan", "-port=9000", "-region=eu-west-1"},
			checkCfg: func(t *testing.T, cfg config.Config) {
				if cfg.Region != "eu-west-1" || cfg.Port != 9000 || !cfg.LAN {
					t.Errorf("unexpected cfg: region=%q port=%d lan=%v", cfg.Region, cfg.Port, cfg.LAN)
				}
			},
		},
		{
			name:     "duplicate flags keep last value",
			args:     []string{"-port", "9000", "-region=ap-southeast-1", "-port=9001", "--region", "eu-west-1"},
			wantNorm: []string{"-port=9001", "-region=eu-west-1"},
			checkCfg: func(t *testing.T, cfg config.Config) {
				if cfg.Port != 9001 || cfg.Region != "eu-west-1" {
					t.Errorf("Port=%d Region=%q", cfg.Port, cfg.Region)
				}
			},
		},
		{
			name:     "bool true variants",
			args:     []string{"-lan=true", "-metrics=1", "-audit-sync"},
			wantNorm: []string{"-audit-sync", "-lan", "-metrics"},
			checkCfg: func(t *testing.T, cfg config.Config) {
				if !cfg.LAN || !cfg.Metrics || !cfg.AuditSync {
					t.Errorf("expected all booleans true: lan=%v metrics=%v auditSync=%v", cfg.LAN, cfg.Metrics, cfg.AuditSync)
				}
			},
		},
		{
			name:     "bool false omitted and overrides prior true",
			args:     []string{"-lan", "-metrics=false", "-lan=false", "-audit-sync=false", "-audit-sync"},
			wantNorm: []string{"-audit-sync"},
			checkCfg: func(t *testing.T, cfg config.Config) {
				if cfg.LAN || cfg.Metrics || !cfg.AuditSync {
					t.Errorf("unexpected booleans: lan=%v metrics=%v auditSync=%v", cfg.LAN, cfg.Metrics, cfg.AuditSync)
				}
			},
		},
		{
			name:     "empty value clears proxy bypass",
			args:     []string{"-proxy-bypass="},
			wantNorm: []string{"-proxy-bypass="},
			checkCfg: func(t *testing.T, cfg config.Config) {
				if len(cfg.ProxyBypass) != 0 {
					t.Errorf("ProxyBypass = %v, want empty", cfg.ProxyBypass)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, norm, err := ParseServerFlags(tc.args)
			if err != nil {
				t.Fatalf("ParseServerFlags(%v) unexpected error: %v", tc.args, err)
			}
			if !slices.Equal(norm, tc.wantNorm) {
				t.Fatalf("normalized = %v, want %v", norm, tc.wantNorm)
			}
			if tc.checkCfg != nil {
				tc.checkCfg(t, cfg)
			}
		})
	}
}

func TestParseServerFlagsUsageErrors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		args []string
	}{
		{name: "unknown flag", args: []string{"-not-a-flag"}},
		{name: "positional arg", args: []string{"extra"}},
		{name: "positional after flag", args: []string{"-lan", "extra"}},
		{name: "positional after double dash", args: []string{"--", "-lan"}},
		{name: "invalid bool", args: []string{"-lan=maybe"}},
		{name: "invalid int", args: []string{"-port=abc"}},
		{name: "out of range port", args: []string{"-port=70000"}},
		{name: "same port and lan-port", args: []string{"-lan", "-port=8780", "-lan-port=8780"}},
		{name: "invalid region", args: []string{"-region=INVALID"}},
		{name: "whitespace in value", args: []string{"-services", "ecs, vpc"}},
		{name: "forbidden char in overridden value", args: []string{"-region", "ap southeast", "-region", "ap-southeast-1"}},
		{name: "dollar in value", args: []string{"-lan-names", "$HOST"}},
		{name: "percent in value", args: []string{"-lan-names", "%n.local"}},
		{name: "semicolon in value", args: []string{"-lan-names", "a;b"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, err := ParseServerFlags(tc.args)
			var se *Error
			if !errors.As(err, &se) {
				t.Fatalf("ParseServerFlags(%v) err = %v, want *Error", tc.args, err)
			}
			if se.Kind != KindUsage {
				t.Fatalf("ParseServerFlags(%v) Kind = %v, want KindUsage", tc.args, se.Kind)
			}
		})
	}
}

func TestCheckWord(t *testing.T) {
	t.Parallel()

	valid := []string{
		"",
		"ap-southeast-1",
		"build.example.lan",
		"192.168.1.0/24",
		"vpc.vpc=500,elb.loadbalancer=-1",
		"{region}-hwcloudcli.obs.{region}.myhuaweicloud.com",
		"20/5m",
		"/usr/local/bin/weistack",
	}
	for _, s := range valid {
		if err := CheckWord(s); err != nil {
			t.Errorf("CheckWord(%q) = %v, want nil", s, err)
		}
	}

	invalid := []struct {
		name string
		val  string
	}{
		{name: "space", val: "a b"},
		{name: "tab", val: "a\tb"},
		{name: "newline", val: "a\nb"},
		{name: "carriage return", val: "a\rb"},
		{name: "nbsp", val: "a\u00a0b"},
		{name: "nul", val: "a\x00b"},
		{name: "esc", val: "a\x1bb"},
		{name: "del", val: "a\x7fb"},
		{name: "c1 control", val: "a\u0085b"},
		{name: "double quote", val: `a"b`},
		{name: "single quote", val: "a'b"},
		{name: "backslash", val: `a\b`},
		{name: "dollar", val: "a$b"},
		{name: "percent", val: "a%b"},
		{name: "semicolon", val: "a;b"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := CheckWord(tc.val)
			var se *Error
			if !errors.As(err, &se) {
				t.Fatalf("CheckWord(%q) err = %v, want *Error", tc.val, err)
			}
			if se.Kind != KindUsage {
				t.Fatalf("CheckWord(%q) Kind = %v, want KindUsage", tc.val, se.Kind)
			}
		})
	}
}

func TestParseServerFlagsIgnoresEnv(t *testing.T) {
	t.Setenv("WEISTACK_PORT", "9999")
	t.Setenv("WEISTACK_LAN", "1")
	t.Setenv("WEISTACK_LAN_PORT", "9998")
	t.Setenv("WEISTACK_HOST", "0.0.0.0")
	t.Setenv("WEISTACK_REGION", "cn-north-4")
	t.Setenv("WEISTACK_PERSIST", "true")

	cfg, norm, err := ParseServerFlags(nil)
	if err != nil {
		t.Fatalf("ParseServerFlags(nil) unexpected error: %v", err)
	}
	if len(norm) != 0 {
		t.Fatalf("normalized = %v, want empty", norm)
	}
	if cfg.Port != config.DefaultPort {
		t.Errorf("Port = %d, want %d", cfg.Port, config.DefaultPort)
	}
	if cfg.LAN {
		t.Errorf("LAN = true, want false")
	}
	if cfg.LANPort != config.DefaultLANPort {
		t.Errorf("LANPort = %d, want %d", cfg.LANPort, config.DefaultLANPort)
	}
	if cfg.Host != config.DefaultHost {
		t.Errorf("Host = %q, want %q", cfg.Host, config.DefaultHost)
	}
	if cfg.Region != config.DefaultRegion {
		t.Errorf("Region = %q, want %q", cfg.Region, config.DefaultRegion)
	}
	if cfg.Persist {
		t.Errorf("Persist = true, want false")
	}
}

func assertUsageError(t *testing.T, err error, wantMsg string) {
	t.Helper()
	var se *Error
	if !errors.As(err, &se) {
		t.Fatalf("err = %v, want *Error", err)
	}
	if se.Kind != KindUsage {
		t.Fatalf("Kind = %v, want KindUsage", se.Kind)
	}
	if se.Error() != wantMsg {
		t.Fatalf("Error() = %q, want %q", se.Error(), wantMsg)
	}
}

// Without approvals there is no page, so its port is free for others.
func TestParseServerFlagsWithoutThePage(t *testing.T) {
	if _, _, err := ParseServerFlags([]string{"-approvals=deny", "-port=8782"}); err != nil {
		t.Error(err)
	}
}
