package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/quota"
)

func env(kv map[string]string) func(string) string {
	return func(k string) string { return kv[k] }
}

func TestLoadDefaults(t *testing.T) {
	t.Parallel()

	got, err := Load(nil, env(nil), io.Discard)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := Config{
		Host:                       "127.0.0.1",
		Port:                       8780,
		LANPort:                    8781,
		ApprovalsPort:              8782,
		LANClients:                 DefaultLANClients,
		Region:                     "ap-southeast-1",
		ProxyDomains:               []string{"myhuaweicloud.com"},
		ProxyBypass:                DefaultProxyBypass,
		ProxyPassthrough:           "loopback",
		IAM:                        IAMAccept,
		ECSMaxServers:              DefaultECSMaxServers,
		ECSMaxVCPUs:                DefaultECSMaxVCPUs,
		EIPMaxPerProject:           DefaultEIPMaxPerProject,
		RDSMaxInstances:            DefaultRDSMaxInstances,
		LifecycleDelay:             2 * time.Second,
		LogLevel:                   slog.LevelInfo,
		LogFormat:                  "auto",
		Output:                     "text",
		MaxBodyBytes:               10 << 20,
		MaxDataBytes:               20 << 30,
		AuditRetention:             DefaultAuditRetention,
		AgentTrip:                  DefaultAgentTrip,
		AgentTripWindow:            DefaultAgentTripWindow,
		AgentRate:                  DefaultAgentRate,
		Approvals:                  ApprovalsAuto,
		ConfigInterval:             DefaultConfigInterval,
		ConfigSnapshotInterval:     DefaultConfigSnapshotInterval,
		ConfigNotificationInterval: DefaultConfigNotificationInterval,
		ConfigRetentionMax:         0,
		ShutdownTimeout:            10 * time.Second,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("defaults mismatch\n got: %+v\nwant: %+v", got, want)
	}
}

func TestLoadPrecedence(t *testing.T) {
	t.Parallel()

	vars := map[string]string{
		"WEISTACK_PORT":            "9000",
		"WEISTACK_REGION":          "af-south-1",
		"WEISTACK_HOST":            "0.0.0.0",
		"WEISTACK_IN_CONTAINER":    "1",
		"WEISTACK_PROJECT_ID":      "0123456789abcdef0123456789abcdef",
		"WEISTACK_PERSIST":         "1",
		"WEISTACK_DATA_DIR":        "/var/lib/weistack",
		"WEISTACK_SEED_DIR":        "/etc/weistack/seed",
		"WEISTACK_LIFECYCLE_DELAY": "0",
		"WEISTACK_LOG_LEVEL":       "debug",
		"WEISTACK_LOG_FORMAT":      "TEXT",
		"WEISTACK_SERVICES":        "vpc, ECS,,vpc",
		"WEISTACK_METRICS":         "true",
	}

	// Flags beat the environment; unset flags fall back to it.
	got, err := Load([]string{"-port", "9100", "-region=cn-north-4"}, env(vars), io.Discard)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if got.Port != 9100 {
		t.Errorf("Port = %d, want flag value 9100", got.Port)
	}
	if got.Region != "cn-north-4" {
		t.Errorf("Region = %q, want flag value cn-north-4", got.Region)
	}
	if got.Host != "0.0.0.0" {
		t.Errorf("Host = %q, want env value", got.Host)
	}
	if got.ProjectID != "0123456789abcdef0123456789abcdef" {
		t.Errorf("ProjectID = %q", got.ProjectID)
	}
	if !got.Persist || !got.Metrics {
		t.Errorf("Persist = %v, Metrics = %v, want both true", got.Persist, got.Metrics)
	}
	if got.DataDir != "/var/lib/weistack" {
		t.Errorf("DataDir = %q", got.DataDir)
	}
	if got.LifecycleDelay != 0 {
		t.Errorf("LifecycleDelay = %s, want 0", got.LifecycleDelay)
	}
	if got.SeedDir != "/etc/weistack/seed" {
		t.Errorf("SeedDir = %q", got.SeedDir)
	}
	if got.LogLevel != slog.LevelDebug {
		t.Errorf("LogLevel = %s, want debug", got.LogLevel)
	}
	if got.LogFormat != "text" {
		t.Errorf("LogFormat = %q, want text", got.LogFormat)
	}
	if want := []string{"vpc", "ecs"}; !reflect.DeepEqual(got.Services, want) {
		t.Errorf("Services = %v, want %v", got.Services, want)
	}
}

func TestLoadDurationForms(t *testing.T) {
	t.Parallel()

	tests := map[string]time.Duration{
		"0":     0,
		"3":     3 * time.Second,
		"0.5":   500 * time.Millisecond,
		"250ms": 250 * time.Millisecond,
		"1m":    time.Minute,
	}
	for in, want := range tests {
		got, err := Load(nil, env(map[string]string{"WEISTACK_LIFECYCLE_DELAY": in}), io.Discard)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if got.LifecycleDelay != want {
			t.Errorf("%q: LifecycleDelay = %s, want %s", in, got.LifecycleDelay, want)
		}
	}
}

func TestLoadErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		args    []string
		env     map[string]string
		wantSub string
	}{
		{"bad env int", nil, map[string]string{"WEISTACK_PORT": "eighty"}, "WEISTACK_PORT"},
		{"bad env int64", nil, map[string]string{"WEISTACK_MAX_BODY_BYTES": "big"}, "WEISTACK_MAX_BODY_BYTES"},
		{"bad env bool", nil, map[string]string{"WEISTACK_PERSIST": "maybe"}, "WEISTACK_PERSIST"},
		{"bad env duration", nil, map[string]string{"WEISTACK_LIFECYCLE_DELAY": "soon"}, "WEISTACK_LIFECYCLE_DELAY"},
		{"port out of range", []string{"-port", "70000"}, nil, "out of range"},
		{"bad region", []string{"-region", "Mars"}, nil, "region"},
		{"bad project id", []string{"-project-id", "abc"}, nil, "32 lowercase hex"},
		{"persist without a data dir", []string{"-persist", "-data-dir", ""}, nil, "data directory"},
		{"negative delay", []string{"-lifecycle-delay", "-1s"}, nil, "negative"},
		{"zero server quota", []string{"-ecs-max-servers", "0"}, nil, "ECS quotas"},
		{"zero eip quota", []string{"-eip-max-per-project", "0"}, nil, "EIP quota"},
		{"unknown quota", []string{"-quotas", "vpc.typo=1"}, nil, "unknown quota"},
		{"quota with its own flag", nil, map[string]string{"WEISTACK_QUOTAS": "ecs.instances=5"}, "-ecs-max-servers"},
		{"zero rds quota", []string{"-rds-max-instances", "0"}, nil, "RDS instance quota"},
		{"zero vcpu quota", nil, map[string]string{"WEISTACK_ECS_MAX_VCPUS": "0"}, "ECS quotas"},
		{"bad log level", []string{"-log-level", "loud"}, nil, "log level"},
		{"bad log format", []string{"-log-format", "xml"}, nil, "log format"},
		{"bad output format", []string{"-output", "yaml"}, nil, "output format"},
		{"bad env output format", nil, map[string]string{"WEISTACK_OUTPUT": "xml"}, "output format"},
		{"bad service name", []string{"-services", "vpc,e c s"}, nil, "service name"},
		{"zero body limit", []string{"-max-body-bytes", "0"}, nil, "max body bytes"},
		{"audit retention below the minimum", []string{"-audit-retention", (MinAuditRetention - time.Hour).String()}, nil, "audit retention"},
		{"audit retention in days", []string{"-audit-retention", "30d"}, nil, "audit-retention"},
		{"bad env audit retention", nil, map[string]string{"WEISTACK_AUDIT_RETENTION": "30d"}, "WEISTACK_AUDIT_RETENTION"},
		{"bad env audit sync", nil, map[string]string{"WEISTACK_AUDIT_SYNC": "maybe"}, "WEISTACK_AUDIT_SYNC"},
		{"zero shutdown timeout", []string{"-shutdown-timeout", "0s"}, nil, "shutdown timeout"},
		{"zero config interval", []string{"-config-interval", "0s"}, nil, "config interval"},
		{"negative config interval", []string{"-config-interval", "-1m"}, nil, "config interval"},
		{"bad env config interval", nil, map[string]string{"WEISTACK_CONFIG_INTERVAL": "soon"}, "WEISTACK_CONFIG_INTERVAL"},
		{"negative config retention max", []string{"-config-retention-max", "-1"}, nil, "config retention max"},
		{"bad env config retention max", nil, map[string]string{"WEISTACK_CONFIG_RETENTION_MAX": "many"}, "WEISTACK_CONFIG_RETENTION_MAX"},
		{"bad service port", []string{"-service-ports", "obs"}, nil, "want service=port"},
		{"service port not a number", []string{"-service-ports", "obs=x"}, nil, "want service=port"},
		{"service port twice", []string{"-service-ports", "obs=9000,obs=9001"}, nil, "more than one port"},
		{"service port out of range", []string{"-service-ports", "obs=70000"}, nil, "out of range"},
		{"service port clash", []string{"-service-ports", "obs=9000,ecs=9000"}, nil, "already used"},
		{"service port on the main port", []string{"-service-ports", "obs=8780"}, nil, "already used"},
		{"service port bad name", []string{"-service-ports", "O B S=9000"}, nil, "not valid"},
		{"bad passthrough", []string{"-proxy-passthrough", "some"}, nil, "proxy passthrough"},
		{"bad iam mode", []string{"-iam", "strict"}, nil, "iam mode"},
		{"bad proxy domain", []string{"-proxy-domains", "not a domain"}, nil, "not a domain name"},
		{"positional argument", []string{"serve"}, nil, "unexpected argument"},
		{"unknown flag", []string{"-nope"}, nil, "not defined"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := Load(tt.args, env(tt.env), io.Discard)
			if err == nil {
				t.Fatal("Load succeeded, want error")
			}
			if !strings.Contains(err.Error(), tt.wantSub) {
				t.Fatalf("error %q does not mention %q", err, tt.wantSub)
			}
		})
	}
}

func TestLoadHelp(t *testing.T) {
	t.Parallel()

	var usage strings.Builder
	_, err := Load([]string{"-h"}, env(nil), &usage)
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("err = %v, want flag.ErrHelp", err)
	}
	if !strings.Contains(usage.String(), "-lifecycle-delay") {
		t.Fatalf("usage does not list flags:\n%s", usage.String())
	}
}

func TestAgentTripFlag(t *testing.T) {
	t.Parallel()
	count, window := DefaultAgentTrip+1, 2*DefaultAgentTripWindow
	value := fmt.Sprintf("%d/%s", count, window)
	got, err := Load([]string{"-agent-trip", value}, env(nil), io.Discard)
	if err != nil || got.AgentTrip != count || got.AgentTripWindow != window {
		t.Fatalf("-agent-trip %s: %d/%s, %v", value, got.AgentTrip, got.AgentTripWindow, err)
	}
	got, err = Load(nil, env(map[string]string{"WEISTACK_AGENT_TRIP": "0"}), io.Discard)
	if err != nil || got.AgentTrip != 0 {
		t.Fatalf("WEISTACK_AGENT_TRIP=0: %d, %v", got.AgentTrip, err)
	}
	for _, bad := range []string{"20", "x/5m", "0/5m", "20/x", "20/-1m", "20/0s"} {
		if _, err := Load([]string{"-agent-trip", bad}, env(nil), io.Discard); err == nil {
			t.Errorf("-agent-trip %s: no error", bad)
		}
	}
}

func TestApprovalsFlag(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		args []string
		env  map[string]string
		want string
	}{
		"by default":                {nil, nil, ApprovalsAuto},
		"the flag":                  {[]string{"-approvals", "deny"}, nil, ApprovalsDeny},
		"the environment":           {nil, map[string]string{"WEISTACK_APPROVALS": "deny"}, ApprovalsDeny},
		"the flag over environment": {[]string{"-approvals=auto"}, map[string]string{"WEISTACK_APPROVALS": "deny"}, ApprovalsAuto},
	} {
		if got, err := Load(tt.args, env(tt.env), io.Discard); err != nil || got.Approvals != tt.want {
			t.Errorf("%s: %q, %v, want %q", name, got.Approvals, err, tt.want)
		}
	}
	for _, bad := range []string{"", "yes", "Deny"} {
		_, err := Load([]string{"-approvals", bad}, env(nil), io.Discard)
		if want := fmt.Sprintf("approvals %q must be auto or deny", bad); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("-approvals %q: %v, want %q", bad, err, want)
		}
	}
}

func TestAgentRateFlag(t *testing.T) {
	t.Parallel()
	rate := DefaultAgentRate + 1
	got, err := Load([]string{"-agent-rate", fmt.Sprint(rate)}, env(nil), io.Discard)
	if err != nil || got.AgentRate != rate {
		t.Fatalf("-agent-rate %d: %d, %v", rate, got.AgentRate, err)
	}
	got, err = Load(nil, env(map[string]string{"WEISTACK_AGENT_RATE": "0"}), io.Discard)
	if err != nil || got.AgentRate != 0 {
		t.Fatalf("WEISTACK_AGENT_RATE=0: %d, %v", got.AgentRate, err)
	}
	for _, bad := range []string{"-1", "x", "1.5"} {
		if _, err := Load([]string{"-agent-rate", bad}, env(nil), io.Discard); err == nil {
			t.Errorf("-agent-rate %s: no error", bad)
		}
	}
}

func TestConfigRecorderFlags(t *testing.T) {
	t.Parallel()

	got, err := Load(nil, env(map[string]string{
		"WEISTACK_CONFIG_INTERVAL":      "2m",
		"WEISTACK_CONFIG_RETENTION_MAX": "90",
	}), io.Discard)
	if err != nil {
		t.Fatalf("Load env: %v", err)
	}
	if got.ConfigInterval != 2*time.Minute || got.ConfigRetentionMax != 90 {
		t.Fatalf("from env: ConfigInterval=%s ConfigRetentionMax=%d, want 2m and 90", got.ConfigInterval, got.ConfigRetentionMax)
	}

	got, err = Load([]string{"-config-interval", "30s", "-config-retention-max", "30"}, env(map[string]string{
		"WEISTACK_CONFIG_INTERVAL":      "2m",
		"WEISTACK_CONFIG_RETENTION_MAX": "90",
	}), io.Discard)
	if err != nil {
		t.Fatalf("Load flags over env: %v", err)
	}
	if got.ConfigInterval != 30*time.Second || got.ConfigRetentionMax != 30 {
		t.Fatalf("flags over env: ConfigInterval=%s ConfigRetentionMax=%d, want 30s and 30", got.ConfigInterval, got.ConfigRetentionMax)
	}

	got, err = Load([]string{"-config-retention-max", "0"}, env(map[string]string{
		"WEISTACK_CONFIG_RETENTION_MAX": "90",
	}), io.Discard)
	if err != nil {
		t.Fatalf("Load 0 retention max: %v", err)
	}
	if got.ConfigRetentionMax != 0 {
		t.Fatalf("ConfigRetentionMax = %d, want 0 (no cap)", got.ConfigRetentionMax)
	}
}

func TestAuditFlags(t *testing.T) {
	t.Parallel()

	week := MinAuditRetention.String()
	got, err := Load(nil, env(map[string]string{"WEISTACK_AUDIT_SYNC": "true", "WEISTACK_AUDIT_RETENTION": week, "WEISTACK_AUDIT_ACCEPT_LOSS": "1"}), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !got.AuditAcceptLoss {
		t.Error("from the environment: AuditAcceptLoss = false")
	}
	if got, _ := Load([]string{"-audit-accept-loss"}, env(nil), io.Discard); !got.AuditAcceptLoss {
		t.Error("-audit-accept-loss: AuditAcceptLoss = false")
	}
	if !got.AuditSync || got.AuditRetention != MinAuditRetention {
		t.Fatalf("from the environment: AuditSync = %v, AuditRetention = %s", got.AuditSync, got.AuditRetention)
	}
	longer := 2 * DefaultAuditRetention
	got, err = Load([]string{"-audit-sync=false", "-audit-retention", longer.String()},
		env(map[string]string{"WEISTACK_AUDIT_SYNC": "true", "WEISTACK_AUDIT_RETENTION": week}), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if got.AuditSync || got.AuditRetention != longer {
		t.Fatalf("flags over the environment: AuditSync = %v, AuditRetention = %s", got.AuditSync, got.AuditRetention)
	}

	var usage strings.Builder
	if _, err := Load([]string{"-h"}, env(nil), &usage); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("-h: %v", err)
	}
	if !strings.Contains(usage.String(), "Go duration such as 720h") || !strings.Contains(usage.String(), "-audit-sync") {
		t.Fatalf("the usage does not explain the audit flags:\n%s", usage.String())
	}
}

func TestValidateReportsEveryProblem(t *testing.T) {
	t.Parallel()

	err := Config{Port: -1, Region: "x", LogFormat: "yaml", ECSMaxServers: 1, ECSMaxVCPUs: 1, EIPMaxPerProject: 1, RDSMaxInstances: 1, ProxyPassthrough: "none", Persist: true, AuditRetention: DefaultAuditRetention}.Validate()
	if err == nil {
		t.Fatal("Validate succeeded, want error")
	}
	for _, sub := range []string{"port", "region", "log format", "data directory"} {
		if !strings.Contains(err.Error(), sub) {
			t.Errorf("error does not mention %q: %v", sub, err)
		}
	}
}

func TestServicePorts(t *testing.T) {
	t.Parallel()
	got, err := Load([]string{"-service-ports", "obs=9000, ecs=9001"}, env(nil), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.ServicePorts, map[string]int{"obs": 9000, "ecs": 9001}) {
		t.Fatalf("ServicePorts = %v", got.ServicePorts)
	}
	got, err = Load(nil, env(map[string]string{"WEISTACK_SERVICE_PORTS": "obs=9100"}), io.Discard)
	if err != nil || got.ServicePorts["obs"] != 9100 {
		t.Fatalf("from the environment: %v, %v", got.ServicePorts, err)
	}
}

func TestServiceEnabled(t *testing.T) {
	t.Parallel()

	all := Config{}
	if !all.ServiceEnabled("vpc") {
		t.Error("empty list should enable every service")
	}
	some := Config{Services: []string{"vpc", "ecs"}}
	if !some.ServiceEnabled("ecs") || some.ServiceEnabled("rds") {
		t.Error("subset list not honoured")
	}
}

func TestDefaultDataDir(t *testing.T) {
	t.Parallel()
	if got := DefaultDataDir(env(map[string]string{"XDG_DATA_HOME": "/xdg", "HOME": "/home/u"})); got != filepath.Join("/xdg", "weistack") {
		t.Errorf("with XDG_DATA_HOME: %q", got)
	}
	home := DefaultDataDir(env(map[string]string{"HOME": "/home/u"}))
	want := map[string]string{
		"linux":   filepath.Join("/home/u", ".local", "share", "weistack"),
		"darwin":  filepath.Join("/home/u", "Library", "Application Support", "weistack"),
		"windows": "", // from LocalAppData, not HOME
	}[runtime.GOOS]
	if w, known := want, runtime.GOOS == "linux" || runtime.GOOS == "darwin" || runtime.GOOS == "windows"; known && home != w {
		t.Errorf("from HOME on %s: %q, want %q", runtime.GOOS, home, w)
	}
	if runtime.GOOS != "windows" {
		if got := DefaultDataDir(env(nil)); got != "" {
			t.Errorf("without HOME: %q, want empty", got)
		}
	}

	// It is the -data-dir default; the environment variable still wins.
	cfg, err := Load(nil, env(map[string]string{"XDG_DATA_HOME": "/xdg"}), io.Discard)
	if err != nil || cfg.DataDir != filepath.Join("/xdg", "weistack") {
		t.Errorf("Load default data dir = %q, %v", cfg.DataDir, err)
	}
	cfg, err = Load(nil, env(map[string]string{"XDG_DATA_HOME": "/xdg", "WEISTACK_DATA_DIR": "/data"}), io.Discard)
	if err != nil || cfg.DataDir != "/data" {
		t.Errorf("WEISTACK_DATA_DIR = %q, %v", cfg.DataDir, err)
	}
	// Without persistence no directory is needed.
	if _, err := Load([]string{"-data-dir", ""}, env(nil), io.Discard); err != nil {
		t.Errorf("an empty data dir without -persist: %v", err)
	}
}

func TestSMNAllow(t *testing.T) {
	t.Parallel()
	got, err := Load(nil, env(nil), io.Discard)
	if err != nil || len(got.SMNAllow) != 0 {
		t.Fatalf("default SMNAllow = %v, %v", got.SMNAllow, err)
	}
	got, err = Load([]string{"-smn-allow", "hooks.example.com, *.hooks.example.com, hooks.example.com"}, env(nil), io.Discard)
	if err != nil {
		t.Fatalf("flag: %v", err)
	}
	if !reflect.DeepEqual(got.SMNAllow, []string{"hooks.example.com", "*.hooks.example.com"}) {
		t.Fatalf("SMNAllow = %v", got.SMNAllow)
	}
	got, err = Load(nil, env(map[string]string{"WEISTACK_SMN_ALLOW": "{region}.hooks.example.com"}), io.Discard)
	if err != nil || !reflect.DeepEqual(got.SMNAllow, []string{"{region}.hooks.example.com"}) {
		t.Fatalf("env SMNAllow = %v, %v", got.SMNAllow, err)
	}
	if _, err := Load([]string{"-smn-allow", "bad..host"}, env(nil), io.Discard); err == nil || !strings.Contains(err.Error(), "smn allow") {
		t.Fatalf("bad pattern = %v, want smn allow error", err)
	}
}

func TestLogFormats(t *testing.T) {
	t.Parallel()
	for _, f := range []string{"json", "text", "pretty", "auto", "TEXT", "PRETTY"} {
		cfg, err := Load([]string{"-log-format", f}, env(nil), io.Discard)
		if err != nil {
			t.Errorf("-log-format %s: %v", f, err)
			continue
		}
		if cfg.LogFormat != strings.ToLower(f) {
			t.Errorf("-log-format %s: LogFormat = %q, want %q", f, cfg.LogFormat, strings.ToLower(f))
		}
	}
	var usage strings.Builder
	if _, err := Load([]string{"-h"}, env(nil), &usage); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("-h: %v", err)
	}
	if !strings.Contains(usage.String(), "pretty") {
		t.Fatalf("usage does not mention pretty log format:\n%s", usage.String())
	}
}

func TestOutputFormat(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
		env  map[string]string
		want string
	}{
		{"default", nil, nil, OutputText},
		{"env json", nil, map[string]string{"WEISTACK_OUTPUT": "json"}, OutputJSON},
		{"env uppercase", nil, map[string]string{"WEISTACK_OUTPUT": "JSON"}, OutputJSON},
		{"flag json", []string{"-output", "json"}, nil, OutputJSON},
		{"flag uppercase", []string{"-output", "JSON"}, nil, OutputJSON},
		{"flag text overrides env json", []string{"-output", "text"}, map[string]string{"WEISTACK_OUTPUT": "json"}, OutputText},
		{"flag json overrides env text", []string{"-output", "json"}, map[string]string{"WEISTACK_OUTPUT": "text"}, OutputJSON},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := Load(tt.args, env(tt.env), io.Discard)
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.Output != tt.want {
				t.Fatalf("Output = %q, want %q", cfg.Output, tt.want)
			}
		})
	}
}

func TestProxyBypass(t *testing.T) {
	t.Parallel()
	cfg, err := Load([]string{"-proxy-bypass", "tools.*.example.com, {region}-cli.obs.{region}.example.com"}, env(nil), io.Discard)
	if err != nil || len(cfg.ProxyBypass) != 2 || cfg.ProxyBypass[0] != "tools.*.example.com" {
		t.Fatalf("custom bypass = %v, %v", cfg.ProxyBypass, err)
	}
	if cfg, err := Load([]string{"-proxy-bypass", ""}, env(nil), io.Discard); err != nil || len(cfg.ProxyBypass) != 0 {
		t.Fatalf("an empty bypass turns it off: %v, %v", cfg.ProxyBypass, err)
	}
	if _, err := Load([]string{"-proxy-bypass", "ex*mple.com"}, env(nil), io.Discard); err == nil || !strings.Contains(err.Error(), "proxy bypass") {
		t.Fatalf("an invalid pattern: %v", err)
	}
}

func TestLoadQuotas(t *testing.T) {
	t.Parallel()
	vpcs, servers := 5, 7
	set := map[quota.Key]int{quota.VPCVPC: vpcs, quota.ELBLoadBalancer: quota.Unlimited}
	got, err := Load([]string{"-quotas", quota.Format(set), "-ecs-max-servers", strconv.Itoa(servers)}, env(nil), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	subnets, _, _ := quota.Default(quota.VPCSubnet)
	for k, want := range map[quota.Key]int{
		quota.VPCVPC: vpcs, quota.ELBLoadBalancer: quota.Unlimited, quota.ECSInstances: servers,
		quota.ECSCores: DefaultECSMaxVCPUs, quota.VPCSubnet: subnets,
	} {
		if v := got.Quotas.Get(k); v != want {
			t.Errorf("%s = %d, want %d", k, v, want)
		}
	}
}

func TestHostBeyondLoopback(t *testing.T) {
	t.Parallel()
	for _, host := range []string{"0.0.0.0", "::", "192.168.1.5"} {
		_, err := Load([]string{"-host", host}, env(nil), io.Discard)
		if err == nil || !strings.Contains(err.Error(), "-lan") {
			t.Errorf("-host %s outside a container: %v, want a refusal naming -lan", host, err)
		}
		if _, err := Load([]string{"-host", host}, env(map[string]string{"WEISTACK_IN_CONTAINER": "1"}), io.Discard); err != nil {
			t.Errorf("-host %s in a container: %v", host, err)
		}
	}
	for _, host := range []string{"127.0.0.1", "127.0.0.2", "::1", "localhost"} {
		if _, err := Load([]string{"-host", host}, env(nil), io.Discard); err != nil {
			t.Errorf("-host %s: %v", host, err)
		}
	}
}

func TestLANClients(t *testing.T) {
	t.Parallel()
	cfg, err := Load([]string{"-lan"}, env(nil), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]bool{
		"127.0.0.1": true, "192.168.1.20": true, "10.1.2.3": true, "172.20.0.1": true, "100.100.1.1": true,
		"::1": true, "fd00::1": true, "::ffff:192.168.1.20": true,
		"8.8.8.8": false, "172.32.0.1": false, "2001:db8::1": false,
	} {
		if got := cfg.LANClientAllowed(netip.MustParseAddr(addr)); got != want {
			t.Errorf("default LANClientAllowed(%s) = %v, want %v", addr, got, want)
		}
	}
	cfg, err = Load([]string{"-lan", "-lan-clients", "192.168.1.0/24, 10.0.0.7"}, env(nil), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]bool{"192.168.1.20": true, "192.168.2.1": false, "10.0.0.7": true, "10.0.0.8": false, "127.0.0.1": false} {
		if got := cfg.LANClientAllowed(netip.MustParseAddr(addr)); got != want {
			t.Errorf("LANClientAllowed(%s) = %v, want %v", addr, got, want)
		}
	}
	cfg, err = Load([]string{"-lan", "-lan-names", "NAS, nas.lan., 10.0.0.7, [fd00::1], 192.168.1.0/24"}, env(nil), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(cfg.LANNames, ","), "nas,nas.lan,10.0.0.7,fd00::1,192.168.1.0/24"; got != want {
		t.Errorf("LANNames = %s, want %s", got, want)
	}
	for _, args := range [][]string{
		{"-lan", "-lan-names", "nas_box"},
		{"-lan", "-lan-names", "-nas"},
		{"-lan", "-lan-names", "a..b"},
		{"-lan", "-lan-clients", "everyone"},
		{"-lan", "-lan-port", "8780"},
		{"-lan", "-lan-port", "70000"},
	} {
		if _, err := Load(args, env(nil), io.Discard); err == nil {
			t.Errorf("Load(%q) succeeded", args)
		}
	}
}

func TestLoadArgsAnyOrder(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		args []string
		rest []string
		port int
	}{
		{[]string{"GET", "services", "-port", "9000"}, []string{"GET", "services"}, 9000},
		{[]string{"-port", "9000", "GET", "services"}, []string{"GET", "services"}, 9000},
		{[]string{"POST", "-metrics", "accounts", "-port=9000", "{}"}, []string{"POST", "accounts", "{}"}, 9000},
		{[]string{"-", "-port", "9000"}, []string{"-"}, 9000},
		{[]string{"-port", "9000", "--", "-not-a-flag"}, []string{"-not-a-flag"}, 9000},
		{[]string{"-metrics"}, nil, DefaultPort},
	} {
		cfg, rest, err := LoadArgs(c.args, env(nil), io.Discard)
		if err != nil || !reflect.DeepEqual(rest, c.rest) || cfg.Port != c.port {
			t.Errorf("LoadArgs(%q) = port %d, %q, %v; want port %d, %q", c.args, cfg.Port, rest, err, c.port, c.rest)
		}
	}
	// A flag still needs its value, wherever it stands.
	if _, _, err := LoadArgs([]string{"GET", "-port"}, env(nil), io.Discard); err == nil {
		t.Error("LoadArgs accepted -port without a value")
	}
	// Load takes no arguments at all.
	if _, err := Load([]string{"-port", "9000", "extra"}, env(nil), io.Discard); err == nil || !strings.Contains(err.Error(), `"extra"`) {
		t.Errorf("Load with an argument: %v", err)
	}
}
