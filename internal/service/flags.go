package service

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"unicode"

	"github.com/victor-akande/weistack/internal/core/config"
)

// Flag is a fixed server flag name and its value. An empty Value marks a
// boolean flag, rendered as -Name rather than -Name=true.
type Flag struct {
	Name  string
	Value string
}

// Fixed lists the server flags install always writes, in their canonical
// order. Operators may not pass any of these flags.
var Fixed = []Flag{
	{Name: "persist"},
	{Name: "iam", Value: "enforce"},
	{Name: "log-format", Value: "json"},
	{Name: "data-dir", Value: "<state>/data"},
	{Name: "tls-dir", Value: "<state>/tls"},
	{Name: "proxy-passthrough", Value: "none"},
}

var fixedReasons = map[string]string{
	"persist":           "the service always persists state",
	"iam":               "the service always runs with -iam=enforce",
	"log-format":        "the service always logs as json",
	"data-dir":          "the service fixes -data-dir under its state directory",
	"tls-dir":           "the service fixes -tls-dir under its state directory",
	"proxy-passthrough": "the service fixes -proxy-passthrough=none",
}

// Allowed maps every server flag an operator may pass to the service to its
// short description.
var Allowed = map[string]string{
	"lan":                          "serve other machines over HTTPS on -lan-port",
	"lan-port":                     "HTTPS port for -lan",
	"lan-names":                    "names and addresses -lan's CA may sign for",
	"lan-clients":                  "client address ranges -lan admits",
	"port":                         "loopback listening port",
	"region":                       "default region",
	"project-id":                   "default project ID",
	"services":                     "enabled services",
	"agent-rate":                   "per-agent request rate limit",
	"agent-trip":                   "per-agent denial trip threshold",
	"approvals-port":               "port of the approval page",
	"approvals":                    "whether calls can wait for a person's approval",
	"audit-retention":              "audit log retention duration",
	"audit-sync":                   "fsync each audit event before responding",
	"config-interval":              "interval between periodic Config recorder sweeps",
	"config-retention-max":         "maximum Config recorder retention in days",
	"config-snapshot-interval":     "interval between Config resource snapshots",
	"config-notification-interval": "interval between Config change files",
	"quotas":                       "per-project resource quota overrides",
	"ecs-max-servers":              "per-project ECS server quota",
	"ecs-max-vcpus":                "per-project ECS vCPU quota",
	"eip-max-per-project":          "per-project EIP quota",
	"rds-max-instances":            "per-project RDS instance quota",
	"smn-allow":                    "extra host patterns SMN may deliver to",
	"allowed-hosts":                "extra Host headers answered on loopback",
	"proxy-domains":                "domains intercepted by the proxy",
	"proxy-bypass":                 "host patterns bypassed by the proxy",
	"metrics":                      "serve Prometheus metrics",
	"log-level":                    "minimum log level",
	"lifecycle-delay":              "asynchronous transition delay",
	"shutdown-timeout":             "graceful shutdown drain timeout",
	"max-body-bytes":               "maximum JSON request body size",
	"max-data-bytes":               "maximum stored data size",
}

// Refused maps every server flag the service refuses from the operator to
// the reason shown in the error message.
var Refused = map[string]string{
	"host":              "the sockets fix the addresses",
	"service-ports":     "listeners outside socket activation",
	"admin-access-key":  "secrets would show in the unit, ps and the marker",
	"admin-secret-key":  "secrets would show in the unit, ps and the marker",
	"vault-key-file":    "paths are not allowed",
	"seed-dir":          "paths are not allowed",
	"audit-accept-loss": "for one start, not to keep on",
	"output":            "applies to commands, not the server",
}

var boolFlags = map[string]bool{
	"lan":               true,
	"persist":           true,
	"metrics":           true,
	"audit-sync":        true,
	"audit-accept-loss": true,
}

// CheckWord enforces the service argument character rule: it refuses
// whitespace, control characters, quotes, backslash, '$', '%' and ';', so
// systemd quoting, specifiers and variable expansion never apply.
func CheckWord(s string) error {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return &Error{
				Kind: KindUsage,
				Err:  fmt.Errorf("value %q contains forbidden character %q", s, r),
			}
		}
		switch r {
		case '"', '\'', '\\', '$', '%', ';':
			return &Error{
				Kind: KindUsage,
				Err:  fmt.Errorf("value %q contains forbidden character %q", s, r),
			}
		}
	}
	return nil
}

type parsedFlag struct {
	name   string
	value  string
	isBool bool
	boolV  bool
}

type flagRecorder struct {
	name   string
	isBool bool
	onSet  func(name, val string, isBool bool) error
}

func (r *flagRecorder) String() string { return "" }

func (r *flagRecorder) Set(val string) error {
	return r.onSet(r.name, val, r.isBool)
}

type boolFlagRecorder struct {
	flagRecorder
}

func (r *boolFlagRecorder) IsBoolFlag() bool { return true }

// ParseServerFlags parses and validates operator server flags for the
// service, ignoring WEISTACK_* environment variables. It returns the parsed
// configuration and the normalized flag list sorted by name.
func ParseServerFlags(rawArgs []string) (cfg config.Config, normalized []string, err error) {
	var (
		seen       []parsedFlag
		refusedErr error
	)

	onSet := func(name, val string, isBool bool) error {
		if reason, ok := fixedReasons[name]; ok {
			refusedErr = &Error{
				Kind: KindUsage,
				Err:  fmt.Errorf("-%s cannot be used with the service: %s", name, reason),
			}
			return refusedErr
		}
		if reason, ok := Refused[name]; ok {
			refusedErr = &Error{
				Kind: KindUsage,
				Err:  fmt.Errorf("-%s cannot be used with the service: %s", name, reason),
			}
			return refusedErr
		}
		if isBool {
			b, parseErr := strconv.ParseBool(val)
			if parseErr != nil {
				return parseErr
			}
			seen = append(seen, parsedFlag{name: name, value: val, isBool: true, boolV: b})
			return nil
		}
		seen = append(seen, parsedFlag{name: name, value: val})
		return nil
	}

	fs := flag.NewFlagSet("weistack", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	register := func(name string) {
		rec := flagRecorder{name: name, isBool: boolFlags[name], onSet: onSet}
		if boolFlags[name] {
			fs.Var(&boolFlagRecorder{flagRecorder: rec}, name, "")
		} else {
			fs.Var(&rec, name, "")
		}
	}
	for _, f := range Fixed {
		register(f.Name)
	}
	for name := range Allowed {
		register(name)
	}
	for name := range Refused {
		register(name)
	}

	parseErr := fs.Parse(rawArgs)
	if refusedErr != nil {
		return config.Config{}, nil, refusedErr
	}
	if parseErr != nil {
		return config.Config{}, nil, &Error{Kind: KindUsage, Err: parseErr}
	}
	if fs.NArg() > 0 {
		return config.Config{}, nil, &Error{
			Kind: KindUsage,
			Err:  fmt.Errorf("unexpected argument %q", fs.Arg(0)),
		}
	}

	for _, f := range seen {
		if !f.isBool {
			if err := CheckWord(f.value); err != nil {
				return config.Config{}, nil, err
			}
		}
	}

	emptyEnv := func(string) string { return "" }
	cfg, err = config.Load(rawArgs, emptyEnv, io.Discard)
	if err != nil {
		return config.Config{}, nil, &Error{Kind: KindUsage, Err: err}
	}
	if cfg.Port == 0 {
		return config.Config{}, nil, &Error{
			Kind: KindUsage,
			Err:  errors.New("-port cannot be used with the service: a service needs a fixed port"),
		}
	}
	if cfg.LANPort == 0 {
		return config.Config{}, nil, &Error{
			Kind: KindUsage,
			Err:  errors.New("-lan-port cannot be used with the service: a service needs a fixed port"),
		}
	}

	if cfg.Approvals != config.ApprovalsDeny {
		switch {
		case cfg.ApprovalsPort == 0:
			err = errors.New("-approvals-port cannot be 0 with the service: a service needs a fixed port")
		case cfg.ApprovalsPort == cfg.Port, cfg.LAN && cfg.ApprovalsPort == cfg.LANPort:
			err = fmt.Errorf("port %d is also the port of the approval page: give the page another one with -approvals-port", cfg.ApprovalsPort)
		}
		if err != nil {
			return config.Config{}, nil, &Error{Kind: KindUsage, Err: err}
		}
	}

	last := make(map[string]parsedFlag, len(seen))
	for _, f := range seen {
		last[f.name] = f
	}
	names := make([]string, 0, len(last))
	for name := range last {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		f := last[name]
		if f.isBool {
			if f.boolV {
				normalized = append(normalized, "-"+f.name)
			}
			continue
		}
		normalized = append(normalized, "-"+f.name+"="+f.value)
	}
	return cfg, normalized, nil
}

// ServerArgs returns the fixed service flags in Fixed's order, with
// -data-dir and -tls-dir filled from stateDir, followed by serverFlags.
func ServerArgs(stateDir string, serverFlags []string) []string {
	args := make([]string, 0, len(Fixed)+len(serverFlags))
	for _, f := range Fixed {
		switch f.Name {
		case "data-dir":
			args = append(args, "-data-dir="+path.Join(stateDir, "data"))
		case "tls-dir":
			args = append(args, "-tls-dir="+path.Join(stateDir, "tls"))
		default:
			if f.Value == "" {
				args = append(args, "-"+f.Name)
			} else {
				args = append(args, "-"+f.Name+"="+f.Value)
			}
		}
	}
	args = append(args, serverFlags...)
	return args
}
