// Package config loads WeiStack's runtime configuration.
//
// Precedence, highest first: command-line flags, WEISTACK_* environment
// variables, built-in defaults.
package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/hostpattern"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/quota"
)

// EnvPrefix is prepended to every environment variable WeiStack reads.
const EnvPrefix = "WEISTACK_"

// Defaults.
const (
	DefaultHost           = "127.0.0.1"
	DefaultPort           = 8780
	DefaultRegion         = "ap-southeast-1"
	DefaultLifecycleDelay = 2 * time.Second
	// DefaultLogFormat picks pretty at a terminal and JSON otherwise.
	DefaultLogFormat = "auto"
	// DefaultOutput is the default format of one-shot CLI commands.
	DefaultOutput       = "text"
	DefaultMaxBodyBytes = 10 << 20 // 10 MiB; services that stream (OBS) opt out per route.
	// DefaultMaxDataBytes is how much data WeiStack keeps: 20 GiB.
	DefaultMaxDataBytes    = 20 << 30
	DefaultShutdownTimeout = 10 * time.Second
	// DefaultAuditRetention is how long the audit log keeps events: 30
	// days. MinAuditRetention, 7 days, covers CTS's query window.
	DefaultAuditRetention = 720 * time.Hour
	// DefaultAgentTrip suspends an AI agent after this many denials of its
	// sessions within DefaultAgentTripWindow (#156).
	DefaultAgentTrip       = 20
	DefaultAgentTripWindow = 5 * time.Minute
	// DefaultAgentRate is how many requests per second each AI agent may
	// make, with a burst of twice that (#202).
	DefaultAgentRate        = 10
	MinAuditRetention       = 168 * time.Hour
	DefaultECSMaxServers    = 20
	DefaultECSMaxVCPUs      = 80
	DefaultEIPMaxPerProject = 50
	DefaultRDSMaxInstances  = 20
	// DefaultLANPort is the HTTPS port -lan opens for other machines.
	DefaultLANPort = 8781
	// DefaultApprovalsPort is the port of the page where a passkey approves.
	DefaultApprovalsPort = 8782
	// DefaultConfigInterval is the interval between periodic Config recorder
	// sweeps (-config-interval).
	DefaultConfigInterval = 5 * time.Minute
	// DefaultConfigSnapshotInterval is how often Config writes a resource
	// snapshot to a tracker's OBS bucket (-config-snapshot-interval),
	// Huawei's 24 hours [user-rms_04_0400].
	DefaultConfigSnapshotInterval = 24 * time.Hour
	// DefaultConfigNotificationInterval is how often Config writes the
	// changes since the last file to a tracker's OBS bucket
	// (-config-notification-interval), Huawei's 6 hours [user-rms_04_0400].
	DefaultConfigNotificationInterval = 6 * time.Hour
)

// DefaultLANClients are the clients -lan admits unless -lan-clients
// says otherwise: loopback, private, shared (carrier-grade NAT, as VPN
// meshes use) and link-local addresses.
var DefaultLANClients = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// Config is the fully resolved runtime configuration.
type Config struct {
	// Host is the address to bind. Loopback by default so a learner's
	// emulator is not exposed to the network; the Docker image sets 0.0.0.0.
	// Other addresses are refused outside a container: -lan is the way
	// to serve other machines.
	Host string
	// InContainer marks a WeiStack running in a container, where it must
	// bind beyond loopback to be reached through a published port. The
	// image sets WEISTACK_IN_CONTAINER=1.
	InContainer bool
	// LAN serves other machines on LANPort, over HTTPS with a certificate
	// from the local CA, always checking credentials.
	LAN bool
	// LANPort is the port -lan listens on, on every interface. 0 picks a
	// free port.
	LANPort int
	// LANClients are the client addresses -lan admits.
	LANClients []netip.Prefix
	// LANNames are the names and addresses -lan's CA may sign for, fixed
	// when that CA is created: host names, addresses or address ranges.
	// Empty means this machine's host name and interface addresses.
	LANNames []string
	// ApprovalsPort is the port of the approval page, on this machine's
	// loopback addresses and no others. 0 picks a free port.
	ApprovalsPort int
	// Port is the TCP port of the single shared listener. 0 picks a free port.
	Port int
	// Region is used when a request does not carry one.
	Region string
	// ProjectID is the default project. Empty means "generate at startup".
	ProjectID string
	// Persist enables the on-disk store under DataDir.
	Persist bool
	// DataDir holds persistent state and OBS object bodies.
	DataDir string
	// SeedDir optionally holds YAML files that extend the built-in seed
	// data (for example images.yaml for IMS public images).
	SeedDir string
	// ECSMaxServers and ECSMaxVCPUs are the per-project ECS quotas.
	ECSMaxServers int
	ECSMaxVCPUs   int
	// EIPMaxPerProject is the per-project elastic IP quota.
	EIPMaxPerProject int
	// RDSMaxInstances is the per-project RDS instance quota.
	RDSMaxInstances int
	// LifecycleDelay is how long asynchronous transitions take. 0 is instant.
	LifecycleDelay time.Duration
	// LogLevel is the minimum level logged.
	LogLevel slog.Level
	// LogFormat is "json", "text", "pretty" or "auto" (pretty at a terminal).
	LogFormat string
	// Output is the format of one-shot CLI commands: "text" or "json".
	Output string
	// Services restricts which services are enabled. Empty means all.
	Services []string
	// ProxyDomains are the domains WeiStack answers for when clients use
	// it as an HTTP(S) proxy.
	ProxyDomains []string
	// ProxyBypass are host patterns inside ProxyDomains that WeiStack
	// does not answer for: tooling downloads such as KooCLI's catalogue.
	// They are treated like any other host outside the domains.
	ProxyBypass []string
	// ProxyPassthrough says who may tunnel through WeiStack to other
	// hosts: loopback (clients on this machine), all, or none.
	ProxyPassthrough string
	// Quotas are the per-project limits of the services: Huawei's
	// defaults, the four quota flags, then -quotas.
	Quotas quota.Limits
	// AllowedHosts are host patterns, besides localhost, IP addresses and
	// ProxyDomains, that a loopback-bound WeiStack answers. Other Host
	// headers are refused, which stops DNS rebinding.
	AllowedHosts []string
	// SMNAllow are host patterns, besides loopback and private addresses,
	// that SMN HTTP/HTTPS subscriptions may deliver to.
	SMNAllow []string
	// TLSDir holds the local CA, and the bootstrap administrator's
	// credentials beside it. Empty means the default location.
	TLSDir string
	// VaultKeyFile keeps the key that seals secrets in the store away
	// from the data. Empty keeps it in DataDir, with the data.
	VaultKeyFile string
	// AdminAccessKey and AdminSecretKey fix the bootstrap administrator's
	// keys instead of the generated ones, for example in CI. Both or
	// neither.
	AdminAccessKey string
	AdminSecretKey string
	// IAM is how credentials are treated: IAMAccept takes any, as v0.1
	// did; IAMEnforce requires a valid signature or token on every
	// request to an emulated service.
	IAM string
	// ServicePorts gives services a listener of their own, on which every
	// request goes to that service: for clients that cannot address a
	// service by host name or path prefix. Keyed by service name.
	ServicePorts map[string]int
	// Metrics enables the Prometheus-format metrics endpoint.
	Metrics bool
	// MaxBodyBytes caps request bodies on JSON APIs.
	MaxBodyBytes int64
	// MaxDataBytes caps the data WeiStack keeps: records and object
	// data, on disk or in memory. 0 is no limit.
	MaxDataBytes int64
	// AuditSync fsyncs each audit event before its response is written,
	// in place of batches.
	AuditSync bool
	// AuditRetention is how long whole audit segments are kept.
	AuditRetention time.Duration
	// AuditAcceptLoss starts WeiStack on an audit log that does not hold
	// its anchored event, recording audit.lost, instead of refusing.
	AuditAcceptLoss bool
	// AgentTrip suspends an AI agent after AgentTrip denials of its
	// sessions within AgentTripWindow; 0 never does.
	AgentTrip       int
	AgentTripWindow time.Duration
	// AgentRate is how many requests per second each AI agent's sessions
	// may make together, with a burst of twice that; 0 is no limit.
	AgentRate int
	// Approvals is ApprovalsAuto, or ApprovalsDeny to refuse at once every
	// call that needs a person's approval, as CI does.
	Approvals string
	// ConfigInterval is the interval between periodic Config recorder sweeps.
	ConfigInterval time.Duration
	// ConfigRetentionMax caps Config recorder per-item retention in days;
	// 0 means no cap.
	ConfigRetentionMax int
	// ConfigSnapshotInterval is how often Config writes a resource
	// snapshot to a tracker's OBS bucket.
	ConfigSnapshotInterval time.Duration
	// ConfigNotificationInterval is how often Config writes change files
	// to a tracker's OBS bucket, when it also has a topic.
	ConfigNotificationInterval time.Duration
	// ShutdownTimeout bounds how long in-flight requests may drain.
	ShutdownTimeout time.Duration
}

var (
	regionRE    = regexp.MustCompile(`^[a-z]{2,}(-[a-z0-9]+)+$`)
	projectIDRE = regexp.MustCompile(`^[0-9a-f]{32}$`)
	serviceRE   = regexp.MustCompile(`^[a-z][a-z0-9]*$`)
	domainRE    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
)

// Load resolves the configuration from args (without the program name) and
// the environment exposed by getenv. Usage and flag errors are written to
// stderr. It returns flag.ErrHelp when -h/--help was requested.
func Load(args []string, getenv func(string) string, stderr io.Writer) (Config, error) {
	cfg, rest, err := LoadArgs(args, getenv, stderr)
	if err == nil && len(rest) > 0 {
		return Config{}, fmt.Errorf("unexpected argument %q", rest[0])
	}
	return cfg, err
}

type rawFlags struct {
	logLevel     string
	services     string
	servicePorts string
	agentTrip    string
	proxyDomains string
	proxyBypass  string
	quotas       string
	allowedHosts string
	smnAllow     string
	lanClients   string
	lanNames     string
}

func defineFlags(fs *flag.FlagSet, env *envReader, cfg *Config, raw *rawFlags) {
	fs.StringVar(&cfg.Host, "host", env.str("HOST", DefaultHost), "address to bind")
	fs.IntVar(&cfg.Port, "port", env.int("PORT", DefaultPort), "port to listen on (0 picks a free port)")
	fs.BoolVar(&cfg.LAN, "lan", env.bool("LAN"), "serve other machines on -lan-port, over HTTPS, always checking credentials")
	fs.IntVar(&cfg.LANPort, "lan-port", env.int("LAN_PORT", DefaultLANPort), "the HTTPS port -lan opens on every interface (0 picks a free port)")
	fs.IntVar(&cfg.ApprovalsPort, "approvals-port", env.int("APPROVALS_PORT", DefaultApprovalsPort), "the port of the page where a passkey approves, on this machine only (0 picks a free port)")
	fs.StringVar(&raw.lanClients, "lan-clients", env.str("LAN_CLIENTS", ""), "comma-separated address ranges -lan admits, for example 192.168.1.0/24 (default: private and loopback ranges)")
	fs.StringVar(&raw.lanNames, "lan-names", env.str("LAN_NAMES", ""), "comma-separated host names, addresses or ranges -lan's CA may sign for, fixed when it is created (default: this machine's host name and addresses)")
	fs.StringVar(&cfg.Region, "region", env.str("REGION", DefaultRegion), "default region")
	fs.StringVar(&cfg.ProjectID, "project-id", env.str("PROJECT_ID", ""), "default project ID, 32 hex characters (generated when empty)")
	fs.BoolVar(&cfg.Persist, "persist", env.bool("PERSIST"), "persist state under the data directory")
	fs.StringVar(&cfg.DataDir, "data-dir", env.str("DATA_DIR", DefaultDataDir(env.getenv)), "directory for persistent state and object bodies, with -persist")
	fs.StringVar(&cfg.SeedDir, "seed-dir", env.str("SEED_DIR", ""), "directory of YAML files that extend the built-in seed data")
	fs.IntVar(&cfg.ECSMaxServers, "ecs-max-servers", env.int("ECS_MAX_SERVERS", DefaultECSMaxServers), "per-project quota of ECS servers")
	fs.IntVar(&cfg.ECSMaxVCPUs, "ecs-max-vcpus", env.int("ECS_MAX_VCPUS", DefaultECSMaxVCPUs), "per-project quota of ECS vCPUs")
	fs.IntVar(&cfg.EIPMaxPerProject, "eip-max-per-project", env.int("EIP_MAX_PER_PROJECT", DefaultEIPMaxPerProject), "per-project quota of elastic IPs")
	fs.IntVar(&cfg.RDSMaxInstances, "rds-max-instances", env.int("RDS_MAX_INSTANCES", DefaultRDSMaxInstances), "per-project quota of RDS instances")
	fs.StringVar(&raw.quotas, "quotas", env.str("QUOTAS", ""),
		"per-project limits as key=value,... (-1 is unlimited), for example vpc.vpc=500,elb.loadbalancer=-1; see docs/quotas.md")
	fs.DurationVar(&cfg.LifecycleDelay, "lifecycle-delay", env.duration("LIFECYCLE_DELAY", DefaultLifecycleDelay), "duration of asynchronous state transitions (0 is instant)")
	fs.StringVar(&raw.logLevel, "log-level", env.str("LOG_LEVEL", "info"), "log level: debug, info, warn or error")
	fs.StringVar(&cfg.LogFormat, "log-format", env.str("LOG_FORMAT", DefaultLogFormat), "log format: json, text, pretty, or auto for pretty at a terminal")
	fs.StringVar(&cfg.Output, "output", env.str("OUTPUT", DefaultOutput), "command output format: text or json")
	fs.StringVar(&raw.proxyDomains, "proxy-domains", env.str("PROXY_DOMAINS", "myhuaweicloud.com"), "domains answered when WeiStack is used as an HTTPS proxy")
	fs.StringVar(&raw.proxyBypass, "proxy-bypass", env.str("PROXY_BYPASS", strings.Join(DefaultProxyBypass, ",")),
		"hosts inside the proxy domains that are passed on, not answered: * is one label, {region} the same label everywhere")
	fs.StringVar(&cfg.ProxyPassthrough, "proxy-passthrough", env.str("PROXY_PASSTHROUGH", "loopback"), "who may tunnel to other hosts through the proxy: loopback, all or none")
	fs.StringVar(&raw.allowedHosts, "allowed-hosts", env.str("ALLOWED_HOSTS", ""),
		"extra host names a loopback-bound WeiStack answers (localhost, IP addresses and the proxy domains always work): * is one label")
	fs.StringVar(&raw.smnAllow, "smn-allow", env.str("SMN_ALLOW", ""),
		"comma-separated host patterns SMN HTTP/HTTPS subscriptions may deliver to besides loopback and private addresses: * is one label")
	fs.StringVar(&cfg.AdminAccessKey, "admin-access-key", env.str("ADMIN_ACCESS_KEY", ""), "the administrator's access key, instead of the generated one")
	fs.StringVar(&cfg.AdminSecretKey, "admin-secret-key", env.str("ADMIN_SECRET_KEY", ""), "the administrator's secret key (prefer WEISTACK_ADMIN_SECRET_KEY: flags show in process lists)")
	fs.StringVar(&cfg.IAM, "iam", env.str("IAM", IAMAccept), "credentials: accept (any, as before) or enforce (a valid signature or IAM token on every request)")
	fs.StringVar(&cfg.TLSDir, "tls-dir", env.str("TLS_DIR", ""), "directory of the local CA (default: weistack/tls in the user config directory)")
	fs.StringVar(&cfg.VaultKeyFile, "vault-key-file", env.str("VAULT_KEY_FILE", ""), "file of the key that seals stored secrets, kept apart from the data (default: vault-key.json in -data-dir)")
	fs.StringVar(&raw.servicePorts, "service-ports", env.str("SERVICE_PORTS", ""), "extra per-service listeners, for example obs=9000,ecs=9001")
	fs.StringVar(&raw.services, "services", env.str("SERVICES", ""), "comma-separated services to enable (default all)")
	fs.BoolVar(&cfg.Metrics, "metrics", env.bool("METRICS"), "serve Prometheus metrics at /_weistack/metrics")
	fs.Int64Var(&cfg.MaxBodyBytes, "max-body-bytes", env.int64("MAX_BODY_BYTES", DefaultMaxBodyBytes), "maximum request body size for JSON APIs")
	fs.Int64Var(&cfg.MaxDataBytes, "max-data-bytes", env.int64("MAX_DATA_BYTES", DefaultMaxDataBytes), "most bytes of records and object data WeiStack keeps (0: no limit)")
	fs.BoolVar(&cfg.AuditSync, "audit-sync", env.bool("AUDIT_SYNC"), "write each audit event to disk (fsync) before its request finishes, in place of batches every 200 ms")
	fs.DurationVar(&cfg.AuditRetention, "audit-retention", env.duration("AUDIT_RETENTION", DefaultAuditRetention), "how long the audit log keeps events, as a Go duration such as 720h (30d does not parse); at least 168h")
	fs.BoolVar(&cfg.AuditAcceptLoss, "audit-accept-loss", env.bool("AUDIT_ACCEPT_LOSS"), "start even though the audit log was deleted or cut since the last run, recording the loss in the log (for one start, not to keep on)")
	fs.StringVar(&raw.agentTrip, "agent-trip", env.str("AGENT_TRIP", fmt.Sprintf("%d/%s", DefaultAgentTrip, DefaultAgentTripWindow)), "suspend an AI agent after this many denials within this time, as COUNT/DURATION such as 20/5m (0: never)")
	fs.IntVar(&cfg.AgentRate, "agent-rate", env.int("AGENT_RATE", DefaultAgentRate), "requests per second each AI agent may make, with a burst of twice that; over it, 429 APIGW.0308 (0: no limit)")
	fs.StringVar(&cfg.Approvals, "approvals", env.str("APPROVALS", ApprovalsAuto), "calls that need a person's approval: auto (they wait for one) or deny (refused at once, for CI)")
	fs.DurationVar(&cfg.ConfigInterval, "config-interval", env.duration("CONFIG_INTERVAL", DefaultConfigInterval), "interval between periodic Config recorder sweeps")
	fs.DurationVar(&cfg.ConfigSnapshotInterval, "config-snapshot-interval", env.duration("CONFIG_SNAPSHOT_INTERVAL", DefaultConfigSnapshotInterval), "interval between Config resource snapshots to a tracker's OBS bucket")
	fs.DurationVar(&cfg.ConfigNotificationInterval, "config-notification-interval", env.duration("CONFIG_NOTIFICATION_INTERVAL", DefaultConfigNotificationInterval), "interval between Config change files to a tracker's OBS bucket")
	fs.IntVar(&cfg.ConfigRetentionMax, "config-retention-max", env.int("CONFIG_RETENTION_MAX", 0), "maximum Config recorder retention in days (0: no cap)")
	fs.DurationVar(&cfg.ShutdownTimeout, "shutdown-timeout", env.duration("SHUTDOWN_TIMEOUT", DefaultShutdownTimeout), "time allowed for in-flight requests to finish on shutdown")
}

// FlagNames returns the names of every flag LoadArgs defines, in sorted order.
func FlagNames() []string {
	var (
		cfg Config
		raw rawFlags
	)
	env := envReader{getenv: func(string) string { return "" }}
	fs := flag.NewFlagSet("weistack", flag.ContinueOnError)
	defineFlags(fs, &env, &cfg, &raw)
	var names []string
	fs.VisitAll(func(f *flag.Flag) {
		names = append(names, f.Name)
	})
	return names
}

// LoadArgs is Load for a command that also takes arguments, such as
// "weistack backup FILE": it returns them in order, wherever they stand
// among the flags. Everything after "--" is an argument.
func LoadArgs(args []string, getenv func(string) string, stderr io.Writer) (Config, []string, error) {
	env := envReader{getenv: getenv}

	var (
		cfg Config
		raw rawFlags
	)

	fs := flag.NewFlagSet("weistack", flag.ContinueOnError)
	fs.SetOutput(stderr)
	defineFlags(fs, &env, &cfg, &raw)

	rest, err := parseInterspersed(fs, args)
	if err != nil {
		return Config{}, nil, err
	}
	if env.err != nil {
		return Config{}, nil, env.err
	}

	if err = cfg.LogLevel.UnmarshalText([]byte(raw.logLevel)); err != nil {
		return Config{}, nil, fmt.Errorf("invalid log level %q: want debug, info, warn or error", raw.logLevel)
	}
	cfg.LogFormat = strings.ToLower(cfg.LogFormat)
	cfg.Output = strings.ToLower(strings.TrimSpace(cfg.Output))
	cfg.Services = splitList(raw.services)
	cfg.ProxyDomains = splitList(raw.proxyDomains)
	cfg.ProxyBypass = splitList(raw.proxyBypass)
	if cfg.Quotas, err = loadQuotas(cfg, raw.quotas); err != nil {
		return Config{}, nil, err
	}
	cfg.AllowedHosts = splitList(raw.allowedHosts)
	cfg.SMNAllow = splitList(raw.smnAllow)
	cfg.InContainer = env.bool("IN_CONTAINER")
	if cfg.LANNames, err = parseLANNames(raw.lanNames); err != nil {
		return Config{}, nil, err
	}
	if cfg.LANClients, err = parseLANClients(raw.lanClients); err != nil {
		return Config{}, nil, err
	}
	if cfg.ServicePorts, err = parseServicePorts(raw.servicePorts); err != nil {
		return Config{}, nil, err
	}
	if cfg.AgentTrip, cfg.AgentTripWindow, err = parseAgentTrip(raw.agentTrip); err != nil {
		return Config{}, nil, err
	}
	if cfg.AgentRate < 0 {
		return Config{}, nil, fmt.Errorf("invalid -agent-rate %d: want 0 or more requests per second", cfg.AgentRate)
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, nil, err
	}
	return cfg, rest, nil
}

// Validate reports every problem with the configuration at once.
func (c Config) Validate() error {
	var errs []error
	if c.Port < 0 || c.Port > 65535 {
		errs = append(errs, fmt.Errorf("port %d is out of range 0-65535", c.Port))
	}
	if !c.Loopback() && !c.InContainer {
		errs = append(errs, fmt.Errorf("-host %s would let other machines use WeiStack over plain HTTP; "+
			"keep it on 127.0.0.1 and add -lan to serve them over HTTPS with credentials checked", c.Host))
	}
	if c.ApprovalsPort < 0 || c.ApprovalsPort > 65535 {
		errs = append(errs, fmt.Errorf("approvals port %d is out of range 0-65535", c.ApprovalsPort))
	}
	if c.LAN {
		if c.LANPort < 0 || c.LANPort > 65535 {
			errs = append(errs, fmt.Errorf("LAN port %d is out of range 0-65535", c.LANPort))
		}
		if c.LANPort != 0 && c.LANPort == c.Port {
			errs = append(errs, fmt.Errorf("-lan-port %d is also -port", c.LANPort))
		}
	}
	if !regionRE.MatchString(c.Region) {
		errs = append(errs, fmt.Errorf("region %q is not a valid region name (for example %s)", c.Region, DefaultRegion))
	}
	if c.ProjectID != "" && !projectIDRE.MatchString(c.ProjectID) {
		errs = append(errs, fmt.Errorf("project ID %q must be 32 lowercase hex characters", c.ProjectID))
	}
	if c.Persist && c.DataDir == "" {
		errs = append(errs, errors.New("no data directory for -persist: set -data-dir"))
	}
	switch c.IAM {
	case IAMAccept, IAMEnforce:
	default:
		errs = append(errs, fmt.Errorf("iam mode %q must be accept or enforce", c.IAM))
	}
	switch c.Approvals {
	case ApprovalsAuto, ApprovalsDeny:
	default:
		errs = append(errs, fmt.Errorf("approvals %q must be auto or deny", c.Approvals))
	}
	switch c.ProxyPassthrough {
	case "loopback", "all", "none":
	default:
		errs = append(errs, fmt.Errorf("proxy passthrough %q must be loopback, all or none", c.ProxyPassthrough))
	}
	for _, d := range c.ProxyDomains {
		if !domainRE.MatchString(d) {
			errs = append(errs, fmt.Errorf("proxy domain %q is not a domain name", d))
		}
	}
	for _, p := range c.ProxyBypass {
		if _, err := hostpattern.Compile(p); err != nil {
			errs = append(errs, fmt.Errorf("proxy bypass: %w", err))
		}
	}
	for _, p := range c.AllowedHosts {
		if _, err := hostpattern.Compile(p); err != nil {
			errs = append(errs, fmt.Errorf("allowed hosts: %w", err))
		}
	}
	for _, p := range c.SMNAllow {
		if _, err := hostpattern.Compile(p); err != nil {
			errs = append(errs, fmt.Errorf("smn allow: %w", err))
		}
	}
	if c.RDSMaxInstances < 1 {
		errs = append(errs, fmt.Errorf("RDS instance quota %d must be positive", c.RDSMaxInstances))
	}
	if c.ECSMaxServers < 1 || c.ECSMaxVCPUs < 1 {
		errs = append(errs, fmt.Errorf("ECS quotas must be positive (servers %d, vCPUs %d)", c.ECSMaxServers, c.ECSMaxVCPUs))
	}
	if c.EIPMaxPerProject < 1 {
		errs = append(errs, fmt.Errorf("EIP quota %d must be positive", c.EIPMaxPerProject))
	}
	if c.MaxDataBytes < 0 {
		errs = append(errs, fmt.Errorf("data limit %d must not be negative (0 is no limit)", c.MaxDataBytes))
	}
	if c.AuditRetention < MinAuditRetention {
		errs = append(errs, fmt.Errorf("audit retention %s must be at least %s (7 days, as a Go duration such as 720h)", c.AuditRetention, MinAuditRetention))
	}
	if c.LifecycleDelay < 0 {
		errs = append(errs, fmt.Errorf("lifecycle delay %s must not be negative", c.LifecycleDelay))
	}
	switch {
	case (c.AdminAccessKey == "") != (c.AdminSecretKey == ""):
		errs = append(errs, errors.New("set both the administrator's access key and secret key, or neither"))
	case c.AdminAccessKey != "" && (!identity.ValidKey(c.AdminAccessKey) || !identity.ValidKey(c.AdminSecretKey)):
		errs = append(errs, errors.New("the administrator's keys must be 8 to 128 letters and digits"))
	}
	switch c.LogFormat {
	case "json", "text", "pretty", "auto":
	default:
		errs = append(errs, fmt.Errorf("log format %q must be json, text, pretty or auto", c.LogFormat))
	}
	switch c.Output {
	case OutputText, OutputJSON:
	default:
		errs = append(errs, fmt.Errorf("output format %q must be text or json", c.Output))
	}
	used := map[int]string{c.Port: "the main listener"}
	for name, port := range c.ServicePorts {
		switch {
		case !serviceRE.MatchString(name):
			errs = append(errs, fmt.Errorf("service name %q in the service ports is not valid", name))
		case port < 1 || port > 65535:
			errs = append(errs, fmt.Errorf("port %d for %s is out of range 1-65535", port, name))
		case used[port] != "" && port != 0:
			errs = append(errs, fmt.Errorf("port %d for %s is already used by %s", port, name, used[port]))
		}
		used[port] = name
	}
	for _, s := range c.Services {
		if !serviceRE.MatchString(s) {
			errs = append(errs, fmt.Errorf("service name %q is not valid", s))
		}
	}
	if c.MaxBodyBytes <= 0 {
		errs = append(errs, fmt.Errorf("max body bytes %d must be positive", c.MaxBodyBytes))
	}
	if c.ConfigInterval <= 0 {
		errs = append(errs, fmt.Errorf("config interval %s must be positive", c.ConfigInterval))
	}
	if c.ConfigNotificationInterval <= 0 {
		errs = append(errs, fmt.Errorf("config notification interval %s must be positive", c.ConfigNotificationInterval))
	}
	if c.ConfigSnapshotInterval <= 0 {
		errs = append(errs, fmt.Errorf("config snapshot interval %s must be positive", c.ConfigSnapshotInterval))
	}
	if c.ConfigRetentionMax < 0 {
		errs = append(errs, fmt.Errorf("config retention max %d must not be negative (0 is no cap)", c.ConfigRetentionMax))
	}
	if c.ShutdownTimeout <= 0 {
		errs = append(errs, fmt.Errorf("shutdown timeout %s must be positive", c.ShutdownTimeout))
	}
	return errors.Join(errs...)
}

// quotaFlags are the quotas that have flags of their own.
var quotaFlags = map[quota.Key]string{
	quota.ECSInstances: "-ecs-max-servers",
	quota.ECSCores:     "-ecs-max-vcpus",
	quota.VPCPublicIP:  "-eip-max-per-project",
	quota.RDSInstance:  "-rds-max-instances",
}

// loadQuotas starts from Huawei's defaults, applies the quota flags, then
// -quotas. Flags out of range are left to Validate.
func loadQuotas(c Config, spec string) (quota.Limits, error) {
	var l quota.Limits
	for k, v := range map[quota.Key]int{
		quota.ECSInstances: c.ECSMaxServers,
		quota.ECSCores:     c.ECSMaxVCPUs,
		quota.VPCPublicIP:  c.EIPMaxPerProject,
		quota.RDSInstance:  c.RDSMaxInstances,
	} {
		if def, _, _ := quota.Default(k); v >= 1 && v != def {
			l = l.With(k, v)
		}
	}
	l, err := quota.Parse(l, spec, quotaFlags)
	if err != nil {
		return quota.Limits{}, fmt.Errorf("-quotas: %w", err)
	}
	return l, nil
}

// Loopback reports whether Host binds only the loopback interface, so
// that only this machine can connect.
func (c Config) Loopback() bool {
	if strings.EqualFold(c.Host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(c.Host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// ServiceEnabled reports whether the named service should be started.
func (c Config) ServiceEnabled(name string) bool {
	if len(c.Services) == 0 {
		return true
	}
	for _, s := range c.Services {
		if s == name {
			return true
		}
	}
	return false
}

// parseServicePorts reads "obs=9000,ecs=9001".
func parseServicePorts(raw string) (map[string]int, error) {
	out := map[string]int{}
	for _, part := range splitList(raw) {
		name, port, ok := strings.Cut(part, "=")
		n, err := strconv.Atoi(strings.TrimSpace(port))
		if !ok || err != nil {
			return nil, fmt.Errorf("invalid service port %q: want service=port, for example obs=9000", part)
		}
		if _, dup := out[strings.TrimSpace(name)]; dup {
			return nil, fmt.Errorf("service %q is given more than one port", name)
		}
		out[strings.TrimSpace(name)] = n
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// splitList parses a comma-separated list, trimming blanks, lower-casing
// and dropping duplicates while keeping first-seen order.
func splitList(s string) []string {
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(s, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		if part == "" || seen[part] {
			continue
		}
		seen[part] = true
		out = append(out, part)
	}
	return out
}

// IAM modes.
const (
	IAMAccept  = "accept"
	IAMEnforce = "enforce"
)

// Approvals modes.
const (
	ApprovalsAuto = "auto"
	ApprovalsDeny = "deny"
)

// Output formats.
const (
	OutputText = "text"
	OutputJSON = "json"
)

// DefaultProxyBypass are the hosts under myhuaweicloud.com that Huawei's
// tools download from before they call any API: KooCLI's version file and
// API metadata (an OBS bucket per region) and API Explorer's catalogue.
// They carry no API traffic, so passing them through lets the tools start
// without letting a request for an unemulated service escape.
var DefaultProxyBypass = []string{
	"{region}-hwcloudcli.obs.{region}.myhuaweicloud.com",
	"apiexplorer.*.myhuaweicloud.com",
}

// DefaultDataDir is where -persist keeps state when -data-dir is not
// given: the per-user data directory of the platform, for example
// ~/.local/share/weistack on Linux. It is empty when the home directory
// is unknown. The container image sets /data instead.
func DefaultDataDir(getenv func(string) string) string {
	if dir := getenv("XDG_DATA_HOME"); dir != "" {
		return filepath.Join(dir, "weistack")
	}
	switch runtime.GOOS {
	case "windows":
		if dir := getenv("LocalAppData"); dir != "" {
			return filepath.Join(dir, "weistack")
		}
		return ""
	case "darwin":
		if home := getenv("HOME"); home != "" {
			return filepath.Join(home, "Library", "Application Support", "weistack")
		}
		return ""
	}
	if home := getenv("HOME"); home != "" {
		return filepath.Join(home, ".local", "share", "weistack")
	}
	return ""
}

// envReader reads typed environment variables, remembering the first error
// so flag defaults can be declared inline.
type envReader struct {
	getenv func(string) string
	err    error
}

func (e *envReader) lookup(key string) (string, bool) {
	v := strings.TrimSpace(e.getenv(EnvPrefix + key))
	return v, v != ""
}

func (e *envReader) fail(key, value, want string) {
	if e.err == nil {
		e.err = fmt.Errorf("invalid %s%s=%q: want %s", EnvPrefix, key, value, want)
	}
}

func (e *envReader) str(key, def string) string {
	if v, ok := e.lookup(key); ok {
		return v
	}
	return def
}

func (e *envReader) int(key string, def int) int {
	v, ok := e.lookup(key)
	if !ok {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		e.fail(key, v, "an integer")
		return def
	}
	return n
}

func (e *envReader) int64(key string, def int64) int64 {
	v, ok := e.lookup(key)
	if !ok {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		e.fail(key, v, "an integer")
		return def
	}
	return n
}

// bool reads a switch, off unless set.
func (e *envReader) bool(key string) bool {
	v, ok := e.lookup(key)
	if !ok {
		return false
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		e.fail(key, v, "a boolean (1, 0, true, false)")
		return false
	}
	return b
}

// duration accepts Go durations ("2s", "500ms") and bare numbers, which
// are read as seconds so WEISTACK_LIFECYCLE_DELAY=0 works.
func (e *envReader) duration(key string, def time.Duration) time.Duration {
	v, ok := e.lookup(key)
	if !ok {
		return def
	}
	if secs, err := strconv.ParseFloat(v, 64); err == nil {
		return time.Duration(secs * float64(time.Second))
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		e.fail(key, v, `a duration such as "2s" or a number of seconds`)
		return def
	}
	return d
}

// parseLANClients reads -lan-clients: address ranges, or single
// addresses. Empty means DefaultLANClients.
func parseLANClients(spec string) ([]netip.Prefix, error) {
	items := splitList(spec)
	if len(items) == 0 {
		return append([]netip.Prefix(nil), DefaultLANClients...), nil
	}
	out := make([]netip.Prefix, 0, len(items))
	for _, item := range items {
		if p, err := netip.ParsePrefix(item); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("LAN client %q is not an address or a range like 192.168.1.0/24", item)
		}
		out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	return out, nil
}

// parseLANNames reads -lan-names: host names, addresses or address
// ranges, lower case.
func parseLANNames(spec string) ([]string, error) {
	var out []string
	items := splitList(spec)
	for _, item := range items {
		item = strings.ToLower(strings.Trim(item, "[]"))
		if _, err := netip.ParsePrefix(item); err == nil {
			out = append(out, item)
			continue
		}
		if _, err := netip.ParseAddr(item); err == nil {
			out = append(out, item)
			continue
		}
		if !hostName(strings.TrimSuffix(item, ".")) {
			return nil, fmt.Errorf("LAN name %q is not a host name, an address or a range like 192.168.1.0/24", item)
		}
		out = append(out, strings.TrimSuffix(item, "."))
	}
	return out, nil
}

// hostName reports whether s is a DNS host name: labels of letters,
// digits and inner hyphens, at most 63 characters each.
func hostName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// LANClientAllowed reports whether -lan admits a client at addr.
func (c Config) LANClientAllowed(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range c.LANClients {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// parseInterspersed parses fs from args, letting arguments stand between
// flags: the flag package stops at the first argument, so each one is set
// aside and parsing goes on after it.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		left := fs.Args()
		if len(left) == 0 {
			return rest, nil
		}
		if n := len(args) - len(left); n > 0 && args[n-1] == "--" {
			return append(rest, left...), nil
		}
		rest, args = append(rest, left[0]), left[1:]
	}
}

// parseAgentTrip parses -agent-trip: COUNT/DURATION, or 0 for never.
func parseAgentTrip(v string) (int, time.Duration, error) {
	v = strings.TrimSpace(v)
	if v == "0" {
		return 0, 0, nil
	}
	count, window, ok := strings.Cut(v, "/")
	n, err := strconv.Atoi(count)
	if !ok || err != nil || n < 1 {
		return 0, 0, fmt.Errorf("invalid -agent-trip %q: want COUNT/DURATION such as 20/5m, or 0", v)
	}
	d, err := time.ParseDuration(window)
	if err != nil || d <= 0 {
		return 0, 0, fmt.Errorf("invalid -agent-trip %q: want COUNT/DURATION such as 20/5m, or 0", v)
	}
	return n, d, nil
}
