// Package app wires the emulator together and runs it. It is separate
// from package main so the whole program can be driven from tests.
package app

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/authority"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/budget"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/faults"
	"github.com/victor-akande/weistack/internal/core/hostpattern"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/netx"
	"github.com/victor-akande/weistack/internal/core/recorder"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/core/vault"
	"github.com/victor-akande/weistack/internal/server"
	"github.com/victor-akande/weistack/internal/services/csms"
	"github.com/victor-akande/weistack/internal/services/cts"
	"github.com/victor-akande/weistack/internal/services/ecs"
	"github.com/victor-akande/weistack/internal/services/eip"
	"github.com/victor-akande/weistack/internal/services/elb"
	"github.com/victor-akande/weistack/internal/services/eps"
	"github.com/victor-akande/weistack/internal/services/evs"
	"github.com/victor-akande/weistack/internal/services/iam"
	"github.com/victor-akande/weistack/internal/services/ims"
	"github.com/victor-akande/weistack/internal/services/kms"
	"github.com/victor-akande/weistack/internal/services/kps"
	"github.com/victor-akande/weistack/internal/services/nat"
	"github.com/victor-akande/weistack/internal/services/obs"
	"github.com/victor-akande/weistack/internal/services/rds"
	"github.com/victor-akande/weistack/internal/services/rms"
	"github.com/victor-akande/weistack/internal/services/smn"
	"github.com/victor-akande/weistack/internal/services/sts"
	"github.com/victor-akande/weistack/internal/services/vpc"
	"github.com/victor-akande/weistack/internal/tlsca"
	"github.com/victor-akande/weistack/internal/version"
)

const (
	databaseFile  = "weistack.db"
	projectIDFile = "project_id"
	objectsDir    = "objects"
)

// Env is the process environment the app runs in, injected for tests.
type Env struct {
	Args   []string // without the program name
	Getenv func(string) string
	Stdout io.Writer
	Stderr io.Writer
	// OnReady, if set, is called with the bound address once the server
	// is accepting connections.
	OnReady func(addr net.Addr)
	// OnLAN, if set, is called with the -lan listener's address before
	// OnReady.
	OnLAN func(addr net.Addr)

	// service is set in the -service child process so operator commands
	// route HTTP requests through the authenticated proxy tunnel and
	// follow the -service file and output rules.
	service *serviceRuntime
	// stdin overrides os.Stdin in tests.
	stdin io.Reader
	// banner overrides terminal detection, width, and clock for the
	// start-up banner in tests.
	banner *bannerHooks
	// doctor overrides the OS and HTTP client for weistack doctor in tests.
	doctor *doctorHooks
	// clock is what a server started from tests goes by, in place of the
	// system's.
	clock lifecycle.Clock
	// noRecorder starts the server without the Config recorder, which has
	// a kind of clock of its own.
	noRecorder bool
}

func (e Env) serverClock() lifecycle.Clock {
	if e.clock != nil {
		return e.clock
	}
	return lifecycle.SystemClock{}
}

func (e Env) stdinReader() io.Reader {
	if e.stdin != nil {
		return e.stdin
	}
	return os.Stdin
}

func (e Env) isTerminal(w io.Writer) bool {
	if e.banner != nil && e.banner.isTerminal != nil {
		return e.banner.isTerminal(w)
	}
	return isTerminal(w)
}

func extractServiceFlag(args []string) (hasService bool, stripped []string, err error) {
	stripped = make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			stripped = append(stripped, args[i:]...)
			break
		}
		if a == "-service" || a == "--service" {
			hasService = true
			continue
		}
		if v, ok := strings.CutPrefix(a, "-service="); ok {
			b, parseErr := strconv.ParseBool(v)
			if parseErr != nil {
				return false, nil, fmt.Errorf("invalid value %q for -service", v)
			}
			hasService = b
			continue
		}
		if v, ok := strings.CutPrefix(a, "--service="); ok {
			b, parseErr := strconv.ParseBool(v)
			if parseErr != nil {
				return false, nil, fmt.Errorf("invalid value %q for -service", v)
			}
			hasService = b
			continue
		}
		stripped = append(stripped, a)
	}
	return hasService, stripped, nil
}

type versionOutput struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Built   string `json:"built"`
}

func printVersion(env Env) error {
	def := config.DefaultOutput
	if env.Getenv != nil {
		if v := strings.TrimSpace(env.Getenv(config.EnvPrefix + "OUTPUT")); v != "" {
			def = v
		}
	}
	var (
		buf bytes.Buffer
		out string
	)
	fs := flag.NewFlagSet("weistack version", flag.ContinueOnError)
	fs.SetOutput(&buf)
	fs.StringVar(&out, "output", def, "command output format: text or json")
	if err := fs.Parse(env.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if env.Stderr != nil {
				_, _ = env.Stderr.Write(buf.Bytes())
			}
			return nil
		}
		if detectOutputMode(env.Args, env.Getenv) != config.OutputJSON && env.Stderr != nil {
			_, _ = env.Stderr.Write(buf.Bytes())
		}
		return usageError(err)
	}
	if fs.NArg() > 0 {
		return usageError(fmt.Errorf("unexpected argument %q", fs.Arg(0)))
	}
	out = strings.ToLower(strings.TrimSpace(out))
	switch out {
	case config.OutputText:
		_, err := fmt.Fprintln(env.Stdout, version.String())
		return err
	case config.OutputJSON:
		return writeJSON(env.Stdout, versionOutput{
			Version: version.Version,
			Commit:  version.Commit,
			Built:   version.Date,
		})
	default:
		return usageError(fmt.Errorf("output format %q must be text or json", out))
	}
}

// commandLike is the command that arg is the start of, or that is the start of
// arg: approval is approvals, and backups is backup. It is "" without one.
func commandLike(arg string) string {
	if len(arg) < 3 {
		return ""
	}
	for _, name := range []string{
		"version", "healthcheck", "ca", "credentials", "admin", "backup", "restore", "audit",
		"agent", "approvals", "approve", "obs", "mcp", "service", "doctor",
	} {
		if strings.HasPrefix(name, arg) || len(name) > 2 && strings.HasPrefix(arg, name) {
			return name
		}
	}
	return ""
}

// Run executes the command line and blocks until the server stops. It
// returns nil on a clean shutdown (ctx cancelled) or after a one-shot
// subcommand succeeds.
func Run(ctx context.Context, env Env) error {
	if env.service == nil {
		hasService, stripped, err := extractServiceFlag(env.Args)
		if err != nil {
			return usageError(err)
		}
		if hasService {
			return runServiceMode(ctx, env, stripped)
		}
	}

	if len(env.Args) > 0 {
		switch env.Args[0] {
		case "version":
			return printVersion(env)
		case "healthcheck":
			return healthcheck(ctx, env)
		case "ca":
			return printCA(env)
		case "credentials":
			return printCredentials(env)
		case "admin":
			return adminCommand(ctx, env)
		case "backup":
			return backupCommand(ctx, env)
		case "restore":
			return restoreCommand(ctx, env)
		case "audit":
			return auditCommand(ctx, env)
		case "agent":
			return agentCommand(ctx, env)
		case "approve":
			return approveCommand(ctx, env)
		case "approvals":
			return approvalsCommand(ctx, env)
		case "obs":
			return obsCommand(ctx, env)
		case "mcp":
			return mcpCommand(ctx, env)
		case "service":
			return serviceCommand(ctx, env)
		case "doctor":
			return doctorCommand(ctx, env)
		default:
			if like := commandLike(env.Args[0]); like != "" {
				return usageError(fmt.Errorf("there is no command %q: did you mean weistack %s?", env.Args[0], like))
			}
		}
	}

	cfg, help, err := loadConfig(env.Args, env)
	if help {
		return nil
	}
	if err != nil {
		return err
	}
	return serve(ctx, cfg, env)
}

// Injectable hooks for tests.
var newServerIsolationSource = newRealIsolationSource

func serve(ctx context.Context, cfg config.Config, env Env) (err error) {
	log := newLoggerForEnv(cfg, env)
	// The server has one clock: whatever it dates, or waits for, goes by it.
	clock := env.serverClock()

	isoSrc := newServerIsolationSource()
	cfg, iso := startupIsolation(cfg, isoSrc)
	isService := isInstalledService(cfg, isoSrc)
	iso, err = prepareDataDir(cfg, iso, isoSrc, log)
	if err != nil {
		return dataError(err)
	}
	st, err := openStore(cfg)
	if err != nil {
		return dataError(err)
	}
	defer func() {
		// Flushes the on-disk store; report a failed flush if nothing
		// else already went wrong.
		if cerr := st.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("closing store: %w", cerr)
		}
	}()

	gen := ids.New()
	projectID, err := resolveProjectID(cfg, gen)
	if err != nil {
		return dataError(err)
	}

	vlt, err := loadVault(cfg)
	if err != nil {
		return err
	}
	// The audit log closes after everything that records to it has
	// stopped: the HTTP servers (below, before serve returns) and the
	// lifecycle engine (whose deferred stop runs first). Closing writes
	// the last checkpoint.
	auditLog, removeAuditDir, err := openAudit(cfg, vlt, st, log, clock.Now)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := auditLog.Close(); cerr != nil && err == nil {
			err = dataError(fmt.Errorf("closing the audit log: %w", cerr))
		}
		removeAuditDir()
	}()
	if err := recordRestored(ctx, cfg, auditLog); err != nil {
		return err
	}

	// The approval rules in force, from the directory of the
	// administrator's credentials. Without any it writes nothing.
	// Only the installed service looks at root's witness.
	ao := authorityOptions(cfg, isService)
	ao.Log, ao.Now = log, clock.Now
	approvals, err := authority.Open(ao)
	if err != nil {
		return dataError(err)
	}
	if isService {
		warnMissingRootWitness(ao)
	}

	// Faults injected through the admin API reach the lifecycle engine
	// and the server alike. Every task the engine runs records a system
	// event.
	injected := faults.New(clock.Now)
	engine := lifecycle.New(lifecycle.Options{Delay: cfg.LifecycleDelay, Clock: clock, Logger: log, Faults: injected, Audit: auditLog})
	engineCtx, stopEngine := context.WithCancel(context.Background())
	engineDone := make(chan struct{})
	go func() {
		defer close(engineDone)
		engine.Run(engineCtx)
	}()
	defer func() {
		stopEngine()
		<-engineDone
	}()

	objectDir, removeObjectDir, err := objectDataDir(cfg)
	if err != nil {
		return err
	}
	defer removeObjectDir()

	account, err := loadAccount(cfg)
	if err != nil {
		return err
	}
	admin, adminFrom, err := loadAdmin(cfg, log)
	if err != nil {
		return err
	}
	directory := identity.NewDirectory(account, admin)
	directory.SetClock(clock.Now)
	// Services write through the data budget; the server's own uses
	// (reset, dumps, backups) bypass it. The audit log counts toward it
	// but is never refused: a full budget refuses service writes first,
	// and deletes still work so space can be freed.
	data := budget.New(cfg.MaxDataBytes)
	if sized, ok := st.(interface{ Size() int64 }); ok {
		data.Track(sized.Size)
	}
	data.Track(auditLog.Size)
	writers := recorder.NewWriters()
	services, hosted, err := buildServices(ctx, cfg, projectID, objectDir, writers.Store(budget.Store(st, data)), data, engine, gen, log, directory, vlt, auditLog, auditLog)
	if err != nil {
		return err
	}

	dependents, err := approvalListers(services, hosted)
	if err != nil {
		return err
	}

	ca, err := loadCA(cfg, log)
	if err != nil {
		return err
	}
	var lanCA *tlsca.Authority
	if cfg.LAN {
		if lanCA, err = loadLANCA(cfg, log, ca); err != nil {
			return err
		}
	}

	// Validated with the configuration, so compiling cannot fail here.
	bypass := make([]*hostpattern.Pattern, 0, len(cfg.ProxyBypass))
	for _, p := range cfg.ProxyBypass {
		compiled, err := hostpattern.Compile(p)
		if err != nil {
			return err
		}
		bypass = append(bypass, compiled)
	}

	var backups server.Backups
	if db, ok := st.(*store.Bolt); ok {
		backups = &dataBackups{cfg: cfg, db: db, audit: auditLog, bodies: obsOf(services), rules: approvals, log: log, now: clock.Now}
	}
	srv, err := server.New(server.Options{
		Config:          cfg,
		ProjectID:       projectID,
		Logger:          log,
		Store:           st,
		Engine:          engine,
		IDs:             gen,
		Services:        services,
		HostedReporters: hosted,
		ConfigWriters:   writers,
		Directory:       directory,
		Tokens:          tokenChecker(services),
		Permissions:     permissions(services),
		Accounts:        accounts(services),
		Agents:          agentsOf(services),
		Buckets:         bucketsOf(services),
		AgentRate:       cfg.AgentRate,
		Temporary:       temporary(services),
		Faults:          injected,
		Backups:         backups,
		Sealer:          vlt,
		Audit:           auditLog,
		LANCA:           lanCA,
		Isolation:       &iso,
		Now:             clock.Now,
		Approvals:       approvals,
		Dependents:      dependents,
		Proxy: server.ProxyOptions{
			CA: ca, Domains: cfg.ProxyDomains, Bypass: bypass, Passthrough: cfg.ProxyPassthrough,
		},
	})
	if errors.Is(err, server.ErrApprovalsNeedEnforce) {
		return dataError(err)
	}
	if err != nil {
		return err
	}

	// The main listener serves every service; each configured service
	// port gets a listener that serves only that service.
	requireSockets := env.Getenv != nil && env.Getenv("WEISTACK_REQUIRE_SOCKETS") == "1"
	requireLoopback := env.Getenv != nil && env.Getenv("WEISTACK_REQUIRE_LOOPBACK") == "1"

	var (
		listeners    []net.Listener
		inheritedLAN []net.Listener
		pageSockets  []net.Listener
	)
	inherited, err := inheritedSockets(env.Getenv, os.Getpid())
	if err != nil {
		return dataError(err)
	}
	switch {
	case inherited != nil:
		listeners, inheritedLAN, pageSockets, err = validateInheritedSockets(inherited, cfg, netx.HasIPv6Loopback())
		if err != nil {
			closeListenerMap(inherited)
			return dataError(err)
		}
	case requireSockets:
		return dataError(errors.New(errRequireSocketsMessage))
	default:
		listeners, err = listen(ctx, cfg, cfg.Port, requireLoopback, log)
		if err != nil {
			return err
		}
	}
	ln := listeners[0]
	srv.ApproveWith(howToApprove(cfg, env, isService, isoSrc, ln.Addr()))
	servers := []*http.Server{newHTTPServer(srv.Handler(), log)}
	bound := [][]net.Listener{listeners}
	defer func() {
		for _, group := range bound {
			for _, l := range group {
				_ = l.Close()
			}
		}
	}()
	servicePorts := map[string]string{}
	for _, name := range sortedKeys(cfg.ServicePorts) {
		handler, ok := srv.ServiceHandler(name)
		if !ok {
			return fmt.Errorf("service port given for %q, which is not an enabled service", name)
		}
		group, err := listen(ctx, cfg, cfg.ServicePorts[name], requireLoopback, log)
		if err != nil {
			return fmt.Errorf("%s port: %w", name, err)
		}
		servers = append(servers, newHTTPServer(handler, log))
		bound = append(bound, group)
		servicePorts[name] = group[0].Addr().String()
	}

	var lanAddr string
	var lanListener net.Addr
	if cfg.LAN {
		var lanGroup []net.Listener
		if len(inheritedLAN) > 0 {
			lanGroup = make([]net.Listener, 0, len(inheritedLAN))
			for _, l := range inheritedLAN {
				lanGroup = append(lanGroup, wrapLAN(l, cfg, lanCA, ca, log, clock.Now))
			}
		} else {
			lan, err := listenLAN(ctx, cfg, lanCA, ca, log, clock.Now)
			if err != nil {
				return err
			}
			lanGroup = []net.Listener{lan}
		}
		servers = append(servers, newHTTPServer(srv.NetworkHandler(), log))
		bound = append(bound, lanGroup)
		lanAddr, lanListener = lanGroup[0].Addr().String(), lanGroup[0].Addr()
	}
	// After the others, so that it never takes a port that one of them needs.
	page, err := openApprovalPage(ctx, cfg, srv, pagePort{
		inherited: inherited != nil, sockets: pageSockets, required: requireLoopback,
		missing: func() string { return noPageSocket(isService, isoSrc) },
	}, log)
	if err != nil {
		return dataError(err)
	}
	if page != nil {
		servers = append(servers, page.server)
		bound = append(bound, page.listeners)
	}

	log.Info("weistack started",
		"version", version.Version,
		"address", ln.Addr().String(),
		"ipv6_loopback", len(listeners) > 1,
		"service_ports", servicePorts,
		"lan", lanAddr,
		"region", cfg.Region,
		"project_id", projectID,
		"account_id", account.ID,
		// The access key, never the secret key.
		"admin_access_key", admin.AccessKey,
		"admin_credentials", adminFrom,
		"iam", cfg.IAM,
		"persist", cfg.Persist,
		"lifecycle_delay", cfg.LifecycleDelay.String(),
		"services", srv.ServiceNames(),
	)
	warnExposure(log, cfg)
	if cfg.LAN {
		_, port, _ := net.SplitHostPort(lanAddr)
		p, _ := strconv.Atoi(port)
		log.Info("serving other machines over HTTPS (-lan); every request needs valid credentials",
			"address", lanAddr, "urls", lanURLs(p), "clients", cfg.LANClients)
	}
	stdoutTerm := env.isTerminal(env.Stdout)
	// The banner follows its own stderr conditions (C-028-2); the plain block
	// drops its ready and isolation lines only when both are on screen.
	showBanner := shouldShowBanner(env.Stderr, env.Getenv, cfg.Output, env.isTerminal)
	if stdoutTerm && cfg.Output != config.OutputJSON {
		if showBanner {
			printBannerBody(env.Stdout, cfg, ln.Addr().String(), lanAddr, projectID, account, admin)
		} else {
			printBanner(env.Stdout, cfg, iso, ln.Addr().String(), lanAddr, projectID, account, admin)
		}
	}
	if env.OnLAN != nil && lanAddr != "" {
		env.OnLAN(lanListener)
	}
	// Revoked agents are retired once their sessions have expired; the
	// sweep stops before the audit log closes.
	agentsCtx, stopAgents := context.WithCancel(ctx)
	agentsDone := make(chan struct{})
	go func() { defer close(agentsDone); srv.RetireAgents(agentsCtx) }()
	defer func() { stopAgents(); <-agentsDone }()

	// Approvals expire, and changed rules take effect; this too records
	// to the audit log, and stops before it closes.
	approvalsCtx, stopApprovals := context.WithCancel(ctx)
	approvalsDone := make(chan struct{})
	go func() { defer close(approvalsDone); srv.RunApprovals(approvalsCtx) }()
	defer func() { stopApprovals(); <-approvalsDone }()

	// The Config recorder captures changes on its triggers and sweep; it
	// stops before the store closes.
	if !env.noRecorder {
		recorderCtx, stopRecorder := context.WithCancel(ctx)
		recorderDone := make(chan struct{})
		go func() { defer close(recorderDone); srv.RunRecorder(recorderCtx) }()
		defer func() { stopRecorder(); <-recorderDone }()
	}

	if smnSvc := smnOf(services); smnSvc != nil {
		stopSMN := smnSvc.Start(ctx, smnRuntime(ln.Addr(), lanAddr, cfg.LAN, bound, []*tlsca.Authority{ca, lanCA}, auditLog, injected))
		defer stopSMN()
	}

	// Start-up leaves garbage (parsed catalogues, migrations, compiled
	// patterns, system cert pool) that Go does not collect while the
	// server idles, so an idle emulator would hold it for minutes. Return
	// it now: idle memory is then what WeiStack keeps, and it is the same
	// from run to run.
	debug.FreeOSMemory()
	setGCPace(env.Getenv, debug.SetGCPercent)
	if env.OnReady != nil {
		env.OnReady(ln.Addr())
	}

	serveErr := make(chan error, 8)
	for i, group := range bound {
		for _, l := range group {
			go func() { serveErr <- servers[i].Serve(l) }()
		}
	}

	if showBanner {
		bannerCtx, stopBanner := context.WithCancel(ctx)
		bannerDone := make(chan struct{})
		go func() {
			defer close(bannerDone)
			var h bannerHooks
			if env.banner != nil {
				h = *env.banner
			}
			if h.onDone != nil {
				defer h.onDone()
			}
			writeStartupBanner(bannerCtx, env, h, bannerSpec{
				Version:    version.Version,
				StatusLine: "ready on http://" + ln.Addr().String(),
				DetailLine: isolationBannerLine(iso),
			}, true)
		}()
		defer func() {
			stopBanner()
			t := time.NewTimer(bannerShutdownWait)
			defer t.Stop()
			select {
			case <-bannerDone:
			case <-t.C:
			}
		}()
	} else if env.banner != nil && env.banner.onDone != nil {
		env.banner.onDone()
	}

	select {
	case err := <-serveErr:
		return fmt.Errorf("serving: %w", err)
	case <-ctx.Done():
	}

	// Graceful shutdown: stop accepting, let in-flight requests finish.
	log.Info("shutting down", "timeout", cfg.ShutdownTimeout.String())
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.ShutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Warn("proxy tunnels did not drain", "error", err)
	}
	for _, hs := range servers {
		if err := hs.Shutdown(shutdownCtx); err != nil {
			for _, other := range servers {
				_ = other.Close()
			}
			return fmt.Errorf("shutdown did not finish within %s: %w", cfg.ShutdownTimeout, err)
		}
	}
	log.Info("stopped")
	return nil
}

// permissions returns the service that says what principals may do:
// IAM, if it is among services.
func permissions(services []server.Service) authz.Provider {
	for _, svc := range services {
		if p, ok := svc.(authz.Provider); ok {
			return p
		}
	}
	return nil
}

// accounts returns the service that manages added accounts: IAM, if it
// is among services.
func temporary(services []server.Service) auth.TemporaryResolver {
	for _, svc := range services {
		if t, ok := svc.(auth.TemporaryResolver); ok {
			return t
		}
	}
	return nil
}

func accounts(services []server.Service) server.Accounts {
	for _, svc := range services {
		if a, ok := svc.(server.Accounts); ok {
			return a
		}
	}
	return nil
}

func agentsOf(services []server.Service) server.Agents {
	for _, svc := range services {
		if a, ok := svc.(server.Agents); ok {
			return a
		}
	}
	return nil
}

func bucketsOf(services []server.Service) server.BucketAdopter {
	for _, svc := range services {
		if b, ok := svc.(server.BucketAdopter); ok {
			return b
		}
	}
	return nil
}

func obsOf(services []server.Service) *obs.Service {
	for _, svc := range services {
		if s, ok := svc.(*obs.Service); ok {
			return s
		}
	}
	return nil
}

func smnOf(services []server.Service) *smn.Service {
	for _, svc := range services {
		if s, ok := svc.(*smn.Service); ok {
			return s
		}
	}
	return nil
}

func smnRuntime(mainAddr net.Addr, lanAddr string, lan bool, bound [][]net.Listener, cas []*tlsca.Authority, auditLog audit.Sink, faults lifecycle.FaultInjector) smn.Runtime {
	baseURL := "http://127.0.0.1/smn"
	if host, port, err := net.SplitHostPort(mainAddr.String()); err == nil {
		if host == "" || host == "0.0.0.0" || host == "::" {
			host = "127.0.0.1"
		}
		baseURL = "http://" + net.JoinHostPort(host, port) + "/smn"
	}
	if lan && lanAddr != "" {
		if _, pStr, err := net.SplitHostPort(lanAddr); err == nil {
			if p, err := strconv.Atoi(pStr); err == nil {
				if urls := lanURLs(p); len(urls) > 0 {
					baseURL = urls[0] + "/smn"
				}
			}
		}
	}
	var own []netip.AddrPort
	for _, group := range bound {
		for _, l := range group {
			if ap, ok := l.Addr().(*net.TCPAddr); ok && ap.Port >= 0 && ap.Port <= 65535 {
				if addr, ok := netip.AddrFromSlice(ap.IP); ok {
					own = append(own, netip.AddrPortFrom(addr.Unmap(), uint16(ap.Port)))
				}
			}
		}
	}
	// Read at the first HTTPS delivery: few emulators make one, and the
	// system's roots cost every start megabytes to parse.
	roots := sync.OnceValue(func() *x509.CertPool {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		for _, ca := range cas {
			if ca != nil {
				pool.AppendCertsFromPEM(ca.CertPEM())
			}
		}
		return pool
	})
	return smn.Runtime{
		BaseURL: baseURL,
		Own:     own,
		RootCAs: roots,
		Audit:   auditLog,
		Faults:  faults,
	}
}

// tokenChecker returns the service that validates IAM tokens: IAM, if
// it is among services.
func tokenChecker(services []server.Service) auth.TokenChecker {
	for _, svc := range services {
		if tc, ok := svc.(auth.TokenChecker); ok {
			return tc
		}
	}
	return nil
}

// buildServices constructs every emulated service. New services are
// added here. They go by the engine's clock.
func buildServices(
	ctx context.Context, cfg config.Config, projectID, objectDir string,
	st store.Store, data *budget.Budget, engine *lifecycle.Engine, gen *ids.Generator, log *slog.Logger, directory *identity.Directory,
	vlt *vault.Vault, trail audit.Reader, sink audit.Sink,
) ([]server.Service, map[string][]inventory.Reporter, error) {
	// No request writes before its permission is decided.
	st = authz.GuardStore(st)
	clock := engine.Clock()
	// KMS keys encrypt for OBS, ECS disks and RDS: it comes first.
	kmsSvc, err := kms.New(kms.Deps{
		Quotas: cfg.Quotas,
		Store:  st, Logger: log, IDs: gen, Vault: vlt, Directory: directory,
		DefaultRegion: cfg.Region, DefaultProjectID: projectID, Now: clock.Now,
	})
	if err != nil {
		return nil, nil, err
	}
	csmsSvc, err := csms.New(csms.Deps{
		Store: st, IDs: gen, Engine: engine, Logger: log, Vault: vlt,
		Keys: kmsSvc, Quotas: cfg.Quotas, Directory: directory, Clock: clock.Now,
	})
	if err != nil {
		return nil, nil, err
	}
	kmsSvc.Extend(csmsSvc.KMSExtension())
	if err := csmsSvc.Resume(ctx); err != nil {
		return nil, nil, err
	}
	vpcSvc, err := vpc.New(vpc.Deps{Quotas: cfg.Quotas, Store: st, Engine: engine, IDs: gen, Logger: log, Now: clock.Now})
	if err != nil {
		return nil, nil, err
	}
	// With persistence on, finish transitions interrupted by the last stop.
	if err := vpcSvc.Resume(ctx); err != nil {
		return nil, nil, err
	}

	eipSvc, err := eip.New(eip.Deps{Quotas: cfg.Quotas, Store: st, Engine: engine, IDs: gen, Logger: log, Ports: vpcSvc, MaxPerProject: cfg.EIPMaxPerProject, Now: clock.Now})
	if err != nil {
		return nil, nil, err
	}
	vpcSvc.Extend(eipSvc)

	imsSvc, err := ims.New(ims.Deps{
		Quotas: cfg.Quotas,
		Store:  st, Engine: engine, IDs: gen, Logger: log,
		DefaultProjectID: projectID, SeedDir: cfg.SeedDir, Now: clock.Now,
	})
	if err != nil {
		return nil, nil, err
	}
	if err := imsSvc.Resume(ctx); err != nil {
		return nil, nil, err
	}

	evsSvc, err := evs.New(evs.Deps{
		Quotas: cfg.Quotas,
		Store:  st, Engine: engine, IDs: gen, Logger: log, Images: imsSvc, Keys: kmsSvc, Now: clock.Now,
	})
	if err != nil {
		return nil, nil, err
	}
	if err := evsSvc.Resume(ctx); err != nil {
		return nil, nil, err
	}

	ecsSvc, err := ecs.New(ecs.Deps{
		Quotas: cfg.Quotas,
		Store:  st, Engine: engine, IDs: gen, Logger: log, Vault: vlt, SeedDir: cfg.SeedDir,
		Network: vpcSvc, EIPs: eipSvc, Images: imsSvc, Volumes: evsSvc, Keys: kmsSvc,
		Quota: ecs.Quota{Servers: cfg.ECSMaxServers, VCPUs: cfg.ECSMaxVCPUs},
		Now:   clock.Now,
	})
	if err != nil {
		return nil, nil, err
	}
	if err := ecsSvc.Resume(ctx); err != nil {
		return nil, nil, err
	}
	evsSvc.SetServers(ecsSvc)
	// IMS makes images of ECS servers; ECS reads IMS images. The cycle
	// is closed here, after both exist.
	imsSvc.SetServers(ecsSvc)
	// VPC shows the NICs of ECS servers as ports.
	vpcSvc.SetPorts(ecsSvc)

	kpsSvc, err := kps.New(kps.Deps{
		Store: st, IDs: gen, Engine: engine, Logger: log, Vault: vlt,
		Keys: kmsSvc, Servers: ecsSvc, Directory: directory, Clock: clock.Now,
	})
	if err != nil {
		return nil, nil, err
	}
	if err := kpsSvc.Resume(ctx); err != nil {
		return nil, nil, err
	}
	ecsSvc.SetKeypairs(kpsSvc)
	kmsSvc.Extend(kpsSvc.KMSExtension())

	natSvc, err := nat.New(nat.Deps{Quotas: cfg.Quotas, Store: st, Engine: engine, IDs: gen, Logger: log, VPC: vpcSvc, EIPs: eipSvc, Now: clock.Now})
	if err != nil {
		return nil, nil, err
	}
	if err := natSvc.Resume(ctx); err != nil {
		return nil, nil, err
	}
	vpcSvc.Extend(natSvc.VPCExtension())

	elbSvc, err := elb.New(elb.Deps{Quotas: cfg.Quotas, Store: st, IDs: gen, Logger: log, Vault: vlt, VPC: vpcSvc, EIPs: eipSvc, Servers: ecsSvc, Now: clock.Now})
	if err != nil {
		return nil, nil, err
	}
	vpcSvc.Extend(elbSvc.VPCExtension())

	var iamSvc *iam.Service // made below
	obsSvc, err := obs.New(obs.Deps{
		Quotas: cfg.Quotas, Store: st, IDs: gen, Logger: log, DataDir: objectDir, Keys: kmsSvc, Budget: data,
		AccountOf: func(ak string) (string, bool) { p, ok := directory.Lookup(ak); return p.AccountID, ok },
		KeyHeld:   func(r store.Reader, ak string) (bool, error) { return iamSvc.KeyHeld(r, ak) },
		Now:       clock.Now,
	})
	if err != nil {
		return nil, nil, err
	}

	rdsSvc, err := rds.New(rds.Deps{
		Quotas: cfg.Quotas,
		Store:  st, Engine: engine, IDs: gen, Logger: log, Network: vpcSvc, Keys: kmsSvc, MaxInstances: cfg.RDSMaxInstances, Now: clock.Now,
	})
	if err != nil {
		return nil, nil, err
	}
	if err := rdsSvc.Resume(ctx); err != nil {
		return nil, nil, err
	}
	iamSvc, err = iam.New(iam.Deps{
		Quotas: cfg.Quotas,
		IDs:    gen, Vault: vlt,
		Store: st, Logger: log, Directory: directory, DefaultRegion: cfg.Region, DefaultProjectID: projectID,
		AgentTrip: cfg.AgentTrip, AgentTripWindow: cfg.AgentTripWindow, Now: clock.Now,
	})
	if err != nil {
		return nil, nil, err
	}
	if err := iamSvc.Resume(ctx); err != nil {
		return nil, nil, err
	}
	stsSvc, err := sts.New(log, directory, vlt, iamSvc)
	if err != nil {
		return nil, nil, err
	}
	epsSvc, err := eps.New(log, clock.Now())
	if err != nil {
		return nil, nil, err
	}
	var smnAllow []*hostpattern.Pattern
	for _, raw := range cfg.SMNAllow {
		p, err := hostpattern.Compile(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("smn allow: %w", err)
		}
		smnAllow = append(smnAllow, p)
	}
	smnSvc, err := smn.New(smn.Deps{
		Store: st, IDs: gen, Logger: log, Vault: vlt, Quotas: cfg.Quotas, Directory: directory, Allow: smnAllow, Clock: clock,
	})
	if err != nil {
		return nil, nil, err
	}
	// CTS reads the audit log; it never writes to it.
	ctsSvc, err := cts.New(cts.Deps{
		Store: st, Logger: log, Log: trail, Vault: vlt, Accounts: directory,
		IDs: gen, Quotas: cfg.Quotas, Buckets: ctsBuckets{obsSvc}, Topics: smnSvc, Keys: kmsSvc, Now: clock.Now,
	})
	if err != nil {
		return nil, nil, err
	}
	rmsSvc, err := rms.New(rms.Deps{
		Logger: log, Accounts: directory, ProjectOwner: iamSvc.ProjectOwner,
		Buckets: obsSvc, Topics: smnSvc, Agencies: iamSvc, Region: cfg.Region,
		Publisher: smnSvc, Trust: iamSvc, Audit: sink,
		Objects: obsSvc, KeylessBuckets: cfg.IAM != config.IAMEnforce, SnapshotInterval: cfg.ConfigSnapshotInterval,
		ChunkInterval: cfg.ConfigNotificationInterval, IDs: gen, Now: clock.Now,
	})
	if err != nil {
		return nil, nil, err
	}
	hosted := map[string][]inventory.Reporter{
		"vpc": {eipSvc},
		"kms": {kpsSvc, csmsSvc},
	}
	return []server.Service{vpcSvc, natSvc, elbSvc, imsSvc, ecsSvc, evsSvc, obsSvc, rdsSvc, iamSvc, stsSvc, epsSvc, kmsSvc, ctsSvc, smnSvc, rmsSvc}, hosted, nil
}

// approvalListers asks every service what goes with its calls, those too
// that are served under another one's name. An action has one lister.
func approvalListers(services []server.Service, hosted map[string][]inventory.Reporter) (map[string]approval.Lister, error) {
	all := make([]any, 0, len(services)+len(hosted))
	for _, svc := range services {
		all = append(all, svc)
	}
	for _, name := range slices.Sorted(maps.Keys(hosted)) {
		for _, svc := range hosted[name] {
			all = append(all, svc)
		}
	}
	out := map[string]approval.Lister{}
	for _, svc := range all {
		l, ok := svc.(approval.DependentLister)
		if !ok {
			continue
		}
		for action, list := range l.ApprovalListers() {
			if _, known := actions.Lookup(action); !known || list == nil {
				return nil, fmt.Errorf("%T lists what goes with %q, which is no action or has no lister", svc, action)
			}
			if out[action] != nil {
				return nil, fmt.Errorf("two services list what goes with %s: %T is the second", action, svc)
			}
			out[action] = list
		}
	}
	return out, nil
}

// ctsBuckets is OBS as CTS's trackers use it.
type ctsBuckets struct{ obs *obs.Service }

func (b ctsBuckets) BucketAccount(ctx context.Context, name string) (string, bool, error) {
	return b.obs.BucketAccount(ctx, name)
}

func (b ctsBuckets) CanCreateBucket(ctx context.Context, owner, name string) (bool, error) {
	return b.obs.CanCreateBucket(ctx, owner, name)
}

func (b ctsBuckets) CreateBucket(ctx context.Context, owner, region, name string) error {
	_, err := b.obs.CreateBucket(ctx, owner, region, name)
	return err
}

func (b ctsBuckets) BucketEntry(ctx context.Context, name, of string) (approval.Target, bool, error) {
	return b.obs.BucketEntry(ctx, name, of)
}

// objectDataDir returns the directory for OBS object bodies and a
// function to call at exit. With persistence the bodies live beside the
// database; without it they go to a temporary directory that is removed
// when the emulator stops, like the rest of its in-memory state.
func objectDataDir(cfg config.Config) (dir string, cleanup func(), err error) {
	if cfg.Persist {
		return filepath.Join(cfg.DataDir, objectsDir), func() {}, nil
	}
	dir, err = os.MkdirTemp("", "weistack-objects-")
	if err != nil {
		return "", nil, fmt.Errorf("creating a temporary directory for object data: %w", err)
	}
	return dir, func() { _ = os.RemoveAll(dir) }, nil
}

// tlsDir returns where the local CA lives: the configured directory,
// else the user's config directory. It does not depend on -persist, so
// clients that trust the CA keep working whichever way WeiStack runs; the
// image keeps its CA in its volume by setting WEISTACK_TLS_DIR.
func tlsDir(cfg config.Config) string {
	if cfg.TLSDir != "" {
		return cfg.TLSDir
	}
	if dir, err := os.UserConfigDir(); err == nil {
		return filepath.Join(dir, "weistack", "tls")
	}
	return ""
}

// loadCA loads the local CA. When the default location is unusable the
// CA lives in memory instead: interception still works, but clients
// that trust the CA must fetch it again after every start.
func loadCA(cfg config.Config, log *slog.Logger) (*tlsca.Authority, error) {
	dir := tlsDir(cfg)
	ca, err := tlsca.Load(dir, cfg.ProxyDomains...)
	if err == nil {
		checkCA(log, cfg, ca, dir)
		return ca, nil
	}
	if cfg.TLSDir != "" {
		return nil, dataError(err) // an explicit choice must work
	}
	log.Warn("using an in-memory CA", "error", err)
	return tlsca.Load("", cfg.ProxyDomains...)
}

// rotateFix is the fix for a CA that must be replaced.
const rotateFix = "run weistack ca rotate, restart WeiStack, and trust the new CA (weistack ca) in place of the old one"

// checkCA warns about a CA that can sign for any name, created before
// v0.3, or for intranet names and private addresses, created before v0.7,
// and about proxy domains the CA cannot sign for, which were added after
// it was created.
func checkCA(log *slog.Logger, cfg config.Config, ca *tlsca.Authority, dir string) {
	rotate := rotateFix
	if !ca.Constrained() {
		log.Warn("the local CA was created before v0.3 and can sign for any name: whoever obtains its key could impersonate any site to clients that trust it",
			"ca", filepath.Join(dir, tlsca.CertFile), "fix", rotate)
		return
	}
	if ca.Broad(cfg.ProxyDomains...) {
		log.Warn("the local CA was created before v0.7 and can sign for local names and private addresses: whoever obtains its key could impersonate intranet services to clients that trust it",
			"ca", filepath.Join(dir, tlsca.CertFile), "fix", rotate)
	}
	for _, d := range cfg.ProxyDomains {
		if !ca.Permits(d) {
			log.Warn("the local CA cannot sign for a proxy domain, so clients will refuse WeiStack's certificates for it",
				"domain", d, "fix", rotate)
		}
	}
}

type caOutput struct {
	Path           string `json:"path"`
	CertificatePEM string `json:"certificate_pem"`
}

// printCA writes the local CA certificate to stdout, for clients that
// verify TLS: the proxy CA's, or with -lan the certificate other machines
// trust for -lan's listener. "weistack ca rotate" replaces the CAs.
func printCA(env Env) error {
	cfg, rest, help, err := loadConfigArgs(env.Args[1:], env)
	if help {
		return nil
	}
	if err != nil {
		return err
	}
	if len(rest) > 0 && rest[0] == "rotate" {
		return rotateCA(env, cfg, rest[1:])
	}
	if len(rest) > 0 {
		return usageError(fmt.Errorf("usage: weistack ca [-lan] | weistack ca rotate [proxy|lan]; unexpected argument %q", rest[0]))
	}
	dir := tlsDir(cfg)
	if dir == "" {
		return dataError(errors.New("no directory for the CA: set -tls-dir"))
	}
	ca, err := tlsca.Load(dir, cfg.ProxyDomains...)
	if err != nil {
		return dataError(err)
	}
	path := filepath.Join(dir, tlsca.CertFile)
	if cfg.LAN {
		// The same CA the server presents on -lan.
		if ca, err = loadLANCA(cfg, slog.New(slog.DiscardHandler), ca); err != nil {
			return err
		}
		if tlsca.Exists(dir, true) {
			path = filepath.Join(dir, tlsca.LANCertFile)
		}
	}
	if cfg.Output == config.OutputJSON {
		return writeJSON(env.Stdout, caOutput{Path: path, CertificatePEM: string(ca.CertPEM())})
	}
	fmt.Fprintf(env.Stderr, "WeiStack CA certificate, from %s\n", path)
	_, err = env.Stdout.Write(ca.CertPEM())
	return err
}

type rotateOutput struct {
	Rotated []caOutput `json:"rotated"`
}

// rotateCA replaces the proxy CA, the LAN CA or both (the default) with
// new ones, for the names a new CA has today. The old keys are deleted:
// clients must trust the new certificates in place of the old ones, and a
// running WeiStack keeps the old CAs until it restarts.
func rotateCA(env Env, cfg config.Config, args []string) error {
	which := "all"
	if len(args) > 1 {
		return usageError(fmt.Errorf("usage: weistack ca rotate [proxy|lan]; unexpected argument %q", args[1]))
	}
	if len(args) == 1 {
		which = args[0]
	}
	if which != "all" && which != "proxy" && which != "lan" {
		return usageError(fmt.Errorf("usage: weistack ca rotate [proxy|lan]; %q is neither", which))
	}
	dir := tlsDir(cfg)
	if dir == "" {
		return dataError(errors.New("no directory for the CA: set -tls-dir"))
	}
	var out rotateOutput
	if which != "lan" {
		ca, err := tlsca.Rotate(dir, cfg.ProxyDomains...)
		if err != nil {
			return dataError(err)
		}
		out.Rotated = append(out.Rotated, caOutput{Path: filepath.Join(dir, tlsca.CertFile), CertificatePEM: string(ca.CertPEM())})
	}
	if which != "proxy" {
		ca, err := tlsca.RotateLAN(dir, lanNames(cfg))
		if err != nil {
			return dataError(err)
		}
		out.Rotated = append(out.Rotated, caOutput{Path: filepath.Join(dir, tlsca.LANCertFile), CertificatePEM: string(ca.CertPEM())})
	}
	if cfg.Output == config.OutputJSON {
		return writeJSON(env.Stdout, out)
	}
	for _, r := range out.Rotated {
		fmt.Fprintf(env.Stdout, "New CA: %s\n", r.Path)
	}
	fmt.Fprintln(env.Stdout, "Restart WeiStack, then trust the new certificates in place of the old ones: weistack ca for this machine, weistack ca -lan for other machines.")
	return nil
}

func newHTTPServer(h http.Handler, log *slog.Logger) *http.Server {
	return &http.Server{
		Handler: h,
		// Guards against slow-header connections. There is deliberately
		// no overall read/write timeout: object uploads and downloads
		// may legitimately take minutes.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// listen opens the listeners for one port. The first is always the
// configured host. When that is the default IPv4 loopback, the IPv6
// loopback is opened on the same port as well, because many systems
// resolve "localhost" and "{service}.localhost" to ::1. That second
// listener is best effort unless requireLoopback is set and the host
// has an IPv6 loopback address.
func listen(ctx context.Context, cfg config.Config, port int, requireLoopback bool, log *slog.Logger) ([]net.Listener, error) {
	return listenWithIPv6(ctx, cfg, port, requireLoopback, netx.HasIPv6Loopback, log)
}

func listenWithIPv6(ctx context.Context, cfg config.Config, port int, requireLoopback bool, hasIPv6 func() bool, log *slog.Logger) ([]net.Listener, error) {
	var lc net.ListenConfig
	primary, err := lc.Listen(ctx, "tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("listening: %w", err)
	}
	listeners := []net.Listener{primary}
	if cfg.Host != config.DefaultHost {
		return listeners, nil
	}

	tcp, ok := primary.Addr().(*net.TCPAddr)
	if !ok {
		return listeners, nil
	}
	v6, err := lc.Listen(ctx, "tcp6", net.JoinHostPort("::1", strconv.Itoa(tcp.Port)))
	if err != nil {
		if requireLoopback && hasIPv6() {
			_ = primary.Close()
			return nil, fmt.Errorf("listening on [::1]:%d: %w", tcp.Port, err)
		}
		log.Debug("not listening on the IPv6 loopback", "error", err)
		return listeners, nil
	}
	return append(listeners, v6), nil
}

// isTerminal reports whether w is a terminal, where a person rather than
// a log collector reads the output.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// warnExposure says when other machines can reach WeiStack, or reach
// other hosts through it.
func warnExposure(log *slog.Logger, cfg config.Config) {
	if !cfg.Loopback() && cfg.IAM != config.IAMEnforce {
		log.Warn("WeiStack listens beyond this machine and accepts any credentials: whoever can reach it can change or delete everything in it",
			"host", cfg.Host, "fix", "listen on 127.0.0.1, publish a container's port as 127.0.0.1:8780:8780, or use -iam=enforce")
	}
	if cfg.ProxyPassthrough == "all" {
		log.Warn("any client may tunnel to other hosts through WeiStack (-proxy-passthrough all)",
			"fix", "use -proxy-passthrough loopback unless other machines need it")
	}
}

// printBanner tells a person at a terminal how to use the emulator that
// just started. Logs carry the same facts for machines.
func printBanner(w io.Writer, cfg config.Config, iso server.IsolationView, addr, lanAddr, projectID string, account identity.Account, admin identity.Credentials) {
	fmt.Fprintf(w, "\n  WeiStack %s is ready on http://%s\n", version.Version, addr)
	fmt.Fprintf(w, "  %s\n", isolationBannerLine(iso))
	printBannerBody(w, cfg, addr, lanAddr, projectID, account, admin)
}

// printBannerBody prints the plain-text details block without the ready and
// isolation lines that the visual banner already shows on stderr.
func printBannerBody(w io.Writer, cfg config.Config, addr, lanAddr, projectID string, account identity.Account, admin identity.Credentials) {
	base := "http://" + addr
	project := "new on every start; -persist keeps it"
	if cfg.Persist {
		project = "kept in " + cfg.DataDir
	}
	fmt.Fprintln(w)
	trust := trustCALines(bannerShell, base)
	for _, line := range [][2]string{
		{"Project ID", projectID + "  (" + project + ")"},
		{"Account", account.Name + "  " + account.ID},
		{"Admin keys", admin.AccessKey + "  (secret: weistack credentials)"},
		{"Credentials", credentialsLine(cfg)},
		{"As a proxy", proxyLine(bannerShell, base)},
		{"Trust its CA", trust[0]},
		{"", trust[1]},
		{"Directly", base + "/vpc/v1/" + projectID + "/vpcs, or /ecs, /ims, /evs, /obs, /rds"},
		{"Guide", "https://github.com/victor-akande/weistack/blob/main/docs/getting-started.md"},
	} {
		if line[0] == "" && line[1] == "" {
			continue
		}
		fmt.Fprintf(w, "    %-14s%s\n", line[0], line[1])
	}
	if lanAddr != "" {
		_, port, _ := net.SplitHostPort(lanAddr)
		p, _ := strconv.Atoi(port)
		urls := lanURLs(p)
		if len(urls) == 0 {
			urls = []string{"https://<this machine>:" + port}
		}
		fmt.Fprintf(w, "\n    %-14s%s\n", "Network", strings.Join(urls, "  "))
		fmt.Fprintf(w, "    %-14s%s\n", "", "HTTPS with the CA above; every request needs valid credentials (-lan)")
	}
	fmt.Fprintln(w)
}

// bannerShell is the shell the banner writes its commands for: PowerShell
// on Windows, where export and curl -o do not work, a POSIX shell elsewhere.
var bannerShell = defaultBannerShell(runtime.GOOS)

func defaultBannerShell(goos string) string {
	if goos == "windows" {
		return "powershell"
	}
	return "posix"
}

// proxyLine is the command that points a client at WeiStack as its proxy.
func proxyLine(shell, base string) string {
	if shell == "powershell" {
		return `$env:HTTPS_PROXY = "` + base + `"`
	}
	return "export HTTPS_PROXY=" + base
}

// trustCALines are the commands that download WeiStack's CA and, on
// Windows, trust it for the current user (docs/getting-started.md says how
// to remove it again). The second line is empty when one command does it.
func trustCALines(shell, base string) [2]string {
	if shell == "powershell" {
		return [2]string{
			"Invoke-WebRequest " + base + "/_weistack/ca -OutFile weistack-ca.pem -UseBasicParsing",
			"Import-Certificate weistack-ca.pem -CertStoreLocation Cert:\\CurrentUser\\Root",
		}
	}
	return [2]string{"curl -o weistack-ca.pem " + base + "/_weistack/ca", ""}
}

// credentialsLine says how the banner's emulator treats credentials.
func credentialsLine(cfg config.Config) string {
	if cfg.IAM == config.IAMEnforce {
		return "enforced: every request needs a valid signature or IAM token (-iam=enforce)"
	}
	return "any accepted (-iam=enforce checks them)"
}

func newLogger(cfg config.Config, w io.Writer) *slog.Logger {
	return buildLogger(cfg, w, isTerminal(w), os.Getenv)
}

func openStore(cfg config.Config) (store.Store, error) {
	if !cfg.Persist {
		return store.NewMemory(), nil
	}
	return store.OpenBolt(filepath.Join(cfg.DataDir, databaseFile))
}

var projectIDRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// resolveProjectID returns the configured project ID, or generates one.
// With persistence on, a generated ID is saved so it survives restarts
// and clients configured against it keep working.
func resolveProjectID(cfg config.Config, gen *ids.Generator) (string, error) {
	if cfg.ProjectID != "" {
		return cfg.ProjectID, nil
	}
	if !cfg.Persist {
		return gen.Hex32(), nil
	}

	path := filepath.Join(cfg.DataDir, projectIDFile)
	raw, err := os.ReadFile(path) //nolint:gosec // path is the operator-chosen data directory
	switch {
	case err == nil:
		id := strings.TrimSpace(string(raw))
		if !projectIDRE.MatchString(id) {
			return "", fmt.Errorf("%s does not contain a valid project ID; delete it to generate a new one", path)
		}
		return id, nil
	case !errors.Is(err, os.ErrNotExist):
		return "", fmt.Errorf("reading project ID: %w", err)
	}

	id := gen.Hex32()
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return "", fmt.Errorf("creating data directory: %w", err)
	}
	if err := os.WriteFile(path, []byte(id+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("saving project ID: %w", err)
	}
	return id, nil
}

// healthcheck probes a running emulator and fails unless it is healthy.
// It exists because the distroless image has no curl or shell for a
// Docker HEALTHCHECK to use.
func healthcheck(ctx context.Context, env Env) error {
	cfg, help, err := loadConfig(env.Args[1:], env)
	if help {
		return nil
	}
	if err != nil {
		return err
	}
	url := "http://" + net.JoinHostPort(clientHost(cfg), strconv.Itoa(cfg.Port)) + "/_weistack/health"

	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return unreachableError(fmt.Errorf("healthcheck: %w", err))
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<16))
	if err != nil {
		return fmt.Errorf("healthcheck: reading response: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		return apiError(res.StatusCode, body, res.Header.Get(apierr.HintHeader),
			fmt.Errorf("healthcheck: %s returned %s", url, res.Status))
	}
	if cfg.Output == config.OutputJSON {
		if len(body) > 0 && body[len(body)-1] != '\n' {
			body = append(body, '\n')
		}
		_, err = env.Stdout.Write(body)
		return err
	}
	fmt.Fprintln(env.Stdout, "ok")
	return nil
}
