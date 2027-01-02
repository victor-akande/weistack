// Package server is WeiStack's HTTP front door. One listener serves
// every emulated service; requests are routed to a service by Host header
// ({service}.{region}.myhuaweicloud.com), falling back to a path prefix
// (/{service}/...). Emulator admin endpoints live under /_weistack.
package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/faults"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/recorder"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/tlsca"
)

// Service is one emulated Huawei Cloud service.
type Service interface {
	// Name is the service's endpoint label and path prefix, for example
	// "vpc" for vpc.{region}.myhuaweicloud.com and /vpc/...
	Name() string
	// Version describes the API versions served, for example "v1, v3".
	Version() string
	// Routes registers the service's handlers. Paths are exactly those
	// of the real API (the /{service} prefix is already stripped).
	// Unmatched requests get a NotImplemented error unless the service
	// installs its own NotFound handler.
	Routes(r chi.Router)
}

// Resetter is implemented by services that must rebuild state, such as
// seeded public images, after POST /_weistack/reset wipes the store.
type Resetter interface {
	Reset(ctx context.Context) error
}

// BodyLimiter is implemented by services that need a request body limit
// other than the configured default. Zero means unlimited (OBS uploads).
type BodyLimiter interface {
	MaxBodyBytes() int64
}

// Options are the dependencies of a Server.
type Options struct {
	Config config.Config
	// ProjectID is the resolved default project (Config.ProjectID may be
	// empty, meaning "generate").
	ProjectID string
	Logger    *slog.Logger
	Store     store.Store
	Engine    *lifecycle.Engine
	IDs       *ids.Generator
	// Services are all compiled-in services; Config.Services selects
	// which of them are enabled.
	Services []Service
	// Proxy configures the main listener as an HTTP(S) proxy for the
	// emulated domains. The zero value disables HTTPS interception.
	Proxy ProxyOptions
	// Directory resolves access keys to their principals. Nil treats
	// every key as unknown, as in v0.1.
	Directory *identity.Directory
	// Tokens validates IAM tokens when credentials are enforced.
	Tokens auth.TokenChecker
	// Permissions says what principals may do when credentials are
	// enforced (IAM). Nil denies every principal but the administrator.
	Permissions authz.Provider
	// Sealer encrypts the explanations of permission denials.
	Sealer authz.Sealer
	// Accounts manages the accounts besides the primary one (IAM). Nil
	// leaves the admin API without /_weistack/accounts.
	Accounts Accounts
	// Agents keeps AI agents' identities (IAM). Nil leaves the admin API
	// without /_weistack/agents.
	Agents Agents
	// Buckets adopts OBS buckets made without a known key (OBS). Nil
	// leaves the admin API without /_weistack/obs/adopt.
	Buckets BucketAdopter
	// AgentRate is how many requests per second each AI agent may make,
	// with a burst of twice that; 0 is no limit (#202).
	AgentRate int
	// Temporary resolves temporary credentials (IAM). Nil treats them
	// as unknown keys.
	Temporary auth.TemporaryResolver
	// Faults are the failures injected through /_weistack/faults; the
	// lifecycle engine should share them. Nil leaves the API out.
	Faults *faults.Registry
	// Backups archive the persisted data (-persist): for
	// /_weistack/backup, and before every reset. Nil leaves both out.
	Backups Backups
	// Now defaults to time.Now; enforcement checks signing times with it.
	Now func() time.Time
	// Audit takes an event for every request. Nil keeps nothing
	// (audit.Discard). When it is also an AuditReader (an *audit.Log
	// is), GET /_weistack/audit reads it.
	Audit audit.Sink
	// HostedReporters report the resources of services that are served
	// on another service's host rather than mounted themselves (EIP on
	// VPC's, KPS and CSMS on KMS's), keyed by that host's name. They are
	// read only while the host is enabled. A mounted service that reports
	// its resources must not be listed here too: the inventory refuses a
	// resource reported twice.
	HostedReporters map[string][]inventory.Reporter
	// ConfigWriters know which request made each change, for Config's
	// history; nil leaves its items without request IDs.
	ConfigWriters *recorder.Writers
	// LANCA is the CA of -lan's listener, served at /_weistack/lan-ca;
	// nil without -lan.
	LANCA *tlsca.Authority
	// Approvals gives the approval rules in force. Nil: there are none.
	Approvals ApprovalSource
	// Dependents list what goes with a call, by its action, so that a
	// person sees it. Without one, a call that takes something along
	// cannot be approved.
	Dependents map[string]approval.Lister
	// Isolation is the server's start-up isolation view, reported in
	// GET /_weistack/health. When nil, ServerView is derived from Config.IAM
	// and SeparatedUser is false.
	Isolation *IsolationView
}

// addTagLookups registers the tag lookups of a service that has tagged
// resources (authz.TagLookuper). Two services may not register the same
// source.
func (s *Server) addTagLookups(name string, svc Service) error {
	tl, ok := svc.(authz.TagLookuper)
	if !ok {
		return nil
	}
	for src, f := range tl.TagLookups() {
		if src != (authz.TagSource{Service: strings.ToLower(src.Service), Type: strings.ToLower(src.Type)}) {
			return fmt.Errorf("server: service %q registers tag source %v, which is not lower case", name, src)
		}
		if _, dup := s.tags[src]; dup {
			return fmt.Errorf("server: tag source %v registered twice", src)
		}
		if s.tags == nil {
			s.tags = make(map[authz.TagSource]authz.TagLookup)
		}
		s.tags[src] = f
	}
	return nil
}

// Backups archive the persisted data.
type Backups interface {
	// Write writes an archive of the data as it is now. It fails if data is
	// missing, unless allowMissing, and with ErrBackupRunning while another
	// call of it runs.
	Write(ctx context.Context, w io.Writer, allowMissing bool) error
	// BeforeReset keeps an archive of the data that a reset is about to
	// wipe, without what is missing. It does not wait for a Write.
	BeforeReset(ctx context.Context) (ResetBackup, error)
}

// ErrBackupRunning says that another backup is being made.
var ErrBackupRunning = errors.New("another backup is being made; try again when it has ended")

// ResetBackup is the archive that a reset made.
type ResetBackup struct {
	Path string
	// MissingCount is how many stored items had no data left to archive, and
	// Missing names some of them.
	MissingCount int
	Missing      []string
}

// Server routes requests to services and serves the admin API.
type Server struct {
	cfg       config.Config
	projectID string
	log       *slog.Logger
	store     store.Store
	engine    *lifecycle.Engine
	ids       *ids.Generator
	// traces makes trace and span IDs. It is apart from ids so that tracing
	// never changes the resource IDs a seeded generator makes in tests.
	traces  *ids.Generator
	started time.Time

	services  map[string]*mounted
	names     []string // enabled service names, sorted
	metrics   *metrics
	admin     http.Handler
	handler   http.Handler
	proxy     *proxy
	ca        *tlsca.Authority
	lanCA     *tlsca.Authority
	dir       *identity.Directory
	tokens    auth.TokenChecker
	perms     authz.Provider
	sealer    authz.Sealer
	accounts  Accounts
	agents    Agents
	buckets   BucketAdopter
	agentRate *agentLimiter
	temporary auth.TemporaryResolver
	faults    *faults.Registry
	backups   Backups
	inventory *inventory.Inventory
	// recorder is the Config resource recorder; nil without a store.
	recorder *recorder.Recorder
	// tags look up resources' tags for g:ResourceTag (#178).
	tags  map[authz.TagSource]authz.TagLookup
	now   func() time.Time
	hosts *hostGuard // nil: any Host name
	audit audit.Sink
	// auditReader serves GET /_weistack/audit; nil leaves it out.
	auditReader AuditReader
	// lookupTrace finds an operation's trace: actions.LookupTrace, or a
	// test's catalogue.
	lookupTrace func(service, operation string) (actions.Trace, bool)
	// catalogue is the operation catalogue (operations.go), built once.
	catalogue catalogue
	// isolation is the start-up isolation view reported by /_weistack/health.
	isolation IsolationView

	// approvals holds the calls that wait for a person; nil without an
	// ApprovalSource.
	approvals      *approval.Store
	approveWith    approval.Command
	approvalSource ApprovalSource
	listers        map[string]approval.Lister
	approvalMu     sync.Mutex
	approvalEpoch  string // of the rules the approvals were asked under
	approvalMode   string
	reach          ruleReach
	page           *approvalPage // nil when it is not open
	// pid is the server process ID, included in health only for loopback requests.
	pid int
}

type mounted struct {
	svc     Service
	handler http.Handler
	maxBody int64
	// streamed services (OBS) take bodies of any size; the audit log
	// keeps none of them.
	streamed bool
	// ops maps the service's routes to their operations (routeops.go).
	ops routeOps
}

var serviceNameRE = regexp.MustCompile(`^[a-z][a-z0-9]*$`)

// New validates the options and builds the routing table.
func New(opts Options) (*Server, error) {
	if opts.Logger == nil || opts.Store == nil || opts.Engine == nil || opts.IDs == nil {
		return nil, errors.New("server: Logger, Store, Engine and IDs are required")
	}
	s := &Server{
		cfg:       opts.Config,
		projectID: opts.ProjectID,
		log:       opts.Logger,
		store:     opts.Store,
		engine:    opts.Engine,
		ids:       opts.IDs,
		traces:    ids.New(),
		services:  make(map[string]*mounted),
		metrics:   newMetrics(),
		pid:       os.Getpid(),
	}

	known := make(map[string]bool, len(opts.Services))
	for _, svc := range opts.Services {
		name := svc.Name()
		if !serviceNameRE.MatchString(name) {
			return nil, fmt.Errorf("server: invalid service name %q", name)
		}
		if known[name] {
			return nil, fmt.Errorf("server: service %q registered twice", name)
		}
		known[name] = true
		if !s.cfg.ServiceEnabled(name) {
			continue
		}
		s.services[name] = s.mount(svc)
		s.names = append(s.names, name)
		if err := s.addTagLookups(name, svc); err != nil {
			return nil, err
		}
	}
	sort.Strings(s.names)

	// A typo in WEISTACK_SERVICES should fail loudly, not silently
	// start an emulator with a service missing.
	for _, want := range s.cfg.Services {
		if !known[want] {
			return nil, fmt.Errorf("server: unknown service %q in the services list", want)
		}
	}

	s.ca = opts.Proxy.CA
	s.lanCA = opts.LANCA
	s.dir = opts.Directory
	s.tokens = opts.Tokens
	s.perms, s.sealer = opts.Permissions, opts.Sealer
	s.accounts = opts.Accounts
	s.agents = opts.Agents
	s.buckets = opts.Buckets
	s.agentRate = newAgentLimiter(opts.AgentRate)
	s.temporary = opts.Temporary
	s.backups = opts.Backups
	s.faults = opts.Faults
	s.now = opts.Now
	s.audit = opts.Audit
	if s.audit == nil {
		s.audit = audit.Discard
	}
	s.auditReader, _ = s.audit.(AuditReader)
	s.lookupTrace = actions.LookupTrace
	if s.now == nil {
		s.now = time.Now
	}
	s.started = s.now()
	if err := s.newApprovals(opts.Approvals, opts.Dependents); err != nil {
		return nil, err
	}
	if opts.Isolation != nil {
		s.isolation = *opts.Isolation
	}
	if s.isolation.ServerView == "" {
		s.isolation.ServerView = IsolationViewForIAM(s.cfg.IAM)
	}
	var err error
	if s.hosts, err = s.newHostGuard(); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	if s.inventory, err = s.newInventory(opts.HostedReporters, known); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	if s.recorder, err = s.newRecorder(opts); err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	for _, name := range s.names {
		if c, ok := s.services[name].svc.(ConfigReader); ok {
			c.BindConfig(s.inventory, s.recorder)
		}
	}
	if (s.cfg.IAM == config.IAMEnforce || s.cfg.LAN) && s.dir == nil {
		return nil, errors.New("server: enforcing credentials needs a Directory")
	}
	s.admin = s.newAdmin()
	s.handler = s.wrap(http.HandlerFunc(s.route))
	s.proxy = newProxy(opts.Proxy, s.handler, s.log)
	return s, nil
}

func (s *Server) mount(svc Service) *mounted {
	name := svc.Name()
	r := chi.NewRouter()
	gap := func(w http.ResponseWriter, req *http.Request) {
		if emptyTrailingSegment(r, req) {
			apierr.Write(w, req, apierr.StyleFlat, errEmptySegment)
			return
		}
		apierr.Write(w, req, apierr.StyleFlat, apierr.NotImplemented(name, req.Method+" "+req.URL.Path))
	}
	// Before any route: chi refuses middleware added after them.
	r.Use(captureRoute)
	r.NotFound(gap)
	r.MethodNotAllowed(gap)
	svc.Routes(r)

	m := &mounted{svc: svc, handler: r, maxBody: s.cfg.MaxBodyBytes, ops: mapRouteOps(r)}
	if bl, ok := svc.(BodyLimiter); ok {
		m.maxBody = bl.MaxBodyBytes()
		m.streamed = m.maxBody <= 0
	}
	return m
}

// Handler returns the root HTTP handler, which also answers proxy
// requests.
func (s *Server) Handler() http.Handler { return s.proxy }

// Shutdown drains connections the server took over as a proxy. The
// caller shuts down its own http.Servers.
func (s *Server) Shutdown(ctx context.Context) error { return s.proxy.shutdown(ctx) }

// ServiceHandler returns a handler that sends every request to one
// service, for a listener dedicated to it. The admin API stays
// available. It reports false for a service that is not enabled.
func (s *Server) ServiceHandler(name string) (http.Handler, bool) {
	m, ok := s.services[name]
	if !ok {
		return nil, false
	}
	route := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == adminPrefix || strings.HasPrefix(r.URL.Path, adminPrefix+"/") {
			reqctx.From(r.Context()).Service = adminService
			s.admin.ServeHTTP(w, r)
			return
		}
		reqctx.From(r.Context()).Service = name
		s.dispatch(m, w, r, r.URL)
	}
	return s.wrap(http.HandlerFunc(route)), true
}

// wrap applies the middleware every request goes through.
func (s *Server) wrap(h http.Handler) http.Handler {
	return chain(h, s.requestContext, s.recordAudit, s.recordConfig, s.auditGate, s.observe, s.recoverPanics, s.guard, cors, auth.Middleware(s.log, s.resolver()))
}

// ServiceNames returns the enabled services in alphabetical order.
func (s *Server) ServiceNames() []string { return append([]string(nil), s.names...) }

// chain wraps h so that the first middleware is the outermost.
func chain(h http.Handler, mws ...func(http.Handler) http.Handler) http.Handler {
	for i := len(mws) - 1; i >= 0; i-- {
		h = mws[i](h)
	}
	return h
}

// resolver returns the directory as an auth.Resolver, or nil when there
// is none, so that "no resolver" stays a nil interface. With temporary
// credentials it resolves those too.
func (s *Server) resolver() auth.Resolver {
	switch {
	case s.dir == nil:
		return nil
	case s.temporary != nil:
		return withTemporary{s.dir, s.temporary}
	}
	return s.dir
}

// withTemporary is the directory, which records key usage, resolving
// temporary credentials as well.
type withTemporary struct {
	*identity.Directory
	auth.TemporaryResolver
}
