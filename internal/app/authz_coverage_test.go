package app

import (
	"context"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/recorder"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/core/vault"
	"github.com/victor-akande/weistack/internal/server"
)

// noGrants is a provider for a principal that holds nothing.
type noGrants struct{}

func (noGrants) Grants(context.Context, identity.Principal, authz.Scope) (authz.Grants, error) {
	return authz.Grants{}, nil
}

// openRoutes are the routes a principal without permissions may call,
// or whose handler checks only once it has read the body. Every other
// route must refuse such a principal with 403. A route added without an
// action fails this test.
var openRoutes = map[string]string{
	"rms GET /v1/resource-manager/domains/{domain_id}/providers":         "documented: no permission needed",
	"rms GET /v1/resource-manager/domains/{domain_id}/regions":           "documented: no permission needed",
	"iam GET /v3/auth/domains":                                           "documented: no permission needed",
	"iam GET /v3/auth/projects":                                          "documented: no permission needed",
	"iam GET /v3/projects/{project_id}":                                  "documented: no permission needed",
	"iam POST /v3/auth/tokens":                                           "documented: no permission needed",
	"iam GET /v3/auth/tokens":                                            "a token's holder may check it",
	"iam PUT /v3.0/OS-USER/users/{user_id}/info":                         "the caller's own only",
	"iam POST /v3/users/{user_id}/password":                              "documented: no permission needed",
	"iam POST /v3.0/OS-CREDENTIAL/credentials":                           "checked once the body names the user",
	"iam POST /v3.0/OS-CREDENTIAL/securitytokens":                        "documented: none for oneself; checked once the body names an agency",
	"ecs GET /v1/{project_id}/jobs/{job_id}":                             "documented: no permission needed",
	"evs GET /v2/{project_id}/os-availability-zone":                      "documented: no permission needed",
	"evs GET /v1/{project_id}/jobs/{job_id}":                             "documented: no permission needed",
	"ecs POST /v1/{project_id}/cloudservers/action":                      "checked once the body names the action",
	"rds POST /v3/{project_id}/instances/{instance_id}/action":           "checked once the body names the action",
	"sts GET /v5/caller-identity":                                        "documented: no permission needed",
	"sts POST /v5/agencies/assume":                                       "checked once the body names the agency",
	"nat GET /v2/{project_id}/nat_gateway_specs":                         "documented: no permission needed",
	"nat GET /v3/{project_id}/private-nat/specs":                         "documented: no permission needed",
	"nat GET /v2.0/{project_id}/nat_gateways/quotas":                     "undocumented: no action listed",
	"iam GET /v3.0/OS-QUOTA/domains/{domain_id}":                         "documented: no permission needed",
	"iam GET /v3.0/OS-QUOTA/projects/{project_id}":                       "documented: no permission needed",
	"kms POST /v1/{project_id}/csms/generate-password":                   "documented: no permission needed",
	"cts GET /v3/{project_id}/configuration":                             "documented: no permission needed",
	"cts PUT /v3/{project_id}/configuration":                             "documented: no permission needed",
	"smn GET /rest/v2/notifications/subscription/confirm":                "documented: no permission needed",
	"smn GET /rest/v2/notifications/subscription/unsubscribe":            "documented: no permission needed",
	"smn GET /smn/{certificate_id}":                                      "documented: no permission needed",
	"smn GET /v2/notifications/certifications/download/{certificate_id}": "documented: no permission needed",
}

// KMS names the key in the body of most operations, and checks the
// action on it once read.
func init() {
	for _, op := range []string{
		"describe-key", "enable-key", "disable-key", "schedule-key-deletion", "cancel-key-deletion",
		"update-key-alias", "update-key-description", "encrypt-data", "decrypt-data", "create-datakey",
		"create-datakey-without-plaintext", "encrypt-datakey", "decrypt-datakey", "enable-key-rotation",
		"disable-key-rotation", "update-key-rotation-interval", "get-key-rotation-status",
		"sign", "verify", "get-publickey", "generate-mac", "verify-mac",
		"create-grant", "list-grants", "revoke-grant", "retire-grant",
	} {
		openRoutes["kms POST /v1.0/{project_id}/kms/"+op] = "checked once the body names the key"
	}
}

var paramRE = regexp.MustCompile(`\{[^}]+\}`)

// probe is one route called by a principal that holds nothing.
type probe struct {
	service, version string
	method, route    string
	gate             *authz.Gate // nil when probed without one
	approver         authz.Approver
	info             *reqctx.Info
	res              *httptest.ResponseRecorder
}

// probeRoutes calls every route of every service under -iam=enforce, as
// a principal without permissions, with body as the request body, in
// order of service and path. OBS's catch-all route is called once, with
// GET.
func probeRoutes(t *testing.T, body string, visit func(probe)) {
	t.Helper()
	probeRoutesAs(t, body, noGrants{}, visit)
}

// probeRoutesAs is probeRoutes for a principal holding what grants
// answers.
func probeRoutesAs(t *testing.T, body string, grants authz.Provider, visit func(probe)) {
	t.Helper()
	probeRoutesWith(t, probeOptions{body: body, grants: grants}, visit)
}

// probeOptions say how probeRoutesWith calls each route.
type probeOptions struct {
	body string
	// grants is what the principal holds; nil calls the routes without a
	// gate, as -iam=accept does.
	grants authz.Provider
	// sealer takes the explanations of denials; nil uses the vault.
	sealer authz.Sealer
	// param is the value of a path parameter, by name; nil gives every
	// parameter the value p1.
	param func(name string) string
	// approver makes the approver of each request; nil makes none.
	approver func() authz.Approver
}

// probeRoutesWith is probeRoutes with every choice open.
func probeRoutesWith(t *testing.T, o probeOptions, visit func(probe)) {
	t.Helper()
	if o.param == nil {
		o.param = func(string) string { return "p1" }
	}
	b := newRouteBench(t, o.grants)
	b.approver = o.approver
	if o.sealer != nil {
		b.sealer = o.sealer
	}
	for _, mr := range b.routes {
		if mr.service == "obs" && mr.method != http.MethodGet {
			continue // one catch-all route
		}
		path := paramRE.ReplaceAllStringFunc(strings.ReplaceAll(mr.route, "/*", "/bucket/key"),
			func(p string) string { return o.param(strings.Trim(p, "{}")) })
		visit(b.call(mr, path, strings.NewReader(o.body)))
	}
}

// benchRoute is one route of a service.
type benchRoute struct {
	service, version string
	method, route    string
	router           http.Handler
	middlewares      chi.Middlewares
}

// routeBench holds every service, in memory and without the server
// around them, so that a test sees what a route records.
type routeBench struct {
	account identity.Account
	// principal is who calls: someone with no identity of their own, by
	// default.
	principal identity.Principal
	// known says that services see the principal as the signer of the
	// request, not only the authorization gate.
	known bool
	// grants is what the principal holds; nil calls the routes without a
	// gate.
	grants authz.Provider
	// approver makes the approver of each request; nil makes none.
	approver func() authz.Approver
	vault    *vault.Vault
	// sealer takes the explanations of denials; the vault, by default.
	sealer authz.Sealer
	log    *slog.Logger
	region string
	engine *lifecycle.Engine
	// routes are in order of service and path.
	routes []benchRoute
}

func newRouteBench(t *testing.T, grants authz.Provider) *routeBench {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	acct, err := identity.NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	adm, err := identity.NewCredentials()
	if err != nil {
		t.Fatal(err)
	}
	key, err := vault.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	vlt, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Region: "ap-southeast-1", SeedDir: t.TempDir(), IAM: config.IAMEnforce}
	st := store.NewMemory()
	t.Cleanup(func() { _ = st.Close() })
	engine := lifecycle.New(lifecycle.Options{Logger: log})
	services, _, err := buildServices(t.Context(), cfg, "0123456789abcdef0123456789abcdef", t.TempDir(), st, nil,
		engine, ids.New(), log, identity.NewDirectory(acct, adm), vlt, audit.DirReader(t.TempDir()), audit.Discard)
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(services, func(i, j int) bool { return services[i].Name() < services[j].Name() })

	b := &routeBench{account: acct, principal: identity.Principal{AccountID: acct.ID, UserID: "u1", UserName: "nobody"}, grants: grants, vault: vlt, sealer: vlt, log: log, region: cfg.Region, engine: engine}
	inv := inventory.New(inventory.Options{})
	rec, err := recorder.New(recorder.Options{Store: st, Source: recorder.InventorySource(inv, log), Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	for _, svc := range services {
		if c, ok := svc.(server.ConfigReader); ok {
			c.BindConfig(inv, rec)
		}
		r := chi.NewRouter()
		svc.Routes(r)
		var routes []benchRoute
		if err := chi.Walk(r, func(method, route string, _ http.Handler, mws ...func(http.Handler) http.Handler) error {
			routes = append(routes, benchRoute{svc.Name(), svc.Version(), method, route, r, mws})
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		sort.Slice(routes, func(i, j int) bool { return routes[i].route+routes[i].method < routes[j].route+routes[j].method })
		b.routes = append(b.routes, routes...)
	}
	return b
}

// operation returns the operation mr's route names, before its handler
// runs.
func (b *routeBench) operation(mr benchRoute) string {
	op, _ := b.declares(mr)
	return op
}

// declared returns the type mr's body is declared to have, or nil.
func (b *routeBench) declared(mr benchRoute) reflect.Type {
	_, typ := b.declares(mr)
	return typ
}

// declares runs mr's middleware without its handler, as the operation
// catalogue does.
func (b *routeBench) declares(mr benchRoute) (operation string, body reflect.Type) {
	info := &reqctx.Info{}
	stop := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	h := chi.Chain(mr.middlewares...).Handler(stop)
	r := httptest.NewRequest(mr.method, "/", http.NoBody)
	h.ServeHTTP(httptest.NewRecorder(), r.WithContext(reqctx.With(r.Context(), info)))
	return info.Operation(), info.DeclaredBody(info.Operation())
}

// call sends one request to a route, at path, as a principal holding
// what the bench's grants answer.
func (b *routeBench) call(mr benchRoute, path string, body io.Reader) probe {
	var ap authz.Approver
	if b.approver != nil {
		ap = b.approver()
	}
	req := httptest.NewRequest(mr.method, path, body)
	req.Header.Set("Content-Type", "application/json")
	info := &reqctx.Info{RequestID: "r", Service: mr.service, Region: b.region}
	ctx := auth.WithIdentity(reqctx.With(req.Context(), info), auth.Identity{Scheme: auth.SchemeNone, Known: b.known, Principal: b.principal})
	var gate *authz.Gate
	if b.grants != nil {
		gate = authz.NewGate(authz.GateOptions{
			Principal: b.principal,
			Account:   b.account.ID, Provider: b.grants, Sealer: b.sealer, Log: b.log, Approver: ap,
		})
	}
	w := httptest.NewRecorder()
	if req = req.WithContext(ctx); gate != nil {
		gate.Serve(mr.router, w, req)
	} else {
		mr.router.ServeHTTP(w, req)
	}
	return probe{service: mr.service, version: mr.version, method: mr.method, route: mr.route, gate: gate, approver: ap, info: info, res: w}
}

func TestEveryRouteIsAuthorized(t *testing.T) {
	seen := map[string]bool{}
	probeRoutes(t, "{}", func(p probe) {
		name := p.service + " " + p.method + " " + p.route
		seen[name] = true
		if !p.gate.Consulted() && !p.gate.Deferred() {
			t.Errorf("%s: no action declared", name)
			return
		}
		_, open := openRoutes[name]
		switch {
		case p.info.Draft().Decision.Outcome == audit.OutcomeDenied && open:
			t.Errorf("%s: listed as open but refused", name)
		case p.res.Code != http.StatusForbidden && !open:
			t.Errorf("%s: a principal without permissions got %d %s", name, p.res.Code, p.res.Body)
		}
	})
	for name := range openRoutes {
		if !seen[name] {
			t.Errorf("open route %q does not exist", name)
		}
	}
}

// bodyOperations are the routes whose handler names a more precise
// operation once it has read the body (BatchAction becomes
// BatchStartServers): the operation the route names before authorizing
// is the generic one, and may differ from the one the request ends with.
var bodyOperations = map[string]string{
	"ecs POST /v1/{project_id}/cloudservers/action":                       "start, stop or reboot, by the body",
	"ecs POST /v1/{project_id}/cloudservers/{server_id}/tags/action":      "create or delete, by the body",
	"evs POST /v2/{project_id}/cloudvolumes/{volume_id}/tags/action":      "create or delete, by the body",
	"vpc POST /v2.0/{project_id}/vpcs/{id}/tags/action":                   "create or delete, by the body",
	"vpc POST /v2.0/{project_id}/subnets/{id}/tags/action":                "create or delete, by the body",
	"vpc POST /v2.0/{project_id}/security-groups/{id}/tags/action":        "create or delete, by the body",
	"vpc POST /v2.0/{project_id}/publicips/{publicip_id}/tags/action":     "create or delete, by the body (EIP)",
	"rds POST /v3/{project_id}/instances/{instance_id}/action":            "restart, resize or enlarge, by the body",
	"rds POST /v3/{project_id}/instances/{instance_id}/tags/action":       "create or delete, by the body",
	"vpc PUT /v1/{project_id}/publicips/{publicip_id}":                    "bind, unbind or update, by the body (EIP)",
	"iam POST /v3/auth/tokens":                                            "password, password and MFA, or token, by the body's methods",
	"iam POST /v3.0/OS-CREDENTIAL/securitytokens":                         "token or assume_role, by the body's methods",
	"kms POST /v1.0/{project_id}/kms/{key_id}/tags/action":                "create or delete, by the body",
	"smn POST /v2/{project_id}/{resource_type}/{resource_id}/tags/action": "create or delete, by the body",
}

// opAtAuthz holds every permission, and notes the operation each request
// had named when it was first authorized.
type opAtAuthz struct {
	mu  sync.Mutex
	ops map[*reqctx.Info]string
}

func (p *opAtAuthz) Grants(ctx context.Context, _ identity.Principal, _ authz.Scope) (authz.Grants, error) {
	info := reqctx.From(ctx)
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.ops[info]; !ok {
		p.ops[info] = info.Operation()
	}
	return authz.Grants{All: true}, nil
}

// opWhenAuthorized returns the operation info had named when first
// authorized, if it was.
func (p *opAtAuthz) opWhenAuthorized(info *reqctx.Info) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	op, ok := p.ops[info]
	return op, ok
}

// TestEveryRouteNamesItsOperation checks that every route names its
// operation before authorizing, so that a denied request is audited
// with one, and that it is the operation the handler serves.
func TestEveryRouteNamesItsOperation(t *testing.T) {
	probeRoutes(t, "{}", func(p probe) {
		if p.info.Operation() == "" {
			t.Errorf("%s %s %s: no operation named (status %d)", p.service, p.method, p.route, p.res.Code)
		}
	})

	grants := &opAtAuthz{ops: map[*reqctx.Info]string{}}
	seen := map[string]bool{}
	probeRoutesAs(t, "{}", grants, func(p probe) {
		name := p.service + " " + p.method + " " + p.route
		seen[name] = true
		served := p.info.Operation()
		if served == "" {
			t.Errorf("%s: no operation named", name)
			return
		}
		authorized, checked := grants.opWhenAuthorized(p.info)
		if _, open := openRoutes[name]; !checked && !open {
			t.Errorf("%s: an administrator was not authorized", name)
			return
		}
		if _, body := bodyOperations[name]; checked && !body && authorized != served {
			t.Errorf("%s: operation %q when authorized, %q when served", name, authorized, served)
		}
	})
	for name := range bodyOperations {
		if !seen[name] {
			t.Errorf("body-dependent route %q does not exist", name)
		}
	}
}

// untracedServices are the authz services whose operations are not all
// in the trace catalogue yet. It is empty: every service is traced, and a
// new service must arrive with its traces_<service>.go. TestEveryRouteIsTraced
// fails for a listed service that is fully traced, so the list only shrinks.
var untracedServices = map[string]bool{}

// routeOperations are the operations a route serves beyond the one the
// probe reaches: those its body selects (every bodyOperations route),
// and for OBS's one catch-all route those its method, query and headers
// select. Each must be traced in place of the probed one, which only a
// request whose body selects nothing ends with (BatchAction).
var routeOperations = map[string][]string{
	"ecs POST /v1/{project_id}/cloudservers/action":                       {"BatchStartServers", "BatchStopServers", "BatchRebootServers"},
	"ecs POST /v1/{project_id}/cloudservers/{server_id}/tags/action":      {"BatchCreateServerTags", "BatchDeleteServerTags"},
	"evs POST /v2/{project_id}/cloudvolumes/{volume_id}/tags/action":      {"BatchCreateVolumeTags", "BatchDeleteVolumeTags"},
	"vpc POST /v2.0/{project_id}/vpcs/{id}/tags/action":                   {"BatchCreateVpcTags", "BatchDeleteVpcTags"},
	"vpc POST /v2.0/{project_id}/subnets/{id}/tags/action":                {"BatchCreateSubnetTags", "BatchDeleteSubnetTags"},
	"vpc POST /v2.0/{project_id}/security-groups/{id}/tags/action":        {"BatchCreateSecurityGroupTags", "BatchDeleteSecurityGroupTags"},
	"vpc POST /v2.0/{project_id}/publicips/{publicip_id}/tags/action":     {"BatchCreatePublicipTags", "BatchDeletePublicipTags"},
	"rds POST /v3/{project_id}/instances/{instance_id}/action":            {"StartInstanceRestartAction", "StartResizeFlavorAction", "StartInstanceEnlargeVolumeAction"},
	"rds POST /v3/{project_id}/instances/{instance_id}/tags/action":       {"BatchTagAddAction", "BatchTagDelAction"},
	"vpc PUT /v1/{project_id}/publicips/{publicip_id}":                    {"UpdatePublicip", "BindPublicip", "UnbindPublicip"},
	"iam POST /v3/auth/tokens":                                            {"KeystoneCreateUserToken", "KeystoneCreateUserTokenByPasswordAndMfa", "KeystoneCreateScopedToken"},
	"iam POST /v3.0/OS-CREDENTIAL/securitytokens":                         {"CreateTemporaryAccessKey", "CreateTemporaryAccessKeyByAgency"},
	"kms POST /v1.0/{project_id}/kms/{key_id}/tags/action":                {"BatchCreateKmsTags", "BatchDeleteKmsTags"},
	"smn POST /v2/{project_id}/{resource_type}/{resource_id}/tags/action": {"BatchCreateResourceTags", "BatchDeleteResourceTags"},
	// The operations OBS serves (obs/api.go, route), with the bucket
	// configuration reads it answers, named by their query
	// ("GetBucket?acl"), and the two operations Huawei names but WeiStack
	// answers 501 (PostObject, CopyPart). Subresources WeiStack does not
	// implement ("Bucket?replication") and refused methods have no trace.
	"obs GET /*": {
		"ListBuckets", "CreateBucket", "HeadBucket", "DeleteBucket", "GetBucketLocation",
		"ListMultipartUploads", "ListObjects", "ListObjectsV2", "DeleteObjects", "PostObject",
		"PutBucketEncryption", "DeleteBucketEncryption",
		"GetBucket?acl", "GetBucket?policy", "GetBucket?lifecycle", "GetBucket?cors", "GetBucket?tagging",
		"GetBucket?website", "GetBucket?encryption", "GetBucket?versioning", "GetBucket?logging",
		"GetBucket?notification", "GetBucket?quota", "GetBucket?customdomain", "GetBucket?requestPayment",
		"GetBucket?storagePolicy", "GetBucket?storageClass", "GetBucket?storageinfo",
		"InitiateMultipartUpload", "UploadPart", "CopyPart", "CompleteMultipartUpload", "AbortMultipartUpload", "ListParts",
		"PutObject", "CopyObject", "GetObject", "HeadObject", "DeleteObject",
	},
}

// allGrants holds every permission.
type allGrants struct{}

func (allGrants) Grants(context.Context, identity.Principal, authz.Scope) (authz.Grants, error) {
	return authz.Grants{All: true}, nil
}

// TestEveryRouteIsTraced checks that every operation a route serves has
// a trace in the catalogue, except in untracedServices, and that every
// entry of the catalogue is an operation some route serves. Entries
// whose operation has a dot are system events, named by task kind
// ("ecs.server.build"), and are checked against the lifecycle's tasks.
func TestEveryRouteIsTraced(t *testing.T) {
	served := map[string]map[string]bool{} // authz service -> operations a route names
	required := map[string][]string{}      // authz service -> operations that need a trace
	seenRoutes := map[string]bool{}
	probeRoutesAs(t, "{}", allGrants{}, func(p probe) {
		name := p.service + " " + p.method + " " + p.route
		seenRoutes[name] = true
		svc, op := p.info.Draft().AuthzService, p.info.Operation()
		if svc == "" || op == "" {
			t.Errorf("%s: authz service %q, operation %q", name, svc, op)
			return
		}
		if served[svc] == nil {
			served[svc] = map[string]bool{}
		}
		served[svc][op] = true
		ops := []string{op}
		if more, ok := routeOperations[name]; ok {
			ops = more
		}
		for _, o := range ops {
			served[svc][o] = true
			required[svc] = append(required[svc], o)
			if _, ok := actions.LookupTrace(svc, o); !ok && !untracedServices[svc] {
				t.Errorf("%s: no trace for %s %s", name, svc, o)
			}
		}
	})
	for name := range routeOperations {
		if !seenRoutes[name] {
			t.Errorf("routeOperations lists %q, which does not exist", name)
		}
	}
	for name := range bodyOperations {
		if _, ok := routeOperations[name]; !ok {
			t.Errorf("body-dependent route %q does not list its operations in routeOperations", name)
		}
	}
	for svc := range untracedServices {
		ops, ok := required[svc]
		if !ok {
			t.Errorf("untracedServices lists %q, which serves no route", svc)
			continue
		}
		missing := 0
		for _, o := range ops {
			if _, ok := actions.LookupTrace(svc, o); !ok {
				missing++
			}
		}
		if missing == 0 {
			t.Errorf("%s is fully traced: remove it from untracedServices", svc)
		}
	}
	for _, tr := range actions.Traces() {
		if strings.Contains(tr.Operation, ".") {
			continue // a system event's task kind
		}
		if !served[tr.Service][tr.Operation] {
			t.Errorf("trace %s %s (%s) names no operation a route serves", tr.Service, tr.Operation, tr.Name)
		}
	}
}

// TestEveryTypedActionNamesAResource: a request for an action that acts on
// a resource type is checked on a resource of a type, so a Deny on every
// resource refuses it, although each type is named rather than "*".
func TestEveryTypedActionNamesAResource(t *testing.T) {
	t.Parallel()
	types := map[string]bool{}
	for _, a := range actions.All() {
		if a.Resource == "" {
			continue
		}
		service, _, _ := strings.Cut(a.Name, ":")
		if service == "eip" {
			service = "vpc" // as Huawei names them
		}
		types[`"`+service+`:*:*:`+a.Resource+`:*"`] = true
	}
	doc := `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["*:*:*"]},{"Effect":"Deny","Action":["*:*:*"],"Resource":[` +
		strings.Join(slices.Sorted(maps.Keys(types)), ",") + `]}]}`
	probeRoutesAs(t, "{}", grantsOf(t, doc), func(p probe) {
		for _, name := range p.gate.Checked() {
			if a := actions.MustLookup(name); a.Resource != "" && p.res.Code != http.StatusForbidden {
				t.Errorf("%s %s %s: %s was checked on no %s: %d", p.service, p.method, p.route, name, a.Resource, p.res.Code)
			}
		}
	})
}
