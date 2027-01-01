package app

import (
	"context"
	"crypto/md5" //nolint:gosec // OBS's batch delete requires a Content-MD5.
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/recorder"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/server"
)

// Authorization before mutation (#240): a caller who may do everything
// except one action sends a valid request for it. The request must be
// refused, and leave no trace of having been started: the store, the
// object files and the pending lifecycle tasks are the same as before,
// and the only audit event is the refusal.
//
// Requests are grouped in flows, one or more per service, whose steps
// build on each other as a client's would. Each step runs on two
// instances:
//
//   - on the control, only the administrator sends it. It must succeed,
//     and, if it is a write, change the state: this proves the request
//     valid, so that the refusal is not one a broken request would get
//     anyway;
//   - on the subject, the restricted caller sends it first and must be
//     refused. The administrator then sends the same request, so that the
//     next step finds what it needs.

// authzStep is one request of a flow.
type authzStep struct {
	// req is the service, method and target: "vpc PUT /v1/$p/vpcs/$vpc".
	// $name stands for a value saved by an earlier step or one every flow
	// has: see authzInstance.side.
	req  string
	body string
	// save names values of the response for later steps:
	// "vpc=vpc.id first=servers.0.id".
	save string
	// perm is what the request needs, from Huawei's pages and not from the
	// code or the route table: actions separated by "; ", each with the
	// resources it is checked on, as service:type:path. A request that uses
	// a KMS key, for one, needs an action of KMS on that key too:
	//
	//	csms:secret:create @ csms:secretName:s; kms:cmk:createDataKey @ kms:KeyId:$k
	//
	// Every action must be named: a request that turns out to be checked
	// for others fails. "" marks a step only others build on.
	perm string
	// header are extra headers, "name: value".
	header []string
	// pure marks a write that changes no stored state, such as
	// encrypting data; its success is proven by the status alone.
	pure bool
	// changes marks a GET that changes the stored state.
	changes bool
	// status is the status of success when it is not one of 2xx, such as
	// 404 for a setting that WeiStack's buckets never have.
	status int
	// perKey marks a batch that answers for each item: the refusal is an
	// error in a 200 response.
	perKey bool
}

// stepPermission is an action and the resources it is checked on.
type stepPermission struct {
	action string
	on     []string // service:type:path, or uri:<URI of a classic policy>
}

// permissions parses perm.
func (s authzStep) permissions() []stepPermission {
	var out []stepPermission
	for _, p := range strings.Split(s.perm, "; ") {
		if p == "" {
			continue
		}
		action, on, _ := strings.Cut(p, " @ ")
		out = append(out, stepPermission{action, strings.Fields(on)})
	}
	return out
}

// actions are the actions perm names, sorted.
func (s authzStep) actions() []string {
	var out []string
	for _, p := range s.permissions() {
		out = append(out, p.action)
	}
	slices.Sort(out)
	return out
}

// reads reports whether the step must leave the state as it is.
func (s authzStep) reads() bool {
	_, rest, _ := strings.Cut(s.req, " ")
	method, _, _ := strings.Cut(rest, " ")
	return s.pure || !s.changes && (method == http.MethodGet || method == http.MethodHead)
}

// authzFlow is a sequence of steps on instances of its own.
type authzFlow struct {
	name string
	// once is why the flow cannot run twice on one instance, with other
	// names, for a flow that TestResourceScopes leaves out.
	once  string
	steps []authzStep
}

// eventSink keeps audit events in memory.
type eventSink struct {
	mu     sync.Mutex
	events []audit.Event
}

func (s *eventSink) Record(_ context.Context, e audit.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, e)
	return nil
}

func (s *eventSink) Failed() bool { return false }

// take returns the events recorded since the last call.
func (s *eventSink) take() []audit.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.events
	s.events = nil
	return out
}

// callerGrants is IAM's own answer for every principal but one, the
// restricted caller, who holds what the test last gave it.
type callerGrants struct {
	authz.Provider
	mu     sync.Mutex
	userID string
	held   []policy.Source
}

func (p *callerGrants) Grants(ctx context.Context, who identity.Principal, s authz.Scope) (authz.Grants, error) {
	p.mu.Lock()
	userID, held := p.userID, p.held
	p.mu.Unlock()
	if userID == "" || who.UserID != userID {
		return p.Provider.Grants(ctx, who, s)
	}
	return authz.Grants{Sources: held}, nil
}

// give makes the caller hold the statements, and nothing else.
func (p *callerGrants) give(t *testing.T, statements ...statement) {
	t.Helper()
	var held []policy.Source
	for _, st := range statements {
		doc, err := json.Marshal(map[string]any{"Version": st.version(), "Statement": []statement{st}})
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := policy.ParseNew(doc)
		if err != nil {
			t.Fatalf("%s: %v", doc, err)
		}
		held = append(held, policy.Source{Name: "the caller's", Policy: parsed})
	}
	p.mu.Lock()
	p.held = held
	p.mu.Unlock()
}

// statement is one statement of a policy.
type statement struct {
	Effect    string
	Action    []string `json:",omitempty"`
	NotAction []string `json:",omitempty"`
	// Resource is a list of names, or {"uri": [...]} in a classic policy.
	Resource any
}

// version is the policy language the statement is written in.
func (s statement) version() string {
	if _, classic := s.Resource.(map[string][]string); classic {
		return "1.1"
	}
	return "5.0"
}

var allowAll = statement{Effect: "Allow", Action: []string{"*"}, Resource: []string{"*"}}

// allBut gives the caller everything except the action.
func (p *callerGrants) allBut(t *testing.T, action string) {
	t.Helper()
	p.give(t, allowAll, statement{Effect: "Deny", Action: []string{action}, Resource: []string{"*"}})
}

// authzInstance is a whole server under -iam=enforce, in memory.
type authzInstance struct {
	handler http.Handler
	store   store.Store
	engine  *lifecycle.Engine
	objects string
	sink    *eventSink
	grants  *callerGrants
	admin   identity.Credentials
	caller  identity.Credentials
	common  map[string]string // the values every side has

	accounts server.Accounts
}

// authzSide is one run of a flow on an instance: its own names and saved
// values, and who sends its requests when nothing is withheld.
type authzSide struct {
	*authzInstance
	name   string
	sender identity.Credentials
	vars   map[string]string
}

// side returns a new side, "a" or "b". Its values are $p, the project;
// $account; $user, the restricted caller's ID; $bystander, that of a user
// who sends nothing; $cert and $certkey, a certificate; $denial, an encoded refusal; and those that differ between the sides, so
// that both can run on one instance: $n, the side's name, for names that
// must be unique; $index, 0 or 1; and $service, a service to link an agency
// to.
func (in *authzInstance) side(name string, sender identity.Credentials) *authzSide {
	sd := &authzSide{authzInstance: in, name: name, sender: sender, vars: maps.Clone(in.common)}
	sd.vars["n"], sd.vars["index"], sd.vars["service"] = name, "0", "service.RMS"
	if name != "a" {
		sd.vars["index"], sd.vars["service"] = "1", "service.ECS"
	}
	return sd
}

const (
	authzRegion  = "ap-southeast-1"
	authzProject = "0123456789abcdef0123456789abcdef"
)

func newAuthzInstance(t *testing.T) *authzInstance {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	cfg := mustConfig(t, map[string]string{
		"WEISTACK_IAM": config.IAMEnforce, "WEISTACK_REGION": authzRegion, "WEISTACK_PROJECT_ID": authzProject,
	})
	cfg.SeedDir = t.TempDir()
	vlt, err := loadVault(cfg)
	if err != nil {
		t.Fatal(err)
	}
	account, err := identity.NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	admin, err := identity.NewCredentials()
	if err != nil {
		t.Fatal(err)
	}
	directory := identity.NewDirectory(account, admin)
	in := &authzInstance{
		store: store.NewMemory(), objects: t.TempDir(), sink: &eventSink{}, admin: admin,
		common: map[string]string{"p": authzProject, "account": account.ID},
	}
	t.Cleanup(func() { _ = in.store.Close() })
	in.engine = lifecycle.New(lifecycle.Options{Logger: log, Audit: in.sink})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		in.engine.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	gen := ids.New()
	writers := recorder.NewWriters()
	services, hosted, err := buildServices(t.Context(), cfg, authzProject, in.objects, writers.Store(in.store), nil,
		in.engine, gen, log, directory, vlt, audit.DirReader(t.TempDir()), in.sink)
	if err != nil {
		t.Fatal(err)
	}
	in.grants = &callerGrants{Provider: permissions(services)}
	in.accounts = accounts(services)
	srv, err := server.New(server.Options{
		Config: cfg, ProjectID: authzProject, Logger: log, Store: in.store, Engine: in.engine, IDs: gen,
		Services: services, HostedReporters: hosted, ConfigWriters: writers, Directory: directory,
		Tokens: tokenChecker(services), Permissions: in.grants, Accounts: accounts(services),
		Agents: agentsOf(services), Temporary: temporary(services), Sealer: vlt, Audit: in.sink,
	})
	if err != nil {
		t.Fatal(err)
	}
	in.handler = srv.Handler()

	// The restricted caller is an ordinary IAM user with a key; the
	// bystander is another one, without.
	var user struct {
		User struct {
			ID string `json:"user_id"`
		} `json:"user"`
	}
	in.mustDo(t, "iam POST /v5/users", `{"name":"bystander"}`, &user)
	in.common["bystander"] = user.User.ID
	in.mustDo(t, "iam POST /v5/users", `{"name":"restricted"}`, &user)
	var key struct {
		Key struct {
			Access string `json:"access_key_id"`
			Secret string `json:"secret_access_key"`
		} `json:"access_key"`
	}
	in.mustDo(t, "iam POST /v5/users/"+user.User.ID+"/access-keys", "", &key)
	in.caller = identity.Credentials{AccessKey: key.Key.Access, SecretKey: key.Key.Secret}
	in.grants.mu.Lock()
	in.grants.userID = user.User.ID
	in.grants.mu.Unlock()
	in.common["user"] = user.User.ID
	certPEM, keyPEM := elbSelfSignedPEM(t)
	in.common["cert"], in.common["certkey"] = jsonText(t, certPEM), jsonText(t, keyPEM)

	// A refusal, for STS to decode.
	var denial struct {
		Message string `json:"encoded_authorization_message"`
	}
	w := in.do(t, in.caller, "vpc GET /v1/"+in.common["p"]+"/vpcs", "", nil)
	if err := json.Unmarshal(w.Body.Bytes(), &denial); err != nil || denial.Message == "" {
		t.Fatalf("a caller without permissions got %d %s", w.Code, w.Body)
	}
	in.common["denial"] = denial.Message
	in.settle(t)
	in.sink.take()
	return in
}

// expand replaces $name with the side's value.
func (sd *authzSide) expand(t *testing.T, s string) string {
	t.Helper()
	return os.Expand(s, func(name string) string {
		v, ok := sd.vars[name]
		if !ok {
			t.Fatalf("no value saved for $%s in %q", name, s)
		}
		return v
	})
}

// do sends req (service, method and target) signed with creds.
func (in *authzInstance) do(t *testing.T, creds identity.Credentials, req, body string, header []string) *httptest.ResponseRecorder {
	t.Helper()
	service, rest, _ := strings.Cut(req, " ")
	method, target, ok := strings.Cut(rest, " ")
	if !ok {
		t.Fatalf("malformed request %q", req)
	}
	r := httptest.NewRequest(method, "/"+service+target, strings.NewReader(body))
	r.Host = "127.0.0.1"
	if body != "" && service != "obs" {
		r.Header.Set("Content-Type", "application/json")
	}
	for _, h := range header {
		k, v, _ := strings.Cut(h, ": ")
		r.Header.Set(k, v)
	}
	if service == "obs" {
		if body != "" {
			sum := md5.Sum([]byte(body)) //nolint:gosec // OBS's batch delete requires a Content-MD5.
			r.Header.Set("Content-MD5", base64.StdEncoding.EncodeToString(sum[:]))
		}
		sigcheck.SignV2(r, sigcheck.SchemeOBS, creds.AccessKey, creds.SecretKey, strings.TrimPrefix(r.URL.EscapedPath(), "/obs"), time.Now())
	} else {
		sigcheck.SignSDKHMAC(r, creds.AccessKey, creds.SecretKey, r.URL.Path, []byte(body), time.Now())
	}
	w := httptest.NewRecorder()
	in.handler.ServeHTTP(w, r)
	return w
}

// mustDo sends a request as the administrator and decodes the response.
func (in *authzInstance) mustDo(t *testing.T, req, body string, into any) {
	t.Helper()
	w := in.do(t, in.admin, req, body, nil)
	if w.Code >= http.StatusMultipleChoices {
		t.Fatalf("%s = %d %s", req, w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), into); err != nil {
		t.Fatalf("%s: %v in %s", req, err, w.Body)
	}
}

// settle waits for the lifecycle tasks that are due.
func (in *authzInstance) settle(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), netSettleTimeout)
	defer cancel()
	if err := in.engine.WaitIdle(ctx); err != nil {
		t.Fatal(err)
	}
}

// authzState is everything a request could have changed.
type authzState struct {
	records map[string]string // scope and ID -> sequence, version and data
	files   map[string]string // object file -> content
	pending int
}

func (in *authzInstance) state(t *testing.T) authzState {
	t.Helper()
	d, ok := in.store.(interface {
		Dump(context.Context) (map[string][]store.Record, error)
	})
	if !ok {
		t.Fatal("the store cannot be dumped")
	}
	dump, err := d.Dump(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	st := authzState{records: map[string]string{}, files: map[string]string{}, pending: in.engine.Pending()}
	for scope, recs := range dump {
		st.records[scope] = "" // an empty scope left behind is a change too
		for _, r := range recs {
			st.records[scope+" "+r.ID] = fmt.Sprintf("%+v", r)
		}
	}
	err = filepath.WalkDir(in.objects, func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		st.files[path] = hex.EncodeToString(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// diff lists what differs between two states, by name only: records hold
// sealed secrets.
func (a authzState) diff(b authzState) []string {
	var out []string
	for _, m := range []struct{ a, b map[string]string }{{a.records, b.records}, {a.files, b.files}} {
		for k, v := range m.a {
			if w, ok := m.b[k]; !ok {
				out = append(out, "removed "+k)
			} else if v != w {
				out = append(out, "changed "+k)
			}
		}
		for k := range m.b {
			if _, ok := m.a[k]; !ok {
				out = append(out, "added "+k)
			}
		}
	}
	if a.pending != b.pending {
		out = append(out, fmt.Sprintf("%d pending tasks became %d", a.pending, b.pending))
	}
	slices.Sort(out)
	return out
}

// save keeps the values a step names.
func (sd *authzSide) save(t *testing.T, s authzStep, w *httptest.ResponseRecorder) {
	t.Helper()
	if s.save == "" {
		return
	}
	body := w.Body.Bytes()
	for _, f := range strings.Fields(sd.expand(t, s.save)) {
		name, path, _ := strings.Cut(f, "=")
		if tag, ok := strings.CutPrefix(path, "xml:"); ok {
			_, after, _ := strings.Cut(string(body), "<"+tag+">")
			v, _, ok := strings.Cut(after, "</"+tag+">")
			if !ok {
				t.Fatalf("%s: no <%s> in %s", s.req, tag, body)
			}
			sd.vars[name] = v
			continue
		}
		if h, ok := strings.CutPrefix(path, "header:"); ok {
			sd.vars[name] = w.Header().Get(h)
			continue
		}
		var v any
		if err := json.Unmarshal(body, &v); err != nil {
			t.Fatalf("%s: %v in %s", s.req, err, body)
		}
		for _, k := range strings.Split(path, ".") {
			switch x := v.(type) {
			case map[string]any:
				v = x[k]
			case []any:
				i, err := strconv.Atoi(k)
				if err != nil || i >= len(x) {
					t.Fatalf("%s: no %s in %s", s.req, path, body)
				}
				v = x[i]
			default:
				v = nil
			}
		}
		if v == nil {
			t.Fatalf("%s: no %s in %s", s.req, path, body)
		}
		sd.vars[name] = fmt.Sprint(v)
		if text, ok := v.(string); ok {
			sd.vars[name] = jsonText(t, text)
		}
	}
}

// jsonText is s as it is written inside a JSON string: a private key,
// for one, has line breaks.
func jsonText(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b[1 : len(b)-1])
}

// request sends a step signed with creds.
func (sd *authzSide) request(t *testing.T, creds identity.Credentials, s authzStep) *httptest.ResponseRecorder {
	t.Helper()
	header := make([]string, len(s.header))
	for i, h := range s.header {
		header[i] = sd.expand(t, h)
	}
	return sd.do(t, creds, sd.expand(t, s.req), sd.expand(t, s.body), header)
}

// send sends a step as creds. When it succeeds, send saves its values and
// returns the event it recorded; otherwise it returns the response.
func (sd *authzSide) send(t *testing.T, creds identity.Credentials, s authzStep) (audit.Event, *httptest.ResponseRecorder) {
	t.Helper()
	sd.sink.take()
	w := sd.request(t, creds, s)
	ok := w.Code < http.StatusMultipleChoices
	if s.status != 0 {
		ok = w.Code == s.status
	}
	if !ok || s.perKey && strings.Contains(w.Body.String(), "<Error>") {
		return audit.Event{}, w
	}
	sd.save(t, s, w)
	for _, e := range sd.sink.take() {
		if e.Kind == audit.KindAPI {
			sd.settle(t)
			return e, nil
		}
	}
	t.Fatalf("%s: no audit event", s.req)
	return audit.Event{}, nil
}

// asAdmin sends a step as the administrator, checks that it succeeds,
// and returns the event it recorded.
func (sd *authzSide) asAdmin(t *testing.T, s authzStep) audit.Event {
	t.Helper()
	e, failed := sd.send(t, sd.admin, s)
	if failed != nil {
		t.Fatalf("%s: the administrator got %d %s", s.req, failed.Code, failed.Body)
	}
	return e
}

// refused sends a step as the restricted caller, and checks that it is
// refused for action and changes nothing. holding says, for a failure, what
// the caller holds.
func (sd *authzSide) refused(t *testing.T, s authzStep, action, holding string) {
	t.Helper()
	sd.settle(t)
	sd.sink.take()
	before := sd.state(t)
	w := sd.request(t, sd.caller, s)
	sd.settle(t)
	switch refused := w.Code == http.StatusForbidden; {
	case s.perKey && (w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "<Code>AccessDenied</Code>")):
		t.Errorf("%s %s = %d %s, want an AccessDenied error for the key", s.req, holding, w.Code, w.Body)
	case !s.perKey && !refused:
		t.Errorf("%s %s = %d %s, want 403", s.req, holding, w.Code, w.Body)
	}
	if d := before.diff(sd.state(t)); len(d) > 0 {
		t.Errorf("%s %s changed the state: %s", s.req, holding, strings.Join(d, ", "))
	}
	events := sd.sink.take()
	if len(events) != 1 {
		t.Errorf("%s %s recorded %d events, want the refusal alone", s.req, holding, len(events))
	}
	for _, e := range events {
		if e.Decision.Outcome != audit.OutcomeDenied || e.Decision.By != audit.ByPolicy {
			t.Errorf("%s %s recorded %s %s, decision %+v; want a denial by policy", s.req, holding, e.Kind, e.Op.Operation, e.Decision)
		}
		if n := len(e.Op.Actions); n == 0 || e.Op.Actions[n-1] != action {
			t.Errorf("%s %s was refused for %v, want %s", s.req, holding, e.Op.Actions, action)
		}
	}
}

// servedBy names the route that served a request as routeContract.route
// does: the service, method and pattern the router matched, or for OBS,
// which has one route, the operation.
func servedBy(req string, e audit.Event) string {
	service, _, _ := strings.Cut(req, " ")
	if service == "obs" {
		return "obs " + e.Op.Operation
	}
	return service + " " + e.Op.Method + " " + e.Op.Route
}

// checkedActions are the actions an event records, sorted, each once.
func checkedActions(e audit.Event) []string {
	return slices.Compact(slices.Sorted(slices.Values(e.Op.Actions)))
}

// servedRoutes are the routes the services register, named as servedBy
// names them, in order.
func servedRoutes(t *testing.T) []string {
	t.Helper()
	var out []string
	probeRoutesWith(t, probeOptions{}, func(p probe) {
		if p.service != "obs" {
			out = append(out, p.service+" "+p.method+" "+p.route)
		}
	})
	for _, op := range routeOperations["obs GET /*"] {
		out = append(out, "obs "+op)
	}
	return out
}

// contractsByRoute are the contracts of every route and OBS operation.
func contractsByRoute() map[string]routeContract {
	out := map[string]routeContract{}
	for _, c := range routeContracts {
		out[c.route] = c
	}
	for _, c := range obsContracts {
		out["obs "+c.op] = routeContract{route: "obs " + c.op, op: c.op, actions: c.action, resources: c.resource, write: c.write}
	}
	return out
}

// TestAuthorizationBeforeMutation runs every flow, and checks that the
// flows cover every write. What a request needs, and whether it writes, is
// not taken from the route table: the steps say the first, and the state of
// the control the second. The table then has to agree with them.
func TestAuthorizationBeforeMutation(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	withheld := map[string]bool{} // route and action
	refusals := 0
	t.Run("flows", func(t *testing.T) {
		for _, flow := range authzFlows {
			t.Run(flow.name, func(t *testing.T) {
				t.Parallel()
				first, second := newAuthzInstance(t), newAuthzInstance(t)
				control, subject := first.side("a", first.admin), second.side("a", second.admin)
				for _, s := range flow.steps {
					before := control.state(t)
					e := control.asAdmin(t, s)
					changed := before.diff(control.state(t))
					if s.perm != "" && s.reads() == (len(changed) > 0) {
						t.Errorf("%s: the administrator's request changed %v, the step says it only reads: %v", s.req, changed, s.reads())
					}
					if got := checkedActions(e); s.perm != "" && !slices.Equal(got, s.actions()) {
						t.Errorf("%s: checked for %v, the step names %v", s.req, got, s.actions())
					}
					for _, action := range s.actions() {
						subject.grants.allBut(t, action)
						subject.refused(t, s, action, "without "+action)
						mu.Lock()
						withheld[servedBy(s.req, e)+" "+action] = true
						refusals++
						mu.Unlock()
					}
					subject.asAdmin(t, s)
				}
			})
		}
	})

	// Every route but plain reads, by the method the router matches, must
	// have been refused under each action that the table names. So must
	// every GET that the table calls a write, and all of OBS.
	contracts := contractsByRoute()
	served := servedRoutes(t)
	guarded := 0
	for _, route := range served {
		c, ok := contracts[route]
		if !ok {
			t.Errorf("%s: no contract", route)
			continue
		}
		method := strings.Fields(route)[1]
		if !c.write && (method == http.MethodGet || method == http.MethodHead) {
			continue
		}
		if why := unguardedRoutes[route]; (why != "") != (c.actions == "") {
			t.Errorf("%s: its contract names the actions %q, unguardedRoutes says %q", route, c.actions, why)
		}
		for _, a := range strings.Fields(c.actions) {
			guarded++
			if !withheld[route+" "+a] {
				t.Errorf("%s: no step in authzFlows withholds %s; add one", route, a)
			}
		}
	}
	for route := range unguardedRoutes {
		if !slices.Contains(served, route) {
			t.Errorf("unguardedRoutes lists %q, which does not exist", route)
		}
	}
	if !t.Failed() {
		t.Logf("%d pairs of route and action refused before any change; %d routes need no permission; %d refusals in all",
			guarded, len(unguardedRoutes), refusals)
	}
}
