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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/policy"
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
//     and, unless the step says otherwise, change the state: this proves
//     the request valid, so that the refusal is not one a broken request
//     would get anyway;
//   - on the subject, the restricted caller sends it first and must be
//     refused. The administrator then sends the same request, so that the
//     next step finds what it needs.

// authzStep is one request of a flow.
type authzStep struct {
	// req is the service, method and target: "vpc PUT /v1/$p/vpcs/$vpc".
	// $name stands for a value saved by an earlier step; $p is the
	// project, $account the account, $user the restricted caller, and
	// $cert and $certkey a certificate.
	req  string
	body string
	// save names values of the administrator's response for later steps:
	// "vpc=vpc.id first=servers.0.id".
	save string
	// deny is the action to withhold. "" withholds the one action of the
	// route's contract; a route whose body chooses must say which. The
	// other actions the request turns out to need, such as KMS's for an
	// encrypted object, are each withheld too.
	deny string
	// header are extra headers, "name: value".
	header []string
	// pure marks a write that changes no stored state, such as
	// encrypting data; its success is proven by the status alone.
	pure bool
	// perKey marks a batch that answers for each item: the refusal is an
	// error in a 200 response.
	perKey bool
}

// authzFlow is a sequence of steps on instances of its own.
type authzFlow struct {
	name  string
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

// allBut is IAM's own answer for every principal but one, who holds
// everything except the denied action.
type allBut struct {
	authz.Provider
	mu     sync.Mutex
	userID string
	denied string
}

func (p *allBut) Grants(ctx context.Context, who identity.Principal, s authz.Scope) (authz.Grants, error) {
	p.mu.Lock()
	userID, denied := p.userID, p.denied
	p.mu.Unlock()
	if userID == "" || who.UserID != userID {
		return p.Provider.Grants(ctx, who, s)
	}
	doc, err := policy.ParseNew([]byte(`{"Version":"5.0","Statement":[` +
		`{"Effect":"Allow","Action":["*"],"Resource":["*"]},` +
		`{"Effect":"Deny","Action":["` + denied + `"],"Resource":["*"]}]}`))
	if err != nil {
		return authz.Grants{}, err
	}
	return authz.Grants{Sources: []policy.Source{{Name: "all-but-one", Policy: doc}}}, nil
}

func (p *allBut) deny(action string) {
	p.mu.Lock()
	p.denied = action
	p.mu.Unlock()
}

// authzInstance is a whole server under -iam=enforce, in memory.
type authzInstance struct {
	handler http.Handler
	store   store.Store
	engine  *lifecycle.Engine
	objects string
	sink    *eventSink
	grants  *allBut
	admin   identity.Credentials
	caller  identity.Credentials
	vars    map[string]string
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
		vars: map[string]string{"p": authzProject, "account": account.ID},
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
	services, hosted, err := buildServices(t.Context(), cfg, authzProject, in.objects, in.store, nil,
		in.engine, gen, log, directory, vlt, audit.DirReader(t.TempDir()), in.sink)
	if err != nil {
		t.Fatal(err)
	}
	in.grants = &allBut{Provider: permissions(services)}
	srv, err := server.New(server.Options{
		Config: cfg, ProjectID: authzProject, Logger: log, Store: in.store, Engine: in.engine, IDs: gen,
		Services: services, HostedReporters: hosted, Directory: directory,
		Tokens: tokenChecker(services), Permissions: in.grants, Accounts: accounts(services),
		Agents: agentsOf(services), Temporary: temporary(services), Sealer: vlt, Audit: in.sink,
	})
	if err != nil {
		t.Fatal(err)
	}
	in.handler = srv.Handler()

	// The restricted caller is an ordinary IAM user with a key.
	var user struct {
		User struct {
			ID string `json:"user_id"`
		} `json:"user"`
	}
	in.mustDo(t, "iam POST /v5/users", `{"name":"all-but-one"}`, &user)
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
	in.vars["user"] = user.User.ID
	certPEM, keyPEM := elbSelfSignedPEM(t)
	in.vars["cert"], in.vars["certkey"] = jsonText(t, certPEM), jsonText(t, keyPEM)
	in.settle(t)
	in.sink.take()
	return in
}

// expand replaces $name with the instance's value.
func (in *authzInstance) expand(t *testing.T, s string) string {
	t.Helper()
	return os.Expand(s, func(name string) string {
		v, ok := in.vars[name]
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
func (in *authzInstance) save(t *testing.T, s authzStep, w *httptest.ResponseRecorder) {
	t.Helper()
	if s.save == "" {
		return
	}
	body := w.Body.Bytes()
	for _, f := range strings.Fields(in.expand(t, s.save)) {
		name, path, _ := strings.Cut(f, "=")
		if tag, ok := strings.CutPrefix(path, "xml:"); ok {
			_, after, _ := strings.Cut(string(body), "<"+tag+">")
			v, _, ok := strings.Cut(after, "</"+tag+">")
			if !ok {
				t.Fatalf("%s: no <%s> in %s", s.req, tag, body)
			}
			in.vars[name] = v
			continue
		}
		if h, ok := strings.CutPrefix(path, "header:"); ok {
			in.vars[name] = w.Header().Get(h)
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
		in.vars[name] = fmt.Sprint(v)
		if text, ok := v.(string); ok {
			in.vars[name] = jsonText(t, text)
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

// asAdmin sends a step as the administrator, checks that it succeeds,
// and returns the event it recorded.
func (in *authzInstance) asAdmin(t *testing.T, s authzStep) audit.Event {
	t.Helper()
	in.sink.take()
	w := in.do(t, in.admin, in.expand(t, s.req), in.expand(t, s.body), in.expandAll(t, s.header))
	if w.Code >= http.StatusMultipleChoices {
		t.Fatalf("%s: the administrator got %d %s", s.req, w.Code, w.Body)
	}
	in.save(t, s, w)
	for _, e := range in.sink.take() {
		if e.Kind == audit.KindAPI {
			in.settle(t)
			return e
		}
	}
	t.Fatalf("%s: no audit event", s.req)
	return audit.Event{}
}

func (in *authzInstance) expandAll(t *testing.T, ss []string) []string {
	t.Helper()
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = in.expand(t, s)
	}
	return out
}

// refused sends a step as the caller who may do everything but action,
// and checks that it is refused for that and changes nothing.
func (in *authzInstance) refused(t *testing.T, s authzStep, action string) {
	t.Helper()
	in.settle(t)
	in.sink.take()
	before := in.state(t)
	in.grants.deny(action)
	w := in.do(t, in.caller, in.expand(t, s.req), in.expand(t, s.body), in.expandAll(t, s.header))
	in.settle(t)
	switch refused := w.Code == http.StatusForbidden; {
	case s.perKey && (w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "<Code>AccessDenied</Code>")):
		t.Errorf("%s without %s = %d %s, want an AccessDenied error for the key", s.req, action, w.Code, w.Body)
	case !s.perKey && !refused:
		t.Errorf("%s without %s = %d %s, want 403", s.req, action, w.Code, w.Body)
	}
	if d := before.diff(in.state(t)); len(d) > 0 {
		t.Errorf("%s without %s changed the state: %s", s.req, action, strings.Join(d, ", "))
	}
	events := in.sink.take()
	if len(events) != 1 {
		t.Errorf("%s without %s recorded %d events, want the refusal alone", s.req, action, len(events))
	}
	for _, e := range events {
		if e.Decision.Outcome != audit.OutcomeDenied || e.Decision.By != audit.ByPolicy {
			t.Errorf("%s without %s recorded %s %s, decision %+v; want a denial by policy", s.req, action, e.Kind, e.Op.Operation, e.Decision)
		}
		if n := len(e.Op.Actions); n == 0 || e.Op.Actions[n-1] != action {
			t.Errorf("%s without %s was refused for %v", s.req, action, e.Op.Actions)
		}
	}
}

// contractOf returns the service, method and route pattern an event was
// served by, as routeContract.route names it, and what it must check.
func contractOf(req string, e audit.Event) (name string, actions []string, write bool) {
	service, _, _ := strings.Cut(req, " ")
	if service == "obs" {
		for _, c := range obsContracts {
			if c.op == e.Op.Operation {
				return "obs " + c.op, strings.Fields(c.action), c.write
			}
		}
		return "obs " + e.Op.Operation, nil, false
	}
	name = service + " " + e.Op.Method + " " + e.Op.Route
	for _, c := range routeContracts {
		if c.route == name {
			return name, strings.Fields(c.actions), c.write
		}
	}
	return name, nil, false
}

// TestAuthorizationBeforeMutation runs every flow, and checks that the
// flows cover every write a permission guards, under each action its
// contract names, except those beforeMutationExempt lists.
func TestAuthorizationBeforeMutation(t *testing.T) {
	var mu sync.Mutex
	covered := map[string]bool{} // route and action
	var dependencies atomic.Int64
	t.Run("flows", func(t *testing.T) {
		for _, flow := range authzFlows {
			t.Run(flow.name, func(t *testing.T) {
				t.Parallel()
				control, subject := newAuthzInstance(t), newAuthzInstance(t)
				for _, s := range flow.steps {
					before := control.state(t)
					e := control.asAdmin(t, s)
					name, actions, write := contractOf(s.req, e)
					if changed := len(before.diff(control.state(t))) > 0; write && changed == s.pure {
						t.Errorf("%s: the administrator's request changed the state: %v; pure: %v", s.req, changed, s.pure)
					}
					deny := s.deny
					if deny == "" && len(actions) == 1 {
						deny = actions[0]
					}
					switch {
					case len(actions) == 0:
						// Nothing to withhold: only a step others build on.
					case !slices.Contains(actions, deny):
						t.Errorf("%s: withholds %q, the contract of %s names %v", s.req, deny, name, actions)
					default:
						subject.refused(t, s, deny)
						mu.Lock()
						covered[name+" "+deny] = true
						mu.Unlock()
					}
					// What the request also needed, such as a data key of KMS.
					for _, a := range e.Op.Actions {
						if write && a != deny && !slices.Contains(actions, a) {
							subject.refused(t, s, a)
							dependencies.Add(1)
						}
					}
					subject.asAdmin(t, s)
				}
			})
		}
	})

	writes, refused, missing := 0, 0, 0
	actionless := 0
	check := func(route string, actions []string) {
		if why := actionlessWrites[route]; (why != "") != (len(actions) == 0) {
			t.Errorf("%s: its contract names the actions %v, actionlessWrites says %q", route, actions, why)
		}
		if len(actions) == 0 {
			actionless++
		}
		for _, a := range actions {
			writes++
			key := route + " " + a
			switch why, exempt := beforeMutationExempt[key]; {
			case exempt && covered[key]:
				t.Errorf("%s is covered: remove it from beforeMutationExempt", key)
			case exempt && why == "":
				t.Errorf("%s: exempt without a reason", key)
			case exempt:
				missing++
			case covered[key]:
				refused++
			default:
				t.Errorf("%s: no step in authzFlows withholds this action; add one", key)
			}
		}
	}
	for _, c := range routeContracts {
		if c.write {
			check(c.route, strings.Fields(c.actions))
		}
	}
	for _, c := range obsContracts {
		if c.write {
			check("obs "+c.op, strings.Fields(c.action))
		}
	}
	if missing != len(beforeMutationExempt) {
		t.Errorf("beforeMutationExempt has %d entries, %d of them writes a contract names", len(beforeMutationExempt), missing)
	}
	if actionless != len(actionlessWrites) {
		t.Errorf("actionlessWrites has %d entries, %d of them writes without an action", len(actionlessWrites), actionless)
	}
	if !t.Failed() {
		t.Logf("%d writes, by route and action: %d refused before any change, %d exempt; %d more writes name no action; %d refusals of an action the request also needed",
			writes, refused, missing, actionless, dependencies.Load())
	}
}
