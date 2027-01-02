package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/agents"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/authority"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
)

// databases is an RDS with real effects: a delete removes, once.
type databases struct {
	mu      sync.Mutex
	live    map[string]bool
	deleted int
	bodies  []string // of the changes that reached a handler
}

func (*databases) Name() string    { return "rds" }
func (*databases) Version() string { return "v3" }

func (d *databases) Routes(r chi.Router) {
	r.Use(authz.Service(authz.ServiceOptions{Name: "rds"}))
	one := authz.Param("instance", "id")
	r.With(reqctx.Op("DeleteInstance"), authz.Action("rds:instance:deleteInstance", one)).Delete("/v3/{project_id}/instances/{id}", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		if id := chi.URLParam(r, "id"); d.live[id] {
			delete(d.live, id)
			d.deleted++
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	change := func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		d.mu.Lock()
		d.bodies = append(d.bodies, string(b))
		d.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}
	r.With(reqctx.Op("RestartInstance"), authz.Action("rds:instance:restart", one)).Post("/v3/{project_id}/instances/{id}/restart", change)
	r.With(reqctx.Op("ModifySpec"), authz.Action("rds:instance:modifySpec")).Post("/v3/{project_id}/spec", change)
	r.With(reqctx.Op("ExtendMany"), authz.Defer()).Post("/v3/{project_id}/extend", func(w http.ResponseWriter, r *http.Request) {
		var many []authz.Resource
		for i := range approval.DefaultLimits.Targets + 1 {
			many = append(many, authz.Resource{Type: "instance", Path: fmt.Sprint("db", i)})
		}
		if err := authz.Check(r, "rds:instance:extendSpace", many...); err != nil {
			apierr.Write(w, r, apierr.StyleFlat, err)
			return
		}
		change(w, r)
	})
}

func (d *databases) ReportResources(_ context.Context, emit func(inventory.Resource) error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for id := range d.live {
		if err := emit(inventory.Resource{Type: inventory.RDSInstances, ID: id, Name: "name-" + id, RegionID: "ap-southeast-1", AccountID: enforceAccount.ID, ProjectID: testProject, Created: enforceNow}); err != nil {
			return err
		}
	}
	return nil
}

func (d *databases) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.deleted + len(d.bodies)
}

// buckets is an OBS with one bucket, whose bodies are streamed.
type buckets struct {
	mu   sync.Mutex
	got  []byte
	err  error
	runs int
	in   atomic.Bool // the handler was reached
}

func (*buckets) Name() string        { return "obs" }
func (*buckets) Version() string     { return "v1" }
func (*buckets) MaxBodyBytes() int64 { return 0 }

func (b *buckets) Routes(r chi.Router) {
	r.Use(authz.Service(authz.ServiceOptions{Name: "obs", Global: true, NoAccount: true, Style: apierr.StyleXML}))
	r.With(authz.Defer()).Handle("/*", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bucket := sigcheck.HostBucket(r.Host)
		path := strings.TrimPrefix(r.URL.EscapedPath(), "/")
		if bucket == "" {
			bucket, path, _ = strings.Cut(path, "/")
		}
		action := "obs:bucket:putEncryptionConfiguration"
		if r.Method == http.MethodPost && r.URL.Query().Has("delete") {
			action = "obs:object:deleteObject"
		} else if r.Method == http.MethodPut && path != "" && r.URL.RawQuery == "" && !r.URL.ForceQuery &&
			r.Header.Get("X-Obs-Copy-Source") == "" && r.Header.Get("X-Amz-Copy-Source") == "" {
			action = "obs:object:putObject"
		}
		if err := authz.Check(r, action, authz.Resource{Type: "bucket", Path: bucket}); err != nil {
			apierr.Write(w, r, apierr.StyleXML, err)
			return
		}
		b.in.Store(true)
		got, err := io.ReadAll(r.Body)
		b.mu.Lock()
		b.got, b.err = got, err
		b.runs++
		b.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
}

func (*buckets) ReportResources(_ context.Context, emit func(inventory.Resource) error) error {
	return emit(inventory.Resource{Type: inventory.OBSBuckets, ID: "orders", Name: "orders", RegionID: "ap-southeast-1", AccountID: enforceAccount.ID, Created: enforceNow})
}

// approvalSink keeps the events, and can stop saving them.
type approvalSink struct {
	*capture
	broken atomic.Bool
}

func (s *approvalSink) Flush(context.Context) error {
	if s.broken.Load() {
		return errDiskFull
	}
	return nil
}

func (s *approvalSink) named(op string) []audit.Event { return s.systemEvents(op) }

// sessions are temporary credentials, whose security token is their key.
type sessions struct {
	mu sync.Mutex
	of map[string]identity.Principal
}

func (s *sessions) Temporary(_ context.Context, ak, token string) (identity.Principal, string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.of[ak]
	return p, userSecret, ok && token == "token-"+ak
}

func (s *sessions) set(ak string, p identity.Principal) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p.Temporary = true
	s.of[ak] = p
}

func (s *sessions) end(ak string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.of, ak)
}

const deleteRule = `{"id":"databases","actions":["rds:instance:deleteInstance"]}`

func rulesOf(t testing.TB, rules string) *approval.Rules {
	t.Helper()
	parsed, err := approval.ParseRules([]byte(`{"version":1,"rules":[` + rules + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

// hookEnv is a server with approval rules, whose callers may do
// everything.
type hookEnv struct {
	srv   *Server
	src   *fakeAuthority
	db    *databases
	obs   *buckets
	sink  *approvalSink
	temp  *sessions
	bots  *fakeAgents
	clock *atomic.Int64 // seconds after enforceNow
}

func newHookEnv(t *testing.T, rules string, with ...func(*Options)) *hookEnv {
	t.Helper()
	e := &hookEnv{
		src:  &fakeAuthority{rules: rulesOf(t, rules), epoch: "1"},
		db:   &databases{live: map[string]bool{"db1": true, "db2": true}},
		obs:  &buckets{},
		sink: &approvalSink{capture: &capture{}}, temp: &sessions{of: map[string]identity.Principal{}},
		bots:  &fakeAgents{trip: 1, bot: agents.Record{Name: "bot", AgencyID: "agency-1"}},
		clock: &atomic.Int64{},
	}
	base := newEnforceEnv(t, config.IAMEnforce, append([]func(*Options){func(o *Options) {
		o.Services = []Service{e.db, e.obs, &fakeService{name: "vpc"}}
		o.Approvals, o.Permissions, o.Audit, o.Temporary, o.Agents = e.src, allowAll{}, e.sink, e.temp, e.bots
		o.Now = e.now
	}}, with...)...)
	e.srv = base.srv
	return e
}

func (e *hookEnv) now() time.Time { return enforceNow.Add(time.Duration(e.clock.Load()) * time.Second) }

// caller is who signs a request, and from where.
type caller struct {
	key, secret, token string
	session            bool
	network            bool
}

var (
	alice      = caller{key: userKey, secret: userSecret}
	rootCaller = caller{key: enforceAdmin.AccessKey, secret: enforceAdmin.SecretKey}
)

func session(ak string) caller { return caller{key: ak, secret: userSecret, session: true} }

func (e *hookEnv) do(c caller, method, path, body string, header ...string) (int, string) {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	return e.serve(c, r, body, header...)
}

func (e *hookEnv) serve(c caller, r *http.Request, body string, header ...string) (int, string) {
	r.Host = "localhost"
	for i := 0; i < len(header); i += 2 {
		r.Header.Add(header[i], header[i+1])
	}
	if c.token != "" {
		r.Header.Set("X-Auth-Token", c.token)
	}
	if c.session {
		r.Header.Set("X-Security-Token", "token-"+c.key)
	}
	if c.key != "" {
		sigcheck.SignSDKHMAC(r, c.key, c.secret, r.URL.Path, []byte(body), e.now())
	}
	h := e.srv.Handler()
	if c.network {
		h = e.srv.NetworkHandler()
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

const dbPath = "/rds/v3/" + testProject + "/instances/"

func (e *hookEnv) del(c caller, id string) (int, string) {
	return e.do(c, http.MethodDelete, dbPath+id, "")
}

// ask sends c's delete of id, which must begin to wait.
func (e *hookEnv) ask(t *testing.T, c caller, id string) string {
	t.Helper()
	return waitsAs(t, func() (int, string) { return e.del(c, id) })
}

func waitsAs(t *testing.T, call func() (int, string)) string {
	t.Helper()
	code, body := call()
	var out struct {
		Code string `json:"error_code"`
		Msg  string `json:"error_msg"`
	}
	_ = json.Unmarshal([]byte(body), &out)
	_, id, _ := strings.Cut(out.Msg, "waiting as ")
	id, _, _ = strings.Cut(id, ":")
	if code != http.StatusForbidden || out.Code != approval.CodeNeeded || !strings.HasPrefix(id, "ap-") {
		t.Fatalf("%d %s, want 403 %s", code, body, approval.CodeNeeded)
	}
	return id
}

// answerTo is the body of an answer to what details show.
func answerTo(details []byte) string {
	sum := sha256.Sum256(details)
	return `{"shown":"` + hex.EncodeToString(sum[:]) + `"}`
}

// answer is the administrator's answer, through the API.
func (e *hookEnv) answer(t *testing.T, c caller, id, what string) (int, string) {
	t.Helper()
	a, ok := e.srv.approvals.Get(id)
	if !ok {
		t.Fatalf("no approval %s", id)
	}
	details, err := detailsJSON(a)
	if err != nil {
		t.Fatal(err)
	}
	return e.do(c, http.MethodPost, "/_weistack/approvals/"+id+"/"+what, answerTo(details))
}

func (e *hookEnv) approve(t *testing.T, id string) {
	t.Helper()
	if code, body := e.answer(t, rootCaller, id, "approve"); code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, body)
	}
}

func (e *hookEnv) state(t *testing.T, id string) approval.State {
	t.Helper()
	a, ok := e.srv.approvals.Get(id)
	if !ok {
		t.Fatalf("no approval %s", id)
	}
	return a.State
}

func (e *hookEnv) waiting() (n int) {
	for _, a := range e.srv.approvals.List() {
		if a.State == approval.Pending {
			n++
		}
	}
	return n
}

// refusedAs wants the exact refusal of a call that cannot be approved, and
// nothing kept.
func (e *hookEnv) refusedAs(t *testing.T, name, reason string, code int, body string) {
	t.Helper()
	want := "This request needs a person's approval, and it cannot be given here: " + reason + "."
	if code != http.StatusForbidden || !strings.Contains(body, approval.CodeUnavailable) || !strings.Contains(html(body), want) {
		t.Errorf("%s: %d %s, want %s %q", name, code, body, approval.CodeUnavailable, want)
	}
	if n := len(e.srv.approvals.List()); n != 0 {
		t.Errorf("%s: %d approvals are kept", name, n)
	}
	if n := e.db.count() + e.obs.runs; n != 0 {
		t.Errorf("%s: %d calls ran", name, n)
	}
}

// html undoes what XML and JSON do to an apostrophe.
func html(s string) string { return strings.NewReplacer("&#39;", "'", `\u0027`, "'").Replace(s) }

func TestApprovalsOff(t *testing.T) {
	t.Parallel()
	e := newHookEnv(t, deleteRule, func(o *Options) { o.Config.Approvals = config.ApprovalsDeny })
	code, body := e.del(alice, "db1")
	e.refusedAs(t, "-approvals=deny", approval.ReasonOff, code, body)
	if code, _ := e.del(rootCaller, "db1"); code != http.StatusAccepted {
		t.Errorf("the administrator: %d", code)
	}
}

// The people behind one permanent key share its approvals, as an agent's
// next session has another key. Nobody else does.
func TestSiblingCredentials(t *testing.T) {
	t.Parallel()
	bot := func(root string) identity.Principal {
		return identity.Principal{AccountID: enforceAccount.ID, AgencyID: "agency-1", AgencyName: agents.IdentityName("bot"), RootKey: root, RootUser: "alice"}
	}
	named := func(p identity.Principal, name string) identity.Principal { p.SessionName = name; return p }

	t.Run("a race of one root key's sessions", func(t *testing.T) {
		t.Parallel()
		const callers = 50
		e := newHookEnv(t, deleteRule)
		for i := range callers {
			e.temp.set(fmt.Sprintf("SESSION%013d", i), named(bot("K"), fmt.Sprint("s", i)))
		}
		id := e.ask(t, session(fmt.Sprintf("SESSION%013d", 0)), "db1")
		e.approve(t, id)
		var wg sync.WaitGroup
		var ran, no atomic.Int32
		start := make(chan struct{})
		for i := range callers {
			wg.Go(func() {
				<-start
				switch code, body := e.del(session(fmt.Sprintf("SESSION%013d", i)), "db1"); code {
				case http.StatusAccepted:
					ran.Add(1)
				case http.StatusForbidden:
					no.Add(1)
				default:
					t.Errorf("caller %d: %d %s", i, code, body)
				}
			})
		}
		close(start)
		wg.Wait()
		used := e.sink.named(approval.EventUsed)
		if ran.Load() != 1 || no.Load() != callers-1 || e.db.count() != 1 || len(used) != 1 || e.waiting() > 1 {
			t.Fatalf("%d ran, %d refused, %d effects, %d uses, %d wait", ran.Load(), no.Load(), e.db.count(), len(used), e.waiting())
		}
		if ev := used[0]; ev.Approval.ID != id || ev.Approval.AskerSession != "s0" || !strings.HasPrefix(ev.Actor.SessionName, "s") {
			t.Errorf("the use: %+v by %+v", ev.Approval, ev.Actor)
		}
	})

	narrowed, longer := bot("K"), bot("K")
	narrowed.Session = &identity.Session{Policy: `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["*:*:*"]}]}`}
	longer.Via = &identity.Lineage{Links: []identity.Link{{AccountID: enforceAccount.ID, UserID: "u1"}}}
	for name, tt := range map[string]struct {
		asks, tries identity.Principal
		same        bool
	}{
		"another session of the root key": {bot("K"), bot("K"), true},
		"another root key":                {bot("K"), bot("L"), false},
		"another session policy":          {bot("K"), narrowed, false},
		"one more link in the lineage":    {bot("K"), longer, false},
		"no root key, as issued before":   {bot(""), bot(""), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			const first, second = "FIRST000000000000000", "SECOND00000000000000"
			e := newHookEnv(t, deleteRule)
			e.temp.set(first, named(tt.asks, "one"))
			e.temp.set(second, named(tt.tries, "two"))
			id := e.ask(t, session(first), "db1")
			e.approve(t, id)
			if tt.same {
				e.temp.end(first) // it has expired: a new one retries
				if code, body := e.del(session(second), "db1"); code != http.StatusAccepted {
					t.Fatalf("%d %s", code, body)
				}
				used := e.sink.named(approval.EventUsed)
				if len(used) != 1 || used[0].Approval.AskerSession != "one" || used[0].Actor.SessionName != "two" {
					t.Errorf("the use: %+v", used)
				}
				return
			}
			if other := e.ask(t, session(second), "db1"); other == id || e.db.count() != 0 {
				t.Fatalf("it uses %s, %d effects", id, e.db.count())
			}
			if code, body := e.del(session(first), "db1"); code != http.StatusAccepted {
				t.Errorf("whoever asked: %d %s", code, body)
			}
		})
	}

	t.Run("the user's second key", func(t *testing.T) {
		t.Parallel()
		const second = "USERKEY2000000000000"
		e := newHookEnv(t, deleteRule)
		p, _ := e.srv.dir.Lookup(userKey)
		if err := e.srv.dir.Register(second, p, userSecret); err != nil {
			t.Fatal(err)
		}
		e.approve(t, e.ask(t, alice, "db1"))
		e.ask(t, caller{key: second, secret: userSecret}, "db1")
		if e.db.count() != 0 {
			t.Error("the second key used the first one's approval")
		}
	})
}

func (e *hookEnv) put(t *testing.T, body io.Reader, header ...string) (int, string) {
	t.Helper()
	return e.putAs(t, "UNSIGNED-PAYLOAD", body, header...)
}

func (e *hookEnv) putAs(t *testing.T, payload string, body io.Reader, header ...string) (int, string) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPut, "/obs/orders", body)
	r.Host = "localhost"
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	sigcheck.SignV4(r, userKey, userSecret, "ap-southeast-1", "/obs/orders", payload, e.now())
	w := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func (e *hookEnv) obsCall(t *testing.T, method, host, target string, body io.Reader, header ...string) (int, string) {
	t.Helper()
	r := httptest.NewRequest(method, target, body)
	r.Host = host
	scheme := ""
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
		lower := strings.ToLower(header[i])
		if strings.HasPrefix(lower, "x-obs-") {
			scheme = sigcheck.SchemeOBS
		} else if strings.HasPrefix(lower, "x-amz-") && scheme == "" {
			scheme = sigcheck.SchemeAWS
		}
	}
	if scheme != "" {
		res := r.URL.EscapedPath()
		if b := sigcheck.HostBucketAsSent(host); b != "" {
			res = "/" + b + res
		}
		sigcheck.SignV2(r, scheme, userKey, userSecret, res, e.now())
	} else {
		sigcheck.SignV4(r, userKey, userSecret, "ap-southeast-1", r.URL.EscapedPath(), "UNSIGNED-PAYLOAD", e.now())
	}
	w := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

const encryptionRule = `{"id":"encryption","actions":["obs:bucket:putEncryptionConfiguration"]}`

// No signature covers this body, so only the approval can.
func TestBodyIsBoundAsReceived(t *testing.T) {
	t.Parallel()
	e := newHookEnv(t, encryptionRule)
	const shown, other = "<Encryption>on</Encryption>", "<Encryption>no</Encryption>"
	if code, body := e.put(t, strings.NewReader(shown)); code != http.StatusForbidden || !strings.Contains(body, approval.CodeNeeded) {
		t.Fatalf("%d %s", code, body)
	}
	e.approve(t, e.srv.approvals.List()[0].ID)
	if code, body := e.put(t, strings.NewReader(other)); code != http.StatusForbidden || !strings.Contains(body, approval.CodeNeeded) || e.obs.runs != 0 {
		t.Fatalf("another body: %d %s, %d runs", code, body, e.obs.runs)
	}
	if code, body := e.put(t, strings.NewReader(shown)); code != http.StatusOK || string(e.obs.got) != shown {
		t.Fatalf("the body that was approved: %d %s, the handler got %q", code, body, e.obs.got)
	}
}

// An OBS object upload's body is data, not an instruction: plain text and
// binary uploads can be approved, arrive unchanged, and keep kind "other"
// without text in the approval details.
func TestOBSObjectUploadCanBeApproved(t *testing.T) {
	t.Parallel()
	const rule = `{"id":"objects","actions":["obs:object:putObject"]}`
	for name, tt := range map[string]struct {
		host        string
		target      string
		contentType string
		body        string
	}{
		"plain text upload, path":          {"localhost", "/obs/orders/notes.txt", "text/plain", "hello world\nsecond line\n"},
		"binary upload, path":              {"localhost", "/obs/orders/report.pdf", "application/pdf", "%PDF-1.7\x00\xff\xfe\x01\x02"},
		"binary upload, host":              {"orders.obs.localhost", "/report.pdf", "application/octet-stream", "\x89PNG\r\n\x1a\n\x00\xff"},
		"object named encryption, path":    {"localhost", "/obs/orders/encryption", "text/plain", "not xml <"},
		"object named policy, path":        {"localhost", "/obs/orders/policy", "application/octet-stream", "%PDF\x00"},
		"object named encryption, host":    {"orders.obs.localhost", "/encryption", "text/plain", "plain text about encryption"},
		"object named acl, host":           {"orders.obs.localhost", "/acl", "application/octet-stream", "\x00\x01\x02\x03"},
		"object with stray XML byte, path": {"localhost", "/obs/orders/raw.xml", "application/xml", "<doc/>extra<"},
		"object with duplicate JSON, host": {"orders.obs.localhost", "/raw.json", "application/json", `{"a":1,"A":2}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newHookEnv(t, rule)
			call := func(body string) (int, string) {
				return e.obsCall(t, http.MethodPut, tt.host, tt.target, strings.NewReader(body), "Content-Type", tt.contentType)
			}
			code, resp := call(tt.body)
			if code != http.StatusForbidden || !strings.Contains(resp, approval.CodeNeeded) {
				t.Fatalf("first upload: %d %s, want 403 %s", code, resp, approval.CodeNeeded)
			}
			list := e.srv.approvals.List()
			if len(list) != 1 {
				t.Fatalf("waiting approvals = %d, want 1", len(list))
			}
			id := list[0].ID

			// Details keep kind: "other" with no text and the full SHA-256.
			dCode, dBody := e.do(rootCaller, http.MethodGet, "/_weistack/approvals/"+id+"/details", "")
			if dCode != http.StatusOK {
				t.Fatalf("details: %d %s", dCode, dBody)
			}
			var details approvalDetails
			if err := json.Unmarshal([]byte(dBody), &details); err != nil {
				t.Fatalf("decode details: %v", err)
			}
			wantSum := sha256.Sum256([]byte(tt.body))
			if details.Body.Kind != "other" || details.Body.Text != "" ||
				details.Body.Bytes != len(tt.body) || details.Body.SHA256 != hex.EncodeToString(wantSum[:]) {
				t.Fatalf("details.Body = %+v, want kind=other, no text, bytes=%d, sha256=%x", details.Body, len(tt.body), wantSum)
			}

			e.approve(t, id)

			// A different body does not reuse the approval.
			if code, resp := call(tt.body + "!"); code != http.StatusForbidden || !strings.Contains(resp, approval.CodeNeeded) || e.obs.runs != 0 {
				t.Fatalf("modified body: %d %s, runs=%d", code, resp, e.obs.runs)
			}
			// The approved body arrives unchanged.
			if code, resp := call(tt.body); code != http.StatusOK || string(e.obs.got) != tt.body || e.obs.runs != 1 {
				t.Fatalf("approved retry: %d %s, got=%q want=%q, runs=%d", code, resp, e.obs.got, tt.body, e.obs.runs)
			}
		})
	}
}

// brokenAfter fails once its text is read.
type brokenAfter struct{ io.Reader }

var errBroken = errors.New("the connection broke")

func (b brokenAfter) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if errors.Is(err, io.EOF) {
		err = errBroken
	}
	return n, err
}

// With rules in force every body is read ahead of its handler, which must
// not notice.
func TestBodyReachesTheHandler(t *testing.T) {
	t.Parallel()
	for _, size := range []int{0, 1, audit.MaxBodyBytes, audit.MaxBodyBytes + 1, 5 << 20} {
		e := newHookEnv(t, deleteRule)
		want := strings.Repeat("0123456789abcdef", size/16+1)[:size]
		if code, body := e.put(t, strings.NewReader(want)); code != http.StatusOK || e.obs.err != nil || string(e.obs.got) != want {
			t.Errorf("%d bytes: %d %s, the handler got %d bytes, %v", size, code, body, len(e.obs.got), e.obs.err)
		}
		if size == 0 {
			continue
		}
		if code, _ := e.put(t, brokenAfter{strings.NewReader(want)}); code != http.StatusOK || !errors.Is(e.obs.err, errBroken) || string(e.obs.got) != want {
			t.Errorf("a read error after %d bytes: %d, the handler got %d bytes, %v", size, code, len(e.obs.got), e.obs.err)
		}
	}
}

func TestUnapprovable(t *testing.T) {
	t.Parallel()
	const (
		all     = `{"id":"all","actions":["rds:*:*","obs:*:*"]}`
		restart = "/rds/v3/" + testProject + "/instances/db1/restart"
	)
	long := strings.Repeat("x", audit.MaxBodyBytes)
	post := func(path, body string, header ...string) func(*hookEnv) (int, string) {
		return func(e *hookEnv) (int, string) { return e.do(alice, http.MethodPost, path, body, header...) }
	}
	putBody := func(body string) func(*hookEnv) (int, string) {
		return func(e *hookEnv) (int, string) { return e.put(t, strings.NewReader(body)) }
	}
	for name, tt := range map[string]struct {
		reason string
		call   func(*hookEnv) (int, string)
	}{
		"a body over the limit": {approval.ReasonTooLarge, post(restart, `{"a":"`+long+`"}`)},
		"a query over it":       {approval.ReasonTooLarge, post(restart+"?a="+long, `{}`)},
		"a header over it":      {approval.ReasonTooLarge, post(restart, `{}`, "X-Note", long)},
		"not JSON":              {approval.ReasonUnreadable, post(restart, `restart`)},
		"two documents":         {approval.ReasonUnreadable, post(restart, `{} {}`)},
		"a repeated field":      {approval.ReasonUnreadable, post(restart, `{"force":false,"Force":true}`)},
		"trailers": {approval.ReasonUnreadable, func(e *hookEnv) (int, string) {
			r := httptest.NewRequest(http.MethodPost, restart, strings.NewReader(`{}`))
			r.Trailer = http.Header{"X-More": nil}
			return e.serve(alice, r, `{}`)
		}},
		"an upload in signed chunks": {approval.ReasonUnreadable, func(e *hookEnv) (int, string) {
			return e.putAs(t, "STREAMING-UNSIGNED-PAYLOAD-TRAILER", strings.NewReader("0\r\n\r\n"))
		}},
		"an upload in chunks, by its encoding only": {approval.ReasonUnreadable, func(e *hookEnv) (int, string) {
			return e.obsCall(t, http.MethodPut, "localhost", "/obs/orders/notes.txt", strings.NewReader("5\r\nhello\r\n0\r\n\r\n"), "Content-Encoding", "gzip, aws-chunked")
		}},
		"a body that breaks off": {approval.ReasonUnreadable, func(e *hookEnv) (int, string) {
			return e.put(t, brokenAfter{strings.NewReader("<a/>")})
		}},
		"XML with more after it":  {approval.ReasonUnreadable, putBody(`<Encryption>on</Encryption><`)},
		"XML that is not UTF-8":   {approval.ReasonUnreadable, putBody("<Encryption>\xff</Encryption>")},
		"a repeated field in OBS": {approval.ReasonUnreadable, putBody(`{"Policy":"a","policy":"b"}`)},
		"a binary bucket body":    {approval.ReasonUnreadable, putBody("%PDF\x00")},
		"XML config stray byte, path": {approval.ReasonUnreadable, func(e *hookEnv) (int, string) {
			return e.obsCall(t, http.MethodPut, "localhost", "/obs/orders?encryption", strings.NewReader(`<Encryption>on</Encryption><`))
		}},
		"XML config stray byte, host": {approval.ReasonUnreadable, func(e *hookEnv) (int, string) {
			return e.obsCall(t, http.MethodPut, "orders.obs.localhost", "/?encryption", strings.NewReader(`<Encryption>on</Encryption><`))
		}},
		"bucket policy repeated, host": {approval.ReasonUnreadable, func(e *hookEnv) (int, string) {
			return e.obsCall(t, http.MethodPut, "orders.obs.localhost", "/?policy", strings.NewReader(`{"Statement":[],"statement":[]}`))
		}},
		"bucket ACL stray byte, host": {approval.ReasonUnreadable, func(e *hookEnv) (int, string) {
			return e.obsCall(t, http.MethodPut, "orders.obs.localhost", "/?acl", strings.NewReader(`<AccessControlPolicy/><`))
		}},
		"create bucket binary, host": {approval.ReasonUnreadable, func(e *hookEnv) (int, string) {
			return e.obsCall(t, http.MethodPut, "orders.obs.localhost", "/", strings.NewReader("%PDF\x00"))
		}},
		"create bucket trailing slash": {approval.ReasonUnreadable, func(e *hookEnv) (int, string) {
			return e.obsCall(t, http.MethodPut, "localhost", "/obs/orders/", strings.NewReader("%PDF\x00"))
		}},
		"batch delete stray byte, path": {approval.ReasonUnreadable, func(e *hookEnv) (int, string) {
			return e.obsCall(t, http.MethodPost, "localhost", "/obs/orders?delete", strings.NewReader(`<Delete/><`))
		}},
		"batch delete stray byte, host": {approval.ReasonUnreadable, func(e *hookEnv) (int, string) {
			return e.obsCall(t, http.MethodPost, "orders.obs.localhost", "/?delete", strings.NewReader(`<Delete/><`))
		}},
		"object with query": {approval.ReasonUnreadable, func(e *hookEnv) (int, string) {
			return e.obsCall(t, http.MethodPut, "localhost", "/obs/orders/notes.txt?acl", strings.NewReader("plain text"))
		}},
		"object with empty query": {approval.ReasonUnreadable, func(e *hookEnv) (int, string) {
			return e.obsCall(t, http.MethodPut, "localhost", "/obs/orders/notes.txt?", strings.NewReader("plain text"))
		}},
		"object with query, host": {approval.ReasonUnreadable, func(e *hookEnv) (int, string) {
			return e.obsCall(t, http.MethodPut, "orders.obs.localhost", "/notes.txt?tagging", strings.NewReader("plain text"))
		}},
		"object copy x-obs": {approval.ReasonUnreadable, func(e *hookEnv) (int, string) {
			return e.obsCall(t, http.MethodPut, "localhost", "/obs/orders/notes.txt", strings.NewReader("plain text"), "X-Obs-Copy-Source", "/orders/src")
		}},
		"object copy x-amz": {approval.ReasonUnreadable, func(e *hookEnv) (int, string) {
			return e.obsCall(t, http.MethodPut, "localhost", "/obs/orders/notes.txt", strings.NewReader("plain text"), "X-Amz-Copy-Source", "/orders/src")
		}},
		"object copy x-obs, host": {approval.ReasonUnreadable, func(e *hookEnv) (int, string) {
			return e.obsCall(t, http.MethodPut, "orders.obs.localhost", "/notes.txt", strings.NewReader("plain text"), "X-Obs-Copy-Source", "/orders/src")
		}},
		"unclear path, empty bucket": {approval.ReasonUnreadable, func(e *hookEnv) (int, string) {
			return e.obsCall(t, http.MethodPut, "localhost", "/obs//notes.txt", strings.NewReader("%PDF\x00"))
		}},
		"unclear path, encoded slash": {approval.ReasonUnreadable, func(e *hookEnv) (int, string) {
			return e.obsCall(t, http.MethodPut, "localhost", "/obs/orders%2Fnotes.txt", strings.NewReader("%PDF\x00"))
		}},
		"object upload over body limit": {approval.ReasonTooLarge, func(e *hookEnv) (int, string) {
			return e.obsCall(t, http.MethodPut, "localhost", "/obs/orders/big.bin", strings.NewReader(long+"x"))
		}},
		"a pre-signed URL": {approval.ReasonPresigned, func(e *hookEnv) (int, string) {
			exp := fmt.Sprint(e.now().Add(time.Hour).Unix())
			sig := sigcheck.PresignV2(http.MethodPut, userSecret, exp, "/orders")
			r := request(http.MethodPut, "http://obs.localhost/orders?AccessKeyId="+userKey+"&Expires="+exp+"&Signature="+sig, "")
			w := httptest.NewRecorder()
			e.srv.Handler().ServeHTTP(w, r)
			return w.Code, w.Body.String()
		}},
		"no resource named": {approval.ReasonUnclear, post("/rds/v3/"+testProject+"/spec", `{}`)},
		"no such resource":  {approval.ReasonMissing, func(e *hookEnv) (int, string) { return e.del(alice, "db9") }},
		"too many targets": {approval.ReasonTargets(approval.DefaultLimits.Targets), func(e *hookEnv) (int, string) {
			e.db.mu.Lock()
			for i := range approval.DefaultLimits.Targets + 1 {
				e.db.live[fmt.Sprint("db", i)] = true
			}
			e.db.mu.Unlock()
			return post("/rds/v3/"+testProject+"/extend", `{}`)(e)
		}},
		// Several apply: the first in the table of reasons is given.
		"too many, and missing":  {approval.ReasonMissing, post("/rds/v3/"+testProject+"/extend", `{}`)},
		"too large, and missing": {approval.ReasonTooLarge, post("/rds/v3/"+testProject+"/instances/db9/restart", `{"a":"`+long+`"}`)},
		"a damaged authority, and too large": {approval.ReasonUnavailable, func(e *hookEnv) (int, string) {
			e.src.set("1", errors.New("authority.json is damaged"))
			return post(restart, `{"a":"`+long+`"}`)(e)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newHookEnv(t, all)
			code, body := tt.call(e)
			e.refusedAs(t, name, tt.reason, code, body)
		})
	}
}

func (f *fakeAuthority) set(epoch string, problem error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.epoch, f.problem = epoch, problem
}

// Rules that arrive while a server runs without -iam=enforce cannot be
// kept, so nothing that is checked at all passes them.
func TestRulesOnAnAcceptingServer(t *testing.T) {
	t.Parallel()
	var log strings.Builder
	src, db := &fakeAuthority{epoch: "1"}, &databases{live: map[string]bool{"db1": true}}
	opts := func(o *Options) {
		o.Services, o.Approvals, o.Permissions = []Service{db}, src, allowAll{}
		o.Audit, o.Logger = audit.Discard, slog.New(slog.NewTextHandler(&log, nil))
	}
	e := &hookEnv{srv: newEnforceEnv(t, config.IAMAccept, opts).srv, clock: &atomic.Int64{}}
	src.mu.Lock()
	src.rules, src.epoch = rulesOf(t, deleteRule), "2"
	src.mu.Unlock()
	away := alice
	away.network = true
	for range 2 {
		if code, body := e.del(away, "db1"); code != http.StatusForbidden || !strings.Contains(body, approval.ReasonUnavailable) {
			t.Errorf("another machine: %d %s", code, body)
		}
	}
	if n := strings.Count(log.String(), "-iam=enforce"); n != 1 {
		t.Errorf("%d log lines name -iam=enforce, want 1: %s", n, log.String())
	}
	if code, body := e.del(alice, "db1"); code != http.StatusAccepted {
		t.Errorf("this machine, where nothing is checked: %d %s", code, body)
	}

	if _, err := New(Options{
		Config: e.srv.cfg, ProjectID: testProject, Logger: e.srv.log, Store: e.srv.store, Engine: e.srv.engine, IDs: e.srv.ids,
		Approvals: src, Audit: audit.Discard, Dependents: withAllListers(nil),
	}); !errors.Is(err, ErrApprovalsNeedEnforce) {
		t.Errorf("a start with rules and -iam=accept: %v", err)
	}
	msg := ErrApprovalsNeedEnforce.Error()
	if dir, reset := strings.Index(msg, "-tls-dir"), strings.Index(msg, "init -reset"); dir < 0 || reset < dir {
		t.Errorf("it must offer another directory before removing the rules: %s", msg)
	}
}

func TestRulesChangeEndsApprovals(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		epoch   string
		problem error
		reason  string
	}{
		"new rules":           {"2", nil, "the rules changed"},
		"a damaged authority": {"1", errors.New("authority.json is damaged"), "the authority is damaged"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newHookEnv(t, deleteRule)
			approved, pending := e.ask(t, alice, "db1"), e.ask(t, alice, "db2")
			e.approve(t, approved)
			e.src.set(tt.epoch, tt.problem)
			if tt.problem != nil {
				for range 2 {
					if _, body := e.del(alice, "db1"); !strings.Contains(body, approval.ReasonUnavailable) || strings.Contains(body, "damaged") {
						t.Fatalf("while damaged: %s", body)
					}
				}
				if code, body := e.answer(t, rootCaller, pending, "approve"); code != http.StatusConflict {
					t.Errorf("approving while damaged: %d %s", code, body)
				}
				if n := len(e.sink.named(approval.EventUnavailable)); n != 1 {
					t.Errorf("%d events %s, want 1", n, approval.EventUnavailable)
				}
				e.src.set("1", nil) // repaired
			}
			if again := e.ask(t, alice, "db1"); again == approved || e.db.count() != 0 {
				t.Errorf("the approval outlived the change: %d effects", e.db.count())
			}
			for _, id := range []string{approved, pending} {
				if a, _ := e.srv.approvals.Get(id); a.State != approval.Invalidated || a.Reason != tt.reason {
					t.Errorf("%s: %s, %q", id, a.State, a.Reason)
				}
			}
		})
	}
}

func TestStoppedAgentLosesItsApprovals(t *testing.T) {
	t.Parallel()
	const own, chained, stranger = "BOT00000000000000000", "CHAINED0000000000000", "STRANGER000000000000"
	for name, stop := range map[string]func(*hookEnv) (int, string){
		"suspended": func(e *hookEnv) (int, string) {
			return e.do(rootCaller, http.MethodPost, "/_weistack/agents/bot/suspend", "")
		},
		"revoked": func(e *hookEnv) (int, string) {
			return e.do(rootCaller, http.MethodPost, "/_weistack/agents/bot/revoke", "")
		},
		"stopped by the breaker": func(e *hookEnv) (int, string) {
			// Another account's project, which policy denies.
			code, body := e.do(session(own), http.MethodDelete, "/rds/v3/"+strings.Repeat("9", 32)+"/instances/db1", "")
			if code == http.StatusForbidden {
				code = http.StatusOK
			}
			return code, body
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newHookEnv(t, deleteRule, func(o *Options) { o.Accounts = ownProjectOnly{} })
			account := enforceAccount.ID
			e.temp.set(own, identity.Principal{AccountID: account, AgencyID: "agency-1", AgencyName: agents.IdentityName("bot"), RootKey: "K"})
			e.temp.set(chained, identity.Principal{
				AccountID: account, AgencyID: "agency-2", AgencyName: "deploy", RootKey: "K",
				Via: &identity.Lineage{Links: []identity.Link{{AccountID: account, AgencyID: "agency-1"}}},
			})
			e.temp.set(stranger, identity.Principal{AccountID: account, AgencyID: "agency-3", AgencyName: "other", RootKey: "K"})
			ids := map[string]string{}
			for _, k := range []string{own, chained, stranger} {
				ids[k] = e.ask(t, session(k), "db1")
				e.approve(t, ids[k])
			}
			if code, body := stop(e); code/100 != 2 {
				t.Fatalf("stopping it: %d %s", code, body)
			}
			for k, want := range map[string]approval.State{own: approval.Invalidated, chained: approval.Invalidated, stranger: approval.Approved} {
				if got := e.state(t, ids[k]); got != want {
					t.Errorf("%s: %s, want %s", k, got, want)
				}
			}
		})
	}
}

// ownProjectOnly knows one project of the primary account.
type ownProjectOnly struct{ accountsAPI }

func (ownProjectOnly) ProjectOwner(project, _ string) (string, bool) {
	return enforceAccount.ID, project == testProject
}
func (ownProjectOnly) ProjectOf(string, string) string { return testProject }

func TestApprovalStateIsPrivate(t *testing.T) {
	t.Parallel()
	e := newHookEnv(t, deleteRule)
	mine := identity.Principal{AccountID: enforceAccount.ID, UserID: "u1", UserName: "alice", RootKey: "K", RootUser: "alice"}
	otherKey := mine
	otherKey.RootKey = "L"
	e.temp.set("ASKER000000000000000", mine)
	e.temp.set("SIBLING0000000000000", mine)
	e.temp.set("OTHERKEY000000000000", otherKey)
	id := e.ask(t, session("ASKER000000000000000"), "db1")
	path := "/_weistack/approvals/" + id
	for name, tt := range map[string]struct {
		as   caller
		path string
		want int
	}{
		"whoever asked":             {session("ASKER000000000000000"), path, http.StatusOK},
		"a session of the same key": {session("SIBLING0000000000000"), path, http.StatusOK},
		"the user's other key":      {session("OTHERKEY000000000000"), path, http.StatusNotFound},
		"the user, permanent key":   {alice, path, http.StatusNotFound},
		"the administrator":         {rootCaller, path, http.StatusNotFound},
		"no such approval":          {session("ASKER000000000000000"), path + "x", http.StatusNotFound},
		"nobody":                    {caller{}, path, http.StatusUnauthorized},
	} {
		code, body := e.do(tt.as, http.MethodGet, tt.path, "")
		if code != tt.want {
			t.Errorf("%s: %d %s, want %d", name, code, body, tt.want)
		}
		if tt.want == http.StatusNotFound && !strings.Contains(body, "no such approval") {
			t.Errorf("%s: %s", name, body)
		}
		if strings.Contains(body, "db1") || strings.Contains(body, "databases") {
			t.Errorf("%s reads more than the state: %s", name, body)
		}
	}
}

// adminTokens knows a token of the administrator.
type adminTokens struct{}

func (adminTokens) CheckToken(_ context.Context, token string) (identity.Principal, error) {
	if token != goodToken {
		return identity.Principal{}, auth.ErrTokenUnknown
	}
	return identity.Principal{AccountID: enforceAccount.ID, Admin: true}, nil
}

func TestOnlyTheAdministratorsOwnKeyApproves(t *testing.T) {
	t.Parallel()
	e := newHookEnv(t, deleteRule, func(o *Options) { o.Tokens = adminTokens{} })
	admin := identity.Principal{AccountID: enforceAccount.ID, Admin: true, RootKey: enforceAdmin.AccessKey}
	e.temp.set("TEMPADMIN00000000000", admin)
	e.temp.set("BOT00000000000000000", identity.Principal{AccountID: enforceAccount.ID, AgencyID: "agency-1", AgencyName: agents.IdentityName("bot"), RootKey: "K"})
	away := rootCaller
	away.network = true
	id := e.ask(t, alice, "db1")
	const base = "/_weistack/approvals"
	_, details := e.do(rootCaller, http.MethodGet, base+"/"+id+"/details", "")
	answer := answerTo([]byte(details))
	a, _ := e.srv.approvals.Get(id)
	routes := []struct{ method, path, body string }{
		{http.MethodPost, base + "/" + id + "/approve", answer},
		{http.MethodPost, base + "/" + id + "/deny", answer},
		{http.MethodGet, base + "/" + id + "/details", ""},
		{http.MethodGet, base, ""},
	}
	for name, c := range map[string]caller{
		"the administrator's token":        {token: goodToken},
		"the administrator, temporary key": session("TEMPADMIN00000000000"),
		"an agent with every permission":   session("BOT00000000000000000"),
		"whoever asked":                    alice,
		"another machine":                  away,
		"nobody":                           {},
	} {
		for _, r := range routes {
			want := http.StatusForbidden
			if name == "nobody" {
				want = http.StatusUnauthorized
			}
			if code, body := e.do(c, r.method, r.path, r.body); code != want {
				t.Errorf("%s: %s %s = %d %s, want %d", name, r.method, r.path, code, body, want)
			}
		}
	}
	if got := e.state(t, id); got != approval.Pending {
		t.Fatalf("it is %s", got)
	}
	for _, bad := range []string{``, `{}`, `{"shown":"zz"}`, strings.Replace(answer, `"}`, `00"}`, 1), `{"set":"` + a.Set.String() + `"}`} {
		if code, _ := e.do(rootCaller, http.MethodPost, routes[0].path, bad); code != http.StatusBadRequest {
			t.Errorf("answer %q: %d, want 400", bad, code)
		}
	}
	if code, _ := e.do(rootCaller, http.MethodPost, base+"/ap-none/approve", answer); code != http.StatusNotFound {
		t.Errorf("no such approval: %d", code)
	}
	for _, r := range []int{3, 2, 0} {
		if code, body := e.do(rootCaller, routes[r].method, routes[r].path, routes[r].body); code != http.StatusOK {
			t.Errorf("the administrator's own key: %s = %d %s", routes[r].path, code, body)
		}
	}
	if code, _ := e.do(rootCaller, http.MethodPost, routes[1].path, answer); code != http.StatusConflict {
		t.Errorf("an answer after the answer: %d, want 409", code)
	}
}

// While a call waits, its details stay the same to the byte, whoever sends
// it again and however long it takes, so an answer to them always counts.
// An answer to anything else decides nothing.
func TestAnAnswerCountsOnlyForWhatWasShown(t *testing.T) {
	t.Parallel()
	for what, want := range map[string]approval.State{"approve": approval.Approved, "deny": approval.Denied} {
		e := newHookEnv(t, deleteRule)
		send := func() (int, string) {
			return e.do(alice, http.MethodDelete, dbPath+"db1?b=2&a=1", `{"z":1,"password":"p","a":{"y":2,"x":3}}`,
				"Content-Type", "application/json", "X-Zeta", "1", "X-Alpha", "2", "X-Alpha", "1", "X-Subject-Token", "t")
		}
		id := waitsAs(t, send)
		other := e.ask(t, alice, "db2")
		path := "/_weistack/approvals/" + id
		_, first := e.do(rootCaller, http.MethodGet, path+"/details", "")
		_, others := e.do(rootCaller, http.MethodGet, "/_weistack/approvals/"+other+"/details", "")
		for range 20 {
			e.clock.Add(60)
			if _, out := send(); !strings.Contains(out, approval.CodeWaiting) {
				t.Fatalf("sent again: %s", out)
			}
			if _, now := e.do(rootCaller, http.MethodGet, path+"/details", ""); now != first {
				t.Fatalf("the details changed:\n%s\n%s", first, now)
			}
		}
		for name, shown := range map[string]string{
			"another call":    others,
			"another method":  strings.Replace(first, `"method":"DELETE"`, `"method":"GET"`, 1),
			"a field missing": strings.Replace(first, `"method":"DELETE",`, "", 1),
			"a field twice":   strings.TrimSuffix(first, "}") + `,"method":"GET"}`,
			"nothing":         "",
		} {
			if shown == first {
				t.Fatalf("%s: nothing is different", name)
			}
			code, out := e.do(rootCaller, http.MethodPost, path+"/"+what, answerTo([]byte(shown)))
			if code != http.StatusConflict || !strings.Contains(out, "the call still waits: run weistack approve with this ID and without -deny") {
				t.Errorf("%s, %s: %d %s, want 409", what, name, code, out)
			}
			if d, want := e.sink.last(t).Decision, (audit.Decision{Outcome: audit.OutcomeRefused, By: audit.ByAdministrator, Detail: "not what was shown"}); d != want {
				t.Errorf("%s, %s: the audit log has %+v, want %+v", what, name, d, want)
			}
			if got := e.state(t, id); got != approval.Pending {
				t.Fatalf("%s, %s: it is %s", what, name, got)
			}
		}
		if code, out := e.do(rootCaller, http.MethodPost, path+"/"+what, answerTo([]byte(first))); code != http.StatusOK || e.state(t, id) != want {
			t.Errorf("%s what was shown: %d %s, and it is %s", what, code, out, e.state(t, id))
		}
	}
}

// An answer counts, and a call runs, only once that is on disk.
func TestApprovalNeedsTheAuditLog(t *testing.T) {
	t.Parallel()
	e := newHookEnv(t, deleteRule)
	id := e.ask(t, alice, "db1")
	e.sink.broken.Store(true)
	for _, what := range []string{"approve", "deny"} {
		if code, body := e.answer(t, rootCaller, id, what); code != http.StatusServiceUnavailable || !strings.Contains(body, "WeiStack.0503") {
			t.Errorf("%s: %d %s, want 503", what, code, body)
		}
		if got := e.state(t, id); got != approval.Pending {
			t.Fatalf("after %s it is %s", what, got)
		}
	}
	e.sink.broken.Store(false)
	e.approve(t, id)
	e.sink.broken.Store(true)
	if code, body := e.del(alice, "db1"); code != http.StatusForbidden || !strings.Contains(body, approval.ReasonUnavailable) || e.db.count() != 0 {
		t.Fatalf("a use that is not recorded: %d %s, %d effects", code, body, e.db.count())
	}
	e.sink.broken.Store(false)
	if again := e.ask(t, alice, "db1"); again == id || e.state(t, id) != approval.Used {
		t.Errorf("the approval is not spent: %s", e.state(t, id))
	}

	bare := &capture{}
	o := Options{Config: e.srv.cfg, ProjectID: testProject, Logger: e.srv.log, Store: e.srv.store, Engine: e.srv.engine, IDs: e.srv.ids, Directory: e.srv.dir, Approvals: e.src, Audit: bare}
	if _, err := New(o); err == nil {
		t.Error("a start on an audit log that cannot flush")
	}
}

// Waiting for a person is not a denial: an agent that asks is not
// suspended for it.
func TestRefusalsDoNotTripTheBreaker(t *testing.T) {
	t.Parallel()
	const bot = "BOT00000000000000000"
	e := newHookEnv(t, deleteRule)
	e.temp.set(bot, identity.Principal{AccountID: enforceAccount.ID, AgencyID: "agency-1", AgencyName: agents.IdentityName("bot"), RootKey: "K"})
	id := e.ask(t, session(bot), "db1")
	calls := map[string]string{approval.CodeWaiting: "db1", approval.CodeUnavailable: "db9"}
	for code, db := range calls {
		if _, body := e.del(session(bot), db); !strings.Contains(body, code) {
			t.Fatalf("%s: %s", db, body)
		}
	}
	if code, body := e.answer(t, rootCaller, id, "deny"); code != http.StatusOK {
		t.Fatalf("deny: %d %s", code, body)
	}
	if _, body := e.del(session(bot), "db1"); !strings.Contains(body, approval.CodeDenied) {
		t.Fatalf("denied: %s", body)
	}
	if e.bots.denials != 0 || e.bots.bot.Suspended {
		t.Errorf("%d denials counted, suspended: %t", e.bots.denials, e.bots.bot.Suspended)
	}
	ev := e.sink.last(t)
	if want := (audit.Decision{Outcome: audit.OutcomeRefused, By: audit.ByApproval, Detail: approval.CodeDenied, Approval: id}); ev.Decision != want {
		t.Errorf("the decision: %+v, want %+v", ev.Decision, want)
	}
}

func TestApprovalEvents(t *testing.T) {
	t.Parallel()
	e := newHookEnv(t, deleteRule)
	e.temp.set("ASKER000000000000000", identity.Principal{AccountID: enforceAccount.ID, UserID: "u1", UserName: "alice", SessionName: "one", RootKey: "K", RootUser: "alice", RootUserID: "u1"})
	e.temp.set("USER0000000000000000", identity.Principal{AccountID: enforceAccount.ID, UserID: "u1", UserName: "alice", SessionName: "two", RootKey: "K", RootUser: "alice", RootUserID: "u1"})
	asker, user := session("ASKER000000000000000"), session("USER0000000000000000")
	targets := map[string]approval.Target{} // an ended approval keeps none
	check := func(op string, by audit.Actor, origin bool, state approval.State, how, reason, id string) {
		t.Helper()
		all := e.sink.named(op)
		if len(all) != 1 {
			t.Fatalf("%d events %s, want 1", len(all), op)
		}
		ev := all[0]
		a, _ := e.srv.approvals.Get(id)
		if len(a.Targets) > 0 {
			targets[id] = a.Targets[0]
		}
		target := targets[id]
		request := e.sink.last(t).Links // recorded just before the request's own event
		if !origin {
			request = audit.Links{}
		}
		want := audit.System(op, "approval="+id)
		want.AccountID, want.Region, want.Actor = enforceAccount.ID, "ap-southeast-1", by
		want.Links = audit.Links{Origin: request.RequestID, TraceID: request.TraceID}
		want.Approval = &audit.ApprovalInfo{
			ID: id, State: string(state), Digest: a.Digest.String(), Rules: []string{"databases"},
			Service: "rds", Method: http.MethodDelete, Path: "/v3/" + testProject + "/instances/" + target.ID,
			Asker: "alice", AskerSession: "one", AskerKeyID: "ASKER000000000000000", RootKeyID: "K", RootUserID: "u1", How: how, Reason: reason,
			Targets: []audit.ApprovalTarget{{
				Action: "rds:instance:deleteInstance", URN: target.URN,
				ID: target.ID, Name: "name-" + target.ID, Rules: []string{"databases"},
			}},
		}
		if !reflect.DeepEqual(ev, want) {
			t.Errorf("%s:\n got %+v\n     %+v\nwant %+v\n     %+v", op, ev, ev.Approval, want, want.Approval)
		}
		e.sink.mu.Lock()
		e.sink.events = nil
		e.sink.mu.Unlock()
	}
	one := audit.Actor{UserName: "alice", SessionName: "one", AccessKeyID: "ASKER000000000000000"}
	two := audit.Actor{UserName: "alice", SessionName: "two", AccessKeyID: "USER0000000000000000"}
	root := audit.Actor{UserName: "admin", AccessKeyID: enforceAdmin.AccessKey}

	id := e.ask(t, asker, "db1")
	check(approval.EventRequested, one, true, approval.Pending, "", "", id)
	if _, body := e.do(rootCaller, http.MethodGet, "/_weistack/approvals/"+id+"/details", ""); !strings.Contains(strings.Join(strings.Fields(body), ""), `"root_user_id":"u1","root_user_name":"alice"`) {
		t.Errorf("the details do not name the user behind the call: %s", body)
	}
	e.sink.mu.Lock()
	e.sink.events = nil
	e.sink.mu.Unlock()
	e.approve(t, id)
	check(approval.EventApproved, root, true, approval.Approved, approval.HowAdministrator, "", id)
	if code, body := e.del(user, "db1"); code != http.StatusAccepted {
		t.Fatalf("%d %s", code, body)
	}
	if d := e.sink.last(t).Decision; d.Outcome != audit.OutcomeAllowed || d.By != audit.ByAllPermissions || d.Approval != id {
		t.Errorf("the call that used it: %+v", d)
	}
	check(approval.EventUsed, two, true, approval.Used, approval.HowAdministrator, "", id)
	if _, body := e.do(rootCaller, http.MethodGet, "/_weistack/approvals/"+id+"/details", ""); !strings.Contains(strings.Join(strings.Fields(body), ""), `"targets":[]`) {
		t.Errorf("the details of one that has ended: %s", body)
	}
	e.sink.mu.Lock()
	e.sink.events = nil
	e.sink.mu.Unlock()

	id = e.ask(t, asker, "db2")
	check(approval.EventRequested, one, true, approval.Pending, "", "", id)
	if code, body := e.answer(t, rootCaller, id, "deny"); code != http.StatusOK {
		t.Fatalf("deny: %d %s", code, body)
	}
	check(approval.EventDenied, root, true, approval.Denied, approval.HowAdministrator, "", id)
	e.clock.Add(int64(approval.DefaultLimits.DeniedFor.Seconds()))

	id = e.ask(t, asker, "db2")
	check(approval.EventRequested, one, true, approval.Pending, "", "", id)
	e.clock.Add(int64(approval.DefaultLimits.PendingFor.Seconds()))
	e.srv.approvals.Sweep(t.Context())
	check(approval.EventExpired, audit.Actor{}, false, approval.Expired, "", "", id)

	id = e.ask(t, asker, "db2")
	check(approval.EventRequested, one, true, approval.Pending, "", "", id)
	e.src.set("2", nil)
	e.srv.approvalRules(t.Context())
	check(approval.EventInvalidated, audit.Actor{}, false, approval.Invalidated, "", "the rules changed", id)

	e.src.set("2", errors.New("authority.json is damaged"))
	e.srv.approvalRules(t.Context())
	if got, want := e.sink.named(approval.EventUnavailable), []audit.Event{audit.System(approval.EventUnavailable, "authority.json is damaged")}; !reflect.DeepEqual(got, want) {
		t.Errorf("%s: %+v, want %+v", approval.EventUnavailable, got, want)
	}
}

// readerFunc is a body that tells when it is read.
type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(b []byte) (int, error) { return f(b) }

// Without rules, also with a list of none, nobody reads a body before the
// service does.
func TestWithoutRulesNothingIsReadAhead(t *testing.T) {
	t.Parallel()
	for name, rules := range map[string]*approval.Rules{"none": nil, "an empty list": rulesOf(t, "")} {
		e := newHookEnv(t, deleteRule)
		e.src.rules = rules
		early, body := false, strings.NewReader("<a/>")
		code, out := e.put(t, readerFunc(func(b []byte) (int, error) {
			early = early || !e.obs.in.Load()
			return body.Read(b)
		}))
		if code != http.StatusOK || early || string(e.obs.got) != "<a/>" {
			t.Errorf("%s: %d %s, read early: %v, the handler got %q", name, code, out, early, e.obs.got)
		}
	}
}

// A server that has an authority without rules answers as one that has
// none, byte for byte, and records the same.
func TestWithoutRulesNothingChanges(t *testing.T) {
	t.Parallel()
	type answer struct {
		Code   int
		Header http.Header
		Body   string
	}
	mix := func(mode string, src ApprovalSource) ([]answer, []audit.Event) {
		sink := &approvalSink{capture: &capture{}}
		db := &databases{live: map[string]bool{"db1": true}}
		env := newEnforceEnv(t, mode, func(o *Options) {
			o.Services = []Service{db, &buckets{}, &fakeService{name: "vpc"}}
			o.Audit, o.Permissions, o.Approvals = sink, allowAll{}, src
		})
		e := &hookEnv{srv: env.srv, clock: &atomic.Int64{}}
		var out []answer
		for _, c := range []caller{alice, rootCaller, {token: goodToken}, {}} {
			for _, q := range []struct{ method, path, body string }{
				{http.MethodGet, "/_weistack/health", ""},
				{http.MethodGet, "/_weistack/services", ""},
				{http.MethodGet, "/_weistack/inventory", ""},
				{http.MethodPost, "/_weistack/permissions", `{"checks":[{"action":"rds:instance:deleteInstance"}]}`},
				{http.MethodGet, "/vpc" + thingsPath, ""},
				{http.MethodPost, "/vpc/v1/echo", `{"a":1,"a":2}`},
				{http.MethodPost, "/vpc/v1/echo", strings.Repeat("x", audit.MaxBodyBytes+1)},
				{http.MethodGet, "/vpc/v1/nothing", ""},
				{http.MethodPost, "/rds/v3/" + testProject + "/instances/db1/restart", `{}`},
				{http.MethodDelete, dbPath + "db1", ""},
				{http.MethodDelete, dbPath + "db1", ""},
			} {
				r := httptest.NewRequest(q.method, q.path, strings.NewReader(q.body))
				r.Host, r.RemoteAddr = "localhost", "127.0.0.1:1"
				r.Header.Set("X-Request-Id", "r")
				if c.token != "" {
					r.Header.Set("X-Auth-Token", c.token)
				}
				if c.key != "" {
					sigcheck.SignSDKHMAC(r, c.key, c.secret, r.URL.Path, []byte(q.body), e.now())
				}
				w := httptest.NewRecorder()
				e.srv.Handler().ServeHTTP(w, r)
				h := w.Header().Clone()
				h.Del("Traceresponse") // random
				out = append(out, answer{w.Code, h, w.Body.String()})
			}
		}
		for i := range sink.events {
			ev := &sink.events[i]
			ev.Result.LatencyMS, ev.Links.TraceID, ev.Links.SpanID = 0, "", ""
		}
		return out, sink.events
	}
	for _, mode := range []string{config.IAMEnforce, config.IAMAccept} {
		before, eventsBefore := mix(mode, nil)
		for name, src := range map[string]*fakeAuthority{
			"no rules":                   {epoch: "0"},
			"no rules, and a problem":    {epoch: "0", problem: &authority.NoRulesError{RefusedError: &authority.RefusedError{Why: "mode 0755"}}},
			"an empty authority, set up": {epoch: "1:"},
		} {
			after, events := mix(mode, src)
			for i := range before {
				if !reflect.DeepEqual(before[i], after[i]) {
					t.Errorf("%s, %s: answer %d:\n%+v\nwithout an authority:\n%+v", mode, name, i, after[i], before[i])
				}
			}
			if !reflect.DeepEqual(events, eventsBefore) {
				t.Errorf("%s, %s: other audit events", mode, name)
			}
		}
	}
}

// RunApprovals sees what no request does: expiry, and new rules.
func TestRunApprovals(t *testing.T) {
	old := approvalTick
	approvalTick = time.Millisecond
	defer func() { approvalTick = old }()
	e := newHookEnv(t, deleteRule)
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); e.srv.RunApprovals(ctx) }()
	defer func() { stop(); <-done }()
	become := func(id string, want approval.State) {
		t.Helper()
		for range 5000 {
			if e.state(t, id) == want {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatalf("it is %s, want %s", e.state(t, id), want)
	}
	first := e.ask(t, alice, "db1")
	e.clock.Add(int64(approval.DefaultLimits.PendingFor.Seconds()))
	become(first, approval.Expired)
	second := e.ask(t, alice, "db1")
	e.src.set("2", nil)
	become(second, approval.Invalidated)
}

// journaled are rules with changes to write to the audit log.
type journaled struct {
	*fakeAuthority
	entries []authority.Entry
}

func (j *journaled) Drain(record func(authority.Entry) error) error {
	for len(j.entries) > 0 {
		if err := record(j.entries[0]); err != nil {
			return err
		}
		j.entries = j.entries[1:]
	}
	return nil
}

// A command's change is written with its ID and its own time, and stays
// with the authority until it is on disk, which starts with the server.
func TestRuleChangesAreRecorded(t *testing.T) {
	t.Parallel()
	src := &journaled{entries: []authority.Entry{{ID: "0123456789abcdef", Time: enforceNow, Op: authority.OpRulesChanged, Detail: "rules=1 sha256=ab"}}}
	e := newHookEnv(t, deleteRule, func(o *Options) {
		src.fakeAuthority = o.Approvals.(*fakeAuthority)
		o.Approvals = src
	})
	ended, stop := context.WithCancel(t.Context())
	stop()
	e.sink.broken.Store(true)
	e.srv.RunApprovals(ended)
	if len(src.entries) != 1 {
		t.Fatal("the entry was given up before it was on disk")
	}
	e.sink.broken.Store(false)
	before := len(e.sink.named(authority.OpRulesChanged))
	e.srv.RunApprovals(ended)
	e.srv.RunApprovals(ended)
	got := e.sink.named(authority.OpRulesChanged)
	if len(src.entries) != 0 || len(got) != before+1 {
		t.Fatalf("%d entries are left, and %d events are new", len(src.entries), len(got)-before)
	}
	want := "journal=0123456789abcdef at=" + enforceNow.UTC().Format(time.RFC3339) + " rules=1 sha256=ab"
	if last := got[len(got)-1]; last.Decision.Detail != want || last.Approval != nil {
		t.Errorf("event = %+v, want %q", last, want)
	}
}

// Health tells this machine, and once there are rules.
func TestApprovalHealth(t *testing.T) {
	t.Parallel()
	e := newHookEnv(t, deleteRule)
	health := func(remote string) (int, string) {
		r := httptest.NewRequest(http.MethodGet, "/_weistack/health", nil)
		r.Host, r.RemoteAddr = "localhost", remote
		w := httptest.NewRecorder()
		e.srv.Handler().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	if _, body := health("127.0.0.1:1"); !strings.Contains(strings.Join(strings.Fields(body), ""), `"approvals":{"mode":"administrator","ready":true,"rules":1,"effective_rules":1,"coverage":{"changing":`) {
		t.Errorf("this machine: %s", body)
	}
	if _, body := health("192.0.2.7:1"); strings.Contains(body, "approvals") {
		t.Errorf("another machine: %s", body)
	}
	e.src.set("1", errors.New("damaged"))
	if code, body := health("127.0.0.1:1"); code != http.StatusOK || !strings.Contains(strings.Join(strings.Fields(body), ""), `"ready":false`) {
		t.Errorf("damaged: %d %s", code, body)
	}
}

// use puts rules in force, as a command does while the server runs.
func (f *fakeAuthority) use(rules *approval.Rules, epoch string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rules, f.epoch, f.problem = rules, epoch, nil
}

// A client that keeps its request open cannot get past rules that arrive
// in the meantime: neither when the check waits for the body, nor when
// the check came first and the handler waits for it.
func TestHeldRequestMeetsNewRules(t *testing.T) {
	t.Parallel()
	const restart = `{"id":"restarts","actions":["rds:instance:restart"]}`
	unsigned := []string{"X-Sdk-Content-Sha256", "UNSIGNED-PAYLOAD"}
	for name, tt := range map[string]struct {
		before             *approval.Rules
		method, path, rule string
		want               string // in the answer
	}{
		"a change, without rules before": {nil, http.MethodPost, dbPath + "db1/restart", restart, approval.ReasonUnavailable},
		"a change, with a list of none":  {rulesOf(t, ""), http.MethodPost, dbPath + "db1/restart", restart, approval.ReasonUnavailable},
		"a change, under another rule":   {rulesOf(t, deleteRule), http.MethodPost, dbPath + "db1/restart", restart, approval.CodeNeeded},
		"a delete, under another rule":   {rulesOf(t, restart), http.MethodDelete, dbPath + "db1", deleteRule, approval.CodeNeeded},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newHookEnv(t, deleteRule)
			e.src.use(tt.before, "1")
			parts := []string{`{"a":`, `1}`}
			held := readerFunc(func(b []byte) (int, error) {
				if len(parts) == 0 {
					return 0, io.EOF
				}
				if len(parts) == 1 {
					e.src.use(rulesOf(t, tt.rule), "2")
					time.Sleep(recheckAfter + 20*time.Millisecond)
				}
				n := copy(b, parts[0])
				parts = parts[1:]
				return n, nil
			})
			code, body := e.serve(alice, httptest.NewRequest(tt.method, tt.path, held), "", unsigned...)
			if n := e.db.count(); n != 0 {
				t.Errorf("%d %s: it ran under a rule that names it", code, body)
			}
			if tt.want == approval.CodeNeeded && !strings.Contains(body, tt.want) {
				t.Errorf("%d %s, want %s", code, body, tt.want)
			}
			// Sent again, it waits like any other.
			waitsAs(t, func() (int, string) { return e.do(alice, tt.method, tt.path, `{"a":2}`) })
		})
	}
}

// A request that no rule names goes on when rules arrive while it is open.
func TestHeldRequestThatNoRuleNames(t *testing.T) {
	t.Parallel()
	e := newHookEnv(t, deleteRule)
	e.src.use(nil, "")
	body, held := strings.NewReader(`{"a":1}`), false
	code, out := e.serve(alice, httptest.NewRequest(http.MethodPost, dbPath+"db1/restart", readerFunc(func(b []byte) (int, error) {
		if !held {
			held = true
			e.src.use(rulesOf(t, deleteRule), "2")
			time.Sleep(recheckAfter + 20*time.Millisecond)
		}
		return body.Read(b)
	})), "", "X-Sdk-Content-Sha256", "UNSIGNED-PAYLOAD")
	if code != http.StatusAccepted || !reflect.DeepEqual(e.db.bodies, []string{`{"a":1}`}) {
		t.Errorf("%d %s, the handler got %q", code, out, e.db.bodies)
	}
}
