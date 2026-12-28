package smn

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/core/vault"
	"github.com/victor-akande/weistack/internal/server"
	"github.com/victor-akande/weistack/internal/services/iam"
	"github.com/victor-akande/weistack/internal/services/sts"
)

type faultStore struct {
	store.Store
	mu          sync.Mutex
	failList    map[string]error
	failDelete  map[string]error
	failCreate  map[string]error
	deleteCount map[string]int
	failDelAt   map[string]int
	onGet       func(scope store.Scope, id string)
	onList      func(kind string)
	onCreate    func(kind string) error
}

func newFaultStore(base store.Store) *faultStore {
	return &faultStore{
		Store:       base,
		failList:    map[string]error{},
		failDelete:  map[string]error{},
		failCreate:  map[string]error{},
		deleteCount: map[string]int{},
		failDelAt:   map[string]int{},
	}
}

func (f *faultStore) Get(ctx context.Context, scope store.Scope, id string) (store.Record, error) {
	f.mu.Lock()
	hook := f.onGet
	f.mu.Unlock()
	if hook != nil {
		hook(scope, id)
	}
	return f.Store.Get(ctx, scope, id)
}

func (f *faultStore) List(ctx context.Context, scope store.Scope) ([]store.Record, error) {
	f.mu.Lock()
	err := f.failList[scope.Kind]
	hook := f.onList
	f.mu.Unlock()
	if hook != nil {
		hook(scope.Kind)
	}
	if err != nil {
		return nil, err
	}
	return f.Store.List(ctx, scope)
}

func (f *faultStore) Delete(ctx context.Context, scope store.Scope, id string) error {
	f.mu.Lock()
	f.deleteCount[scope.Kind]++
	n := f.deleteCount[scope.Kind]
	at := f.failDelAt[scope.Kind]
	err := f.failDelete[scope.Kind]
	f.mu.Unlock()
	if err != nil && (at == 0 || n == at) {
		return err
	}
	return f.Store.Delete(ctx, scope, id)
}

func (f *faultStore) Create(ctx context.Context, scope store.Scope, id string, data []byte) (store.Record, error) {
	f.mu.Lock()
	err := f.failCreate[scope.Kind]
	hook := f.onCreate
	f.mu.Unlock()
	if hook != nil && err == nil {
		err = hook(scope.Kind)
	}
	if err != nil {
		return store.Record{}, err
	}
	return f.Store.Create(ctx, scope, id, data)
}

func testWhere(e *env) approval.Where {
	return approval.Where{
		AccountID: e.dir.Account().ID,
		Region:    testRegion,
		ProjectID: testProject,
	}
}

func createTestTopic(t *testing.T, e *env, name string) (Topic, string) {
	t.Helper()
	status, raw := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics", `{"name":"`+name+`","display_name":"d"}`)
	if status != http.StatusCreated {
		t.Fatalf("create topic %s: %d %s", name, status, raw)
	}
	resp := decodeInto[createTopicResponse](t, raw)
	tp, err := e.svc.topics(testTenant).Get(context.Background(), name)
	if err != nil {
		t.Fatalf("get topic %s: %v", name, err)
	}
	return tp, resp.TopicURN
}

func createTestTemplate(t *testing.T, e *env, name, protocol, content string) Template {
	t.Helper()
	status, raw := e.call(t, http.MethodPost, "/v2/{project}/notifications/message_template",
		fmt.Sprintf(`{"message_template_name":%q,"protocol":%q,"content":%q}`, name, protocol, content))
	if status != http.StatusCreated {
		t.Fatalf("create template %s (%s): %d %s", name, protocol, status, raw)
	}
	resp := decodeInto[struct {
		MessageTemplateID string `json:"message_template_id"`
	}](t, raw)
	tpl, err := e.svc.templates(testTenant).Get(context.Background(), resp.MessageTemplateID)
	if err != nil {
		t.Fatalf("get template %s: %v", resp.MessageTemplateID, err)
	}
	return tpl
}

func TestListPublishAtGate(t *testing.T) {
	t.Parallel()
	fs := newFaultStore(store.NewMemory())
	t.Cleanup(func() { _ = fs.Close() })
	e := newEnvWith(t, envOptions{store: fs})
	w := testWhere(e)
	tp, _ := createTestTopic(t, e, "alerts")
	urn := TopicResourceURN(w.Region, w.AccountID, tp.ID)
	mainTarget := approval.Target{Action: actionPublish, URN: urn}

	// No subscribers: only the topic self-entry is listed.
	got, err := e.svc.listPublish(context.Background(), w, approval.Request{Body: []byte(`{"message":"hello"}`)}, mainTarget)
	if err != nil {
		t.Fatalf("listPublish empty: %v", err)
	}
	if len(got) != 1 || got[0].URN != urn || got[0].Of != urn || got[0].Effect != approval.EffectUses ||
		got[0].ID != tp.ID || got[0].Name != "alerts" || got[0].Hash != approval.HashOf(tp.ID) {
		t.Fatalf("empty topic entries = %+v", got)
	}

	// Seed confirmed http/https, unconfirmed, cancelled, and email subscriptions.
	subHTTPS := "11111111111111111111111111111111"
	subHTTP := "22222222222222222222222222222222"
	seedConfirmedSub(t, e, "alerts", subHTTPS, "https", "https://hooks.example.com/secret/path?token=topsecret", subStatusConfirmed)
	seedConfirmedSub(t, e, "alerts", subHTTP, "http", "http://192.0.2.7/internal?key=hidden", subStatusConfirmed)
	seedConfirmedSub(t, e, "alerts", "33333333333333333333333333333333", "https", "https://unconfirmed.example.com/a", subStatusUnconfirmed)
	seedConfirmedSub(t, e, "alerts", "44444444444444444444444444444444", "http", "http://198.51.100.10/b", subStatusCancelled)
	seedConfirmedSub(t, e, "alerts", "55555555555555555555555555555555", "email", "alice@example.com", subStatusConfirmed)

	// Plain message lists topic + both confirmed HTTP(S) recipients only.
	got, err = e.svc.listPublish(context.Background(), w, approval.Request{Body: []byte(`{"message":"hello"}`)}, mainTarget)
	if err != nil {
		t.Fatalf("listPublish plain: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("plain entries len = %d, want 3: %+v", len(got), got)
	}
	if got[1].Effect != approval.EffectSentTo || got[1].URN != subscriptionURN(testTenant, "alerts", subHTTPS) ||
		got[1].Name != "https to hooks.example.com" || got[1].Hash != approval.HashOf(subHTTPS) || got[1].ID != subHTTPS {
		t.Errorf("recipient 1 = %+v", got[1])
	}
	if got[2].Effect != approval.EffectSentTo || got[2].URN != subscriptionURN(testTenant, "alerts", subHTTP) ||
		got[2].Name != "http to 192.0.2.7" || got[2].Hash != approval.HashOf(subHTTP) || got[2].ID != subHTTP {
		t.Errorf("recipient 2 = %+v", got[2])
	}

	// Protocol filter excludes http from the listed recipients.
	filteredBody := `{"message":"hi","message_attributes":[{"name":"smn_protocol","type":"PROTOCOL","values":["https"]}]}`
	got, err = e.svc.listPublish(context.Background(), w, approval.Request{Body: []byte(filteredBody)}, mainTarget)
	if err != nil {
		t.Fatalf("listPublish filtered: %v", err)
	}
	if len(got) != 2 || got[1].ID != subHTTPS {
		t.Fatalf("filtered entries = %+v, want topic + %s only", got, subHTTPS)
	}

	// Message structure lists topic + both confirmed recipients.
	structBody := `{"message_structure":"{\"default\":\"d\",\"https\":\"s\"}"}`
	got, err = e.svc.listPublish(context.Background(), w, approval.Request{Body: []byte(structBody)}, mainTarget)
	if err != nil {
		t.Fatalf("listPublish structure: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("structure entries = %+v, want 3", got)
	}

	// Template form: http uses http template, https falls back to default.
	tplDefault := createTestTemplate(t, e, "welcome", "default", "Secret default body for {name}")
	tplHTTP := createTestTemplate(t, e, "welcome", "http", "Secret http body for {name}")
	tplBody := `{"message_template_name":"welcome","tags":{"name":"Alice"}}`
	got, err = e.svc.listPublish(context.Background(), w, approval.Request{Body: []byte(tplBody)}, mainTarget)
	if err != nil {
		t.Fatalf("listPublish template: %v", err)
	}
	if len(got) != 5 {
		t.Fatalf("template entries len = %d, want 5: %+v", len(got), got)
	}
	wantDefName := fmt.Sprintf("template welcome (default), %d bytes", len(tplDefault.Content))
	wantHTTPName := fmt.Sprintf("template welcome (http), %d bytes", len(tplHTTP.Content))
	if got[3].Effect != approval.EffectUses || got[3].Name != wantDefName ||
		got[3].Hash != approval.HashOf(tplDefault.ID, tplDefault.Content) ||
		got[3].URN != authz.BuildURN(serviceOptions, w.Region, w.AccountID, "template", tplDefault.ID) {
		t.Errorf("default template entry = %+v", got[3])
	}
	if got[4].Effect != approval.EffectUses || got[4].Name != wantHTTPName ||
		got[4].Hash != approval.HashOf(tplHTTP.ID, tplHTTP.Content) ||
		got[4].URN != authz.BuildURN(serviceOptions, w.Region, w.AccountID, "template", tplHTTP.ID) {
		t.Errorf("http template entry = %+v", got[4])
	}

	// Template without default excludes the https subscriber completely.
	tplOnlyHTTP := createTestTemplate(t, e, "http_only", "http", "Only HTTP {name}")
	got, err = e.svc.listPublish(context.Background(), w, approval.Request{
		Body: []byte(`{"message_template_name":"http_only","tags":{"name":"Bob"}}`),
	}, mainTarget)
	if err != nil {
		t.Fatalf("listPublish http_only: %v", err)
	}
	if len(got) != 3 || got[1].ID != subHTTP || got[2].ID != tplOnlyHTTP.ID {
		t.Fatalf("http_only entries = %+v, want topic + http sub + http template", got)
	}

	// Invalid bodies and missing templates return an unpinned entry (no URN, no hash).
	for _, bad := range []string{
		"",
		"{bad",
		`{"message":"a"}{"extra":1}`,
		`{}`,
		`{"message_template_name":"missing","tags":{"a":"1"}}`,
		`{"message_template_name":"welcome","tags":{}}`,
		`{"message":"hi","time_to_live":"0"}`,
	} {
		got, err = e.svc.listPublish(context.Background(), w, approval.Request{Body: []byte(bad)}, mainTarget)
		if err != nil {
			t.Fatalf("bad body %q returned error: %v", bad, err)
		}
		if len(got) != 1 || got[0].URN != "" || got[0].Hash != "" || got[0].Of != urn {
			t.Errorf("bad body %q gave %+v, want unpinned entry", bad, got)
		}
	}

	// Wildcard or missing topic.
	got, err = e.svc.listPublish(context.Background(), w, approval.Request{Body: []byte(`{"message":"hi"}`)},
		approval.Target{Action: actionPublish, URN: TopicResourceURN(w.Region, w.AccountID, "*")})
	if err != nil || len(got) != 1 || got[0].URN != "" || got[0].Hash != "" {
		t.Errorf("wildcard topic gave %+v, %v", got, err)
	}
	got, err = e.svc.listPublish(context.Background(), w, approval.Request{Body: []byte(`{"message":"hi"}`)},
		approval.Target{Action: actionPublish, URN: TopicResourceURN(w.Region, w.AccountID, "00000000000000000000000000000000")})
	if err != nil || got != nil {
		t.Errorf("missing topic gave %+v, %v", got, err)
	}

	// Store errors are returned directly and never shorten the list.
	boom := errors.New("store read failed")
	for _, kind := range []string{kindTopic, kindSubscription, kindTemplate} {
		fs.mu.Lock()
		fs.failList[kind] = boom
		fs.mu.Unlock()
		got, err = e.svc.listPublish(context.Background(), w, approval.Request{Body: []byte(tplBody)}, mainTarget)
		fs.mu.Lock()
		delete(fs.failList, kind)
		fs.mu.Unlock()
		if !errors.Is(err, boom) || got != nil {
			t.Errorf("store error on %s: got %+v, %v; want %v", kind, got, err, boom)
		}
	}
}

func TestListDeleteTopicAtGate(t *testing.T) {
	t.Parallel()
	fs := newFaultStore(store.NewMemory())
	t.Cleanup(func() { _ = fs.Close() })
	e := newEnvWith(t, envOptions{store: fs})
	w := testWhere(e)
	tp, _ := createTestTopic(t, e, "alerts")
	urn := TopicResourceURN(w.Region, w.AccountID, tp.ID)
	mainTarget := approval.Target{Action: actionDeleteTopic, URN: urn}

	// Topic with no subscriptions still lists itself for deletion.
	got, err := e.svc.listDeleteTopic(context.Background(), w, approval.Request{}, mainTarget)
	if err != nil {
		t.Fatalf("listDeleteTopic empty: %v", err)
	}
	if len(got) != 1 || got[0].Action != "" || got[0].URN != urn || got[0].Of != urn ||
		got[0].Effect != approval.EffectDeleted || got[0].ID != tp.ID || got[0].Name != "alerts" ||
		got[0].Hash != approval.HashOf(tp.ID) {
		t.Fatalf("empty delete entries = %+v", got)
	}

	// Add confirmed, unconfirmed and non-HTTP subscriptions: all go with the topic.
	sub1 := "11111111111111111111111111111111"
	sub2 := "22222222222222222222222222222222"
	sub3 := "33333333333333333333333333333333"
	seedConfirmedSub(t, e, "alerts", sub1, "https", "https://hooks.example.com/hook?secret=1", subStatusConfirmed)
	seedConfirmedSub(t, e, "alerts", sub2, "email", "alice@example.com", subStatusUnconfirmed)
	seedConfirmedSub(t, e, "alerts", sub3, "sms", "+12035550199", subStatusCancelled)

	got, err = e.svc.listDeleteTopic(context.Background(), w, approval.Request{}, mainTarget)
	if err != nil {
		t.Fatalf("listDeleteTopic with subs: %v", err)
	}
	if len(got) != 4 {
		t.Fatalf("delete entries len = %d, want 4: %+v", len(got), got)
	}
	wantSubs := []struct{ id, name string }{
		{sub1, "https to hooks.example.com"},
		{sub2, "email to ***@example.com"},
		{sub3, "sms to ***0199"},
	}
	for i, want := range wantSubs {
		d := got[i+1]
		if d.Action != actionDeleteSubscription || d.URN != urn || d.Of != urn ||
			d.Effect != approval.EffectDeleted || d.ID != want.id || d.Name != want.name ||
			d.Hash != approval.HashOf(want.id) {
			t.Errorf("sub entry %d = %+v, want id=%s name=%q", i, d, want.id, want.name)
		}
	}

	// Wildcard and missing topic.
	got, err = e.svc.listDeleteTopic(context.Background(), w, approval.Request{},
		approval.Target{Action: actionDeleteTopic, URN: TopicResourceURN(w.Region, w.AccountID, "*")})
	if err != nil || len(got) != 1 || got[0].Action != actionDeleteSubscription || got[0].URN != "" {
		t.Errorf("wildcard delete gave %+v, %v", got, err)
	}
	got, err = e.svc.listDeleteTopic(context.Background(), w, approval.Request{},
		approval.Target{Action: actionDeleteTopic, URN: TopicResourceURN(w.Region, w.AccountID, "00000000000000000000000000000000")})
	if err != nil || got != nil {
		t.Errorf("missing delete gave %+v, %v", got, err)
	}

	// Store errors are returned directly.
	boom := errors.New("store list failed")
	for _, kind := range []string{kindTopic, kindSubscription} {
		fs.mu.Lock()
		fs.failList[kind] = boom
		fs.mu.Unlock()
		got, err = e.svc.listDeleteTopic(context.Background(), w, approval.Request{}, mainTarget)
		fs.mu.Lock()
		delete(fs.failList, kind)
		fs.mu.Unlock()
		if !errors.Is(err, boom) || got != nil {
			t.Errorf("store error on %s: got %+v, %v; want %v", kind, got, err, boom)
		}
	}
}

func TestSubscriptionNameMasksSecrets(t *testing.T) {
	t.Parallel()
	cases := []struct {
		sub    Subscription
		want   string
		forbid []string
	}{
		{
			sub:    Subscription{Protocol: "https", Endpoint: "https://user:s3cr3t@hooks.example.com/private/path?token=abc123#frag"},
			want:   "https to hooks.example.com",
			forbid: []string{"user", "s3cr3t", "private", "path", "token", "abc123", "frag"},
		},
		{
			sub:    Subscription{Protocol: "http", Endpoint: "http://192.0.2.7:8080/hook?key=val"},
			want:   "http to 192.0.2.7:8080",
			forbid: []string{"hook", "key", "val"},
		},
		{
			sub:    Subscription{Protocol: "http", Endpoint: "http://192.0.2.7/hook"},
			want:   "http to 192.0.2.7",
			forbid: []string{"hook"},
		},
		{
			sub:    Subscription{Protocol: "https", Endpoint: "://broken"},
			want:   "https to (invalid)",
			forbid: []string{"broken"},
		},
		{
			sub:    Subscription{Protocol: "email", Endpoint: "secret.person@example.com"},
			want:   "email to ***@example.com",
			forbid: []string{"secret.person"},
		},
		{
			sub:    Subscription{Protocol: "email", Endpoint: "no-at-sign"},
			want:   "email to ***",
			forbid: []string{"no-at-sign"},
		},
		{
			sub:    Subscription{Protocol: "email", Endpoint: "Bob<bob@example.com>,carol.secret"},
			want:   "email to ***",
			forbid: []string{"bob", "carol"},
		},
		{
			sub:    Subscription{Protocol: "email", Endpoint: "a@example.com;carol@example.com"},
			want:   "email to ***",
			forbid: []string{"carol"},
		},
		{
			sub:    Subscription{Protocol: "sms", Endpoint: "+19851100199"},
			want:   "sms to ***0199",
			forbid: []string{"19851100199", "98511"},
		},
		{
			sub:    Subscription{Protocol: "callnotify", Endpoint: "12345"},
			want:   "callnotify to ***",
			forbid: []string{"12345"},
		},
		{
			sub:    Subscription{Protocol: "dingding", Endpoint: "https://bot.example.com/robot/send?access_token=topsecret"},
			want:   "dingding to bot.example.com",
			forbid: []string{"robot", "access_token", "topsecret"},
		},
		{
			sub:    Subscription{Protocol: "functiongraph", Endpoint: "urn:fss:ap-southeast-1:0123456789abcdef:function:default:secretfn:latest"},
			want:   "functiongraph to ***",
			forbid: []string{"secretfn", "0123456789abcdef"},
		},
	}
	for _, tc := range cases {
		got := subscriptionName(tc.sub)
		if got != tc.want {
			t.Errorf("subscriptionName(%s %q) = %q, want %q", tc.sub.Protocol, tc.sub.Endpoint, got, tc.want)
		}
		for _, bad := range tc.forbid {
			if strings.Contains(got, bad) {
				t.Errorf("subscriptionName(%s) leaked %q in %q", tc.sub.Protocol, bad, got)
			}
		}
	}
}

type testApprovalRules struct {
	mu    sync.Mutex
	rules *approval.Rules
	epoch int
}

func (r *testApprovalRules) Current() (*approval.Rules, string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rules, strconv.Itoa(r.epoch), nil
}

func (r *testApprovalRules) use(t *testing.T, rulesJSON string) {
	t.Helper()
	var parsed *approval.Rules
	if rulesJSON != "" {
		var err error
		if parsed, err = approval.ParseRules([]byte(`{"version":1,"rules":[` + rulesJSON + `]}`)); err != nil {
			t.Fatal(err)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rules, r.epoch = parsed, r.epoch+1
}

type memAuditSink struct {
	mu     sync.Mutex
	events []audit.Event
}

func (m *memAuditSink) Record(_ context.Context, ev audit.Event) error {
	m.mu.Lock()
	m.events = append(m.events, ev)
	m.mu.Unlock()
	return nil
}

func (m *memAuditSink) Flush(context.Context) error { return nil }
func (m *memAuditSink) Failed() bool                { return false }

func (m *memAuditSink) jsonAll(t *testing.T) string {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	raw, err := json.Marshal(m.events)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

type approvalTestEnv struct {
	svc     *Service
	fs      *faultStore
	rules   *testApprovalRules
	audit   *memAuditSink
	admin   identity.Credentials
	user    identity.Credentials
	dir     *identity.Directory
	handler http.Handler
}

func newApprovalTestEnv(t *testing.T, rulesJSON string) *approvalTestEnv {
	t.Helper()
	fs := newFaultStore(store.NewMemory())
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := lifecycle.NewFakeClock(testEpoch)
	engine := lifecycle.New(lifecycle.Options{Clock: clock, Logger: log})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); engine.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		_ = fs.Close()
	})

	gen := ids.NewSeeded(99)
	acct, err := identity.NewAccount()
	if err != nil {
		t.Fatalf("NewAccount: %v", err)
	}
	adm, err := identity.NewCredentials()
	if err != nil {
		t.Fatalf("NewCredentials: %v", err)
	}
	dir := identity.NewDirectory(acct, adm)
	vkey, err := vault.NewKey()
	if err != nil {
		t.Fatalf("vault.NewKey: %v", err)
	}
	vlt, err := vault.New(vkey)
	if err != nil {
		t.Fatalf("vault.New: %v", err)
	}

	svc, err := New(Deps{
		Store: fs, IDs: gen, Logger: log, Vault: vlt,
		Directory: dir, Clock: clock,
	})
	if err != nil {
		t.Fatalf("smn.New: %v", err)
	}
	iamSvc, err := iam.New(iam.Deps{
		IDs: gen, Vault: vlt, Store: fs, Logger: log,
		Directory: dir, DefaultRegion: testRegion, DefaultProjectID: testProject,
	})
	if err != nil {
		t.Fatalf("iam.New: %v", err)
	}
	if err := iamSvc.Resume(ctx); err != nil {
		t.Fatalf("iam.Resume: %v", err)
	}
	stsSvc, err := sts.New(log, dir, vlt, iamSvc)
	if err != nil {
		t.Fatalf("sts.New: %v", err)
	}

	cfg, err := config.Load([]string{"-iam", config.IAMEnforce}, func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	rules := &testApprovalRules{}
	rules.use(t, rulesJSON)
	sink := &memAuditSink{}

	listers := map[string]approval.Lister{}
	for _, row := range server.AlsoHolds() {
		listers[row.Action] = func(_ context.Context, _ approval.Where, _ approval.Request, x approval.Target) ([]approval.Target, error) {
			return approval.Nothing(x), nil
		}
	}
	maps.Copy(listers, iamSvc.ApprovalListers())
	maps.Copy(listers, svc.ApprovalListers())

	srv, err := server.New(server.Options{
		Config: cfg, ProjectID: testProject, Logger: log, Store: fs, Engine: engine, IDs: gen,
		Directory: dir, Tokens: iamSvc, Permissions: iamSvc, Accounts: iamSvc, Temporary: iamSvc,
		Sealer:     vlt,
		Audit:      sink,
		Approvals:  rules,
		Dependents: listers,
		Services:   []server.Service{svc, iamSvc, stsSvc},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	ae := &approvalTestEnv{
		svc:     svc,
		fs:      fs,
		rules:   rules,
		audit:   sink,
		admin:   adm,
		dir:     dir,
		handler: srv.Handler(),
	}

	// Create a non-admin user with full IAM permissions.
	userBody := ae.mustAdmin(t, http.StatusCreated, http.MethodPost, "/iam/v3/users", `{"user":{"name":"ann"}}`)
	uResp := decodeInto[struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	}](t, userBody)

	credBody := ae.mustAdmin(t, http.StatusCreated, http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/credentials",
		`{"credential":{"user_id":"`+uResp.User.ID+`"}}`)
	cResp := decodeInto[struct {
		Credential struct {
			Access string `json:"access"`
			Secret string `json:"secret"`
		} `json:"credential"`
	}](t, credBody)
	ae.user = identity.Credentials{AccessKey: cResp.Credential.Access, SecretKey: cResp.Credential.Secret}

	polBody := ae.mustAdmin(t, http.StatusCreated, http.MethodPost, "/iam/v5/policies",
		`{"policy_name":"all","policy_document":"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"*:*:*\"]}]}"}`)
	pResp := decodeInto[struct {
		Policy struct {
			PolicyID string `json:"policy_id"`
		} `json:"policy"`
	}](t, polBody)
	ae.mustAdmin(t, http.StatusOK, http.MethodPost, "/iam/v5/policies/"+pResp.Policy.PolicyID+"/attach-user",
		`{"user_id":"`+uResp.User.ID+`"}`)

	return ae
}

func (a *approvalTestEnv) do(c identity.Credentials, method, path, body string) (int, []byte) {
	return a.doCtx(context.Background(), c, method, path, body)
}

func (a *approvalTestEnv) doCtx(ctx context.Context, c identity.Credentials, method, path, body string) (int, []byte) {
	r := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
	r.Host = "localhost"
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	sigcheck.SignSDKHMAC(r, c.AccessKey, c.SecretKey, r.URL.Path, []byte(body), time.Now())
	w := httptest.NewRecorder()
	a.handler.ServeHTTP(w, r)
	return w.Code, w.Body.Bytes()
}

func (a *approvalTestEnv) mustAdmin(t *testing.T, want int, method, path, body string) []byte {
	t.Helper()
	code, out := a.do(a.admin, method, path, body)
	if code != want {
		t.Fatalf("%s %s = %d %s, want %d", method, path, code, out, want)
	}
	return out
}

func (a *approvalTestEnv) refused(t *testing.T, wantCode, method, path, body string) string {
	t.Helper()
	status, out := a.do(a.user, method, path, body)
	s := string(out)
	if status != http.StatusForbidden || !strings.Contains(s, wantCode) {
		t.Fatalf("%s %s = %d %s, want 403 %s", method, path, status, s, wantCode)
	}
	return s
}

func approvalIDOf(t *testing.T, body string) string {
	t.Helper()
	_, rest, ok := strings.Cut(body, "waiting as ")
	if !ok {
		t.Fatalf("no approval ID in %s", body)
	}
	id, _, _ := strings.Cut(rest, ":")
	return id
}

func (a *approvalTestEnv) approve(t *testing.T, out string) string {
	t.Helper()
	id := approvalIDOf(t, out)
	detailsRaw := a.mustAdmin(t, http.StatusOK, http.MethodGet, "/_weistack/approvals/"+id+"/details", "")
	sum := sha256.Sum256(detailsRaw)
	a.mustAdmin(t, http.StatusOK, http.MethodPost, "/_weistack/approvals/"+id+"/approve", `{"shown":"`+hex.EncodeToString(sum[:])+`"}`)
	return id
}

func (a *approvalTestEnv) seedSub(t *testing.T, topicName, id, proto, endpoint string, status int) {
	t.Helper()
	now := a.svc.nowMillis()
	sub := Subscription{
		ID:        id,
		TopicName: topicName,
		Protocol:  proto,
		Endpoint:  endpoint,
		Status:    status,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := a.svc.subscriptions(testTenant).Create(context.Background(), id, sub); err != nil {
		t.Fatalf("seed subscription %s: %v", id, err)
	}
}

func (a *approvalTestEnv) deliveries(t *testing.T) []Delivery {
	t.Helper()
	all, err := a.svc.deliveries(testTenant).List(context.Background(), nil)
	if err != nil {
		t.Fatalf("list deliveries: %v", err)
	}
	return all
}

func (a *approvalTestEnv) createTopic(t *testing.T, name string) string {
	t.Helper()
	raw := a.mustAdmin(t, http.StatusCreated, http.MethodPost, "/smn/v2/"+testProject+"/notifications/topics",
		`{"name":"`+name+`","display_name":"d"}`)
	return decodeInto[createTopicResponse](t, raw).TopicURN
}

func (a *approvalTestEnv) createTemplate(t *testing.T, name, protocol, content string) string {
	t.Helper()
	raw := a.mustAdmin(t, http.StatusCreated, http.MethodPost, "/smn/v2/"+testProject+"/notifications/message_template",
		fmt.Sprintf(`{"message_template_name":%q,"protocol":%q,"content":%q}`, name, protocol, content))
	return decodeInto[struct {
		MessageTemplateID string `json:"message_template_id"`
	}](t, raw).MessageTemplateID
}

func TestPublishReachesOnlyApprovedRecipients(t *testing.T) {
	t.Parallel()
	const publishRule = `{"id":"pub","actions":["smn:topic:publish"]}`
	const base = "/smn/v2/" + testProject + "/notifications/"

	// 1. Subscriber added while pending, once approved, and between gate and plan;
	// also tested across text, structure and template forms.
	for _, form := range []struct {
		name string
		body string
	}{
		{"text", `{"subject":"s","message":"hello"}`},
		{"structure", `{"subject":"s","message_structure":"{\"default\":\"def\",\"https\":\"sec\"}"}`},
		{"template", `{"subject":"s","message_template_name":"welcome","tags":{"name":"Alice"}}`},
	} {
		for _, moment := range []string{"while pending", "once approved", "between gate and plan"} {
			t.Run(form.name+"/subscriber added "+moment, func(t *testing.T) {
				t.Parallel()
				a := newApprovalTestEnv(t, publishRule)
				urn := a.createTopic(t, "alerts")
				if form.name == "template" {
					a.createTemplate(t, "welcome", "default", "Hello {name}")
				}
				sub1 := "11111111111111111111111111111111"
				sub2 := "22222222222222222222222222222222"
				a.seedSub(t, "alerts", sub1, "https", "https://hooks.example.com/a", subStatusConfirmed)
				pubPath := base + "topics/" + urn + "/publish"

				asked := a.refused(t, approval.CodeNeeded, http.MethodPost, pubPath, form.body)
				firstID := approvalIDOf(t, asked)
				if moment != "while pending" {
					a.approve(t, asked)
				}

				addSub2 := func() {
					now := a.svc.nowMillis()
					sub := Subscription{
						ID: sub2, TopicName: "alerts", Protocol: "https",
						Endpoint: "https://extra.example.com/b", Status: subStatusConfirmed,
						CreatedAt: now, UpdatedAt: now,
					}
					if err := store.Of[Subscription](a.fs.Store, store.Scope{Region: testRegion, ProjectID: testProject, Kind: kindSubscription}).
						Create(context.Background(), sub2, sub); err != nil {
						t.Errorf("seed sub2: %v", err)
					}
				}

				if moment == "between gate and plan" {
					var topicGets atomic.Int32
					a.fs.mu.Lock()
					a.fs.onGet = func(scope store.Scope, id string) {
						if scope.Kind == kindTopic && id == "alerts" && topicGets.Add(1) == 2 {
							addSub2()
						}
					}
					a.fs.mu.Unlock()
				} else {
					addSub2()
				}

				again := a.refused(t, approval.CodeNeeded, http.MethodPost, pubPath, form.body)
				if approvalIDOf(t, again) == firstID {
					t.Errorf("got same approval ID %s after subscriber added", firstID)
				}
				if got := a.deliveries(t); len(got) != 0 {
					t.Fatalf("expected 0 deliveries on refusal, got %+v", got)
				}

				// Once the updated set is approved, both subscribers receive it.
				a.fs.mu.Lock()
				a.fs.onGet = nil
				a.fs.mu.Unlock()
				a.approve(t, again)
				code, out := a.do(a.user, http.MethodPost, pubPath, form.body)
				if code != http.StatusOK {
					t.Fatalf("approved publish: %d %s", code, out)
				}
				got := a.deliveries(t)
				if len(got) != 2 {
					t.Fatalf("deliveries = %d, want 2: %+v", len(got), got)
				}
			})
		}
	}

	// 2. Subscriber removed while pending and once approved requires a new approval.
	for _, moment := range []string{"while pending", "once approved"} {
		t.Run("subscriber removed "+moment, func(t *testing.T) {
			t.Parallel()
			a := newApprovalTestEnv(t, publishRule)
			urn := a.createTopic(t, "alerts")
			sub1 := "11111111111111111111111111111111"
			sub2 := "22222222222222222222222222222222"
			a.seedSub(t, "alerts", sub1, "https", "https://hooks.example.com/a", subStatusConfirmed)
			a.seedSub(t, "alerts", sub2, "http", "http://192.0.2.7/b", subStatusConfirmed)
			pubPath := base + "topics/" + urn + "/publish"
			body := `{"message":"hello"}`

			asked := a.refused(t, approval.CodeNeeded, http.MethodPost, pubPath, body)
			firstID := approvalIDOf(t, asked)
			if moment == "once approved" {
				a.approve(t, asked)
			}
			if err := a.svc.subscriptions(testTenant).Delete(context.Background(), sub2); err != nil {
				t.Fatal(err)
			}
			again := a.refused(t, approval.CodeNeeded, http.MethodPost, pubPath, body)
			if approvalIDOf(t, again) == firstID {
				t.Errorf("got same approval ID %s after subscriber removed", firstID)
			}
			a.approve(t, again)
			code, out := a.do(a.user, http.MethodPost, pubPath, body)
			if code != http.StatusOK {
				t.Fatalf("approved publish: %d %s", code, out)
			}
			got := a.deliveries(t)
			if len(got) != 1 || got[0].SubscriptionID != sub1 {
				t.Fatalf("deliveries = %+v, want only %s", got, sub1)
			}
		})
	}

	// 3. Template edited while pending, once approved, and between gate and plan.
	for _, moment := range []string{"while pending", "once approved", "between gate and plan"} {
		t.Run("template edited "+moment, func(t *testing.T) {
			t.Parallel()
			a := newApprovalTestEnv(t, publishRule)
			urn := a.createTopic(t, "alerts")
			tplID := a.createTemplate(t, "welcome", "https", "Original message for {name}")
			a.seedSub(t, "alerts", "11111111111111111111111111111111", "https", "https://hooks.example.com/a", subStatusConfirmed)
			pubPath := base + "topics/" + urn + "/publish"
			body := `{"message_template_name":"welcome","tags":{"name":"Alice"}}`

			asked := a.refused(t, approval.CodeNeeded, http.MethodPost, pubPath, body)
			firstID := approvalIDOf(t, asked)
			if moment != "while pending" {
				a.approve(t, asked)
			}

			editTemplate := func() {
				tplStore := store.Of[Template](a.fs.Store, store.Scope{Region: testRegion, ProjectID: testProject, Kind: kindTemplate})
				tpl, err := tplStore.Get(context.Background(), tplID)
				if err != nil {
					t.Errorf("get template: %v", err)
					return
				}
				tpl.Content = "Tampered message for {name}"
				if err := tplStore.Put(context.Background(), tplID, tpl); err != nil {
					t.Errorf("put template: %v", err)
				}
			}

			if moment == "between gate and plan" {
				var topicGets atomic.Int32
				a.fs.mu.Lock()
				a.fs.onGet = func(scope store.Scope, id string) {
					if scope.Kind == kindTopic && id == "alerts" && topicGets.Add(1) == 2 {
						editTemplate()
					}
				}
				a.fs.mu.Unlock()
			} else {
				editTemplate()
			}

			again := a.refused(t, approval.CodeNeeded, http.MethodPost, pubPath, body)
			if approvalIDOf(t, again) == firstID {
				t.Errorf("got same approval ID %s after template edited", firstID)
			}
			if got := a.deliveries(t); len(got) != 0 {
				t.Fatalf("expected 0 deliveries on tampered template, got %+v", got)
			}
		})
	}

	// 4. Protocol filter: excluded protocol subscribers neither appear nor invalidate;
	// matching protocol subscribers do.
	t.Run("protocol filter", func(t *testing.T) {
		t.Parallel()
		a := newApprovalTestEnv(t, publishRule)
		urn := a.createTopic(t, "alerts")
		subHTTPS := "11111111111111111111111111111111"
		subHTTP := "22222222222222222222222222222222"
		a.seedSub(t, "alerts", subHTTPS, "https", "https://hooks.example.com/a", subStatusConfirmed)
		pubPath := base + "topics/" + urn + "/publish"
		body := `{"message":"only-https","message_attributes":[{"name":"smn_protocol","type":"PROTOCOL","values":["https"]}]}`

		asked := a.refused(t, approval.CodeNeeded, http.MethodPost, pubPath, body)
		a.approve(t, asked)

		// Adding an http subscriber does not affect an https-only publish.
		a.seedSub(t, "alerts", subHTTP, "http", "http://192.0.2.7/b", subStatusConfirmed)
		code, out := a.do(a.user, http.MethodPost, pubPath, body)
		if code != http.StatusOK {
			t.Fatalf("https-only publish with new http sub: %d %s", code, out)
		}
		got := a.deliveries(t)
		if len(got) != 1 || got[0].SubscriptionID != subHTTPS {
			t.Fatalf("deliveries = %+v, want only %s", got, subHTTPS)
		}
	})

	// 5. Subscriber confirmed after plan completes is not in the plan and gets nothing.
	t.Run("subscriber confirmed after plan", func(t *testing.T) {
		t.Parallel()
		a := newApprovalTestEnv(t, publishRule)
		urn := a.createTopic(t, "alerts")
		sub1 := "11111111111111111111111111111111"
		subLate := "33333333333333333333333333333333"
		a.seedSub(t, "alerts", sub1, "https", "https://hooks.example.com/a", subStatusConfirmed)
		a.seedSub(t, "alerts", subLate, "https", "https://late.example.com/b", subStatusUnconfirmed)
		pubPath := base + "topics/" + urn + "/publish"
		body := `{"message":"snapshot"}`

		asked := a.refused(t, approval.CodeNeeded, http.MethodPost, pubPath, body)
		a.approve(t, asked)
		code, out := a.do(a.user, http.MethodPost, pubPath, body)
		if code != http.StatusOK {
			t.Fatalf("publish: %d %s", code, out)
		}
		// Confirm subLate immediately after publish: it must have no delivery.
		sub, err := a.svc.subscriptions(testTenant).Get(context.Background(), subLate)
		if err != nil {
			t.Fatal(err)
		}
		sub.Status = subStatusConfirmed
		if err := a.svc.subscriptions(testTenant).Put(context.Background(), subLate, sub); err != nil {
			t.Fatal(err)
		}
		got := a.deliveries(t)
		if len(got) != 1 || got[0].SubscriptionID != sub1 {
			t.Fatalf("deliveries = %+v, want only %s", got, sub1)
		}
	})
}

func TestPublishShowsNoSecret(t *testing.T) {
	t.Parallel()
	const (
		secretPath     = "/super-secret-webhook-path"
		secretQuery    = "api_key=ultra_secret_token_999"
		secretUser     = "hookuser"
		secretPass     = "hookpass999"
		secretTemplate = "CONFIDENTIAL-TEMPLATE-BODY-XYZ"
	)
	a := newApprovalTestEnv(t, `{"id":"pub","actions":["smn:topic:publish"]}`)
	urn := a.createTopic(t, "alerts")
	a.createTemplate(t, "welcome", "https", secretTemplate+" {name}")
	a.seedSub(t, "alerts", "11111111111111111111111111111111", "https",
		"https://"+secretUser+":"+secretPass+"@hooks.example.com"+secretPath+"?"+secretQuery, subStatusConfirmed)

	a.audit.mu.Lock()
	a.audit.events = nil
	a.audit.mu.Unlock()

	pubPath := "/smn/v2/" + testProject + "/notifications/topics/" + urn + "/publish"
	asked := a.refused(t, approval.CodeNeeded, http.MethodPost, pubPath,
		`{"message_template_name":"welcome","tags":{"name":"Alice"}}`)
	id := approvalIDOf(t, asked)
	details := string(a.mustAdmin(t, http.StatusOK, http.MethodGet, "/_weistack/approvals/"+id+"/details", ""))
	auditJSON := a.audit.jsonAll(t)

	for _, secret := range []string{secretPath, secretQuery, "ultra_secret_token_999", secretUser, secretPass, secretTemplate} {
		if strings.Contains(details, secret) {
			t.Errorf("approval details leaked %q:\n%s", secret, details)
		}
		if strings.Contains(auditJSON, secret) {
			t.Errorf("audit log leaked %q:\n%s", secret, auditJSON)
		}
	}
	if !strings.Contains(details, "https to hooks.example.com") {
		t.Errorf("details missing safe recipient name:\n%s", details)
	}
	if !strings.Contains(details, "template welcome (https)") {
		t.Errorf("details missing template summary:\n%s", details)
	}
}

func TestTopicMadeAgain(t *testing.T) {
	t.Parallel()
	const base = "/smn/v2/" + testProject + "/notifications/"

	for _, moment := range []string{"while pending", "once approved", "between gate and handler"} {
		t.Run("publish/"+moment, func(t *testing.T) {
			t.Parallel()
			a := newApprovalTestEnv(t, `{"id":"pub","actions":["smn:topic:publish"]}`)
			urn := a.createTopic(t, "alerts")
			pubPath := base + "topics/" + urn + "/publish"
			body := `{"message":"no-subs"}`

			asked := a.refused(t, approval.CodeNeeded, http.MethodPost, pubPath, body)
			firstID := approvalIDOf(t, asked)
			if moment != "while pending" {
				a.approve(t, asked)
			}

			remake := func() {
				tpStore := store.Of[Topic](a.fs.Store, store.Scope{Region: testRegion, ProjectID: testProject, Kind: kindTopic})
				if err := tpStore.Delete(context.Background(), "alerts"); err != nil {
					t.Errorf("delete topic: %v", err)
					return
				}
				now := a.svc.nowMillis()
				tp := Topic{
					ID: a.svc.ids.Hex32(), Name: "alerts", DisplayName: "d2",
					EnterpriseProjectID: "0", CreatedAt: now, UpdatedAt: now, AttributesUpdatedAt: now,
				}
				if err := tpStore.Create(context.Background(), "alerts", tp); err != nil {
					t.Errorf("recreate topic: %v", err)
				}
			}

			if moment == "between gate and handler" {
				var topicGets atomic.Int32
				a.fs.mu.Lock()
				a.fs.onGet = func(scope store.Scope, id string) {
					if scope.Kind == kindTopic && id == "alerts" && topicGets.Add(1) == 2 {
						remake()
					}
				}
				a.fs.mu.Unlock()
			} else {
				remake()
			}

			if moment == "between gate and handler" {
				// Confirm sees the old topic ID from the gate is now gone (0904)
				// and refuses before publishing; a subsequent call asks for the
				// new topic (new 0901).
				a.refused(t, approval.CodeUnavailable, http.MethodPost, pubPath, body)
				a.fs.mu.Lock()
				a.fs.onGet = nil
				a.fs.mu.Unlock()
			}

			again := a.refused(t, approval.CodeNeeded, http.MethodPost, pubPath, body)
			if approvalIDOf(t, again) == firstID {
				t.Errorf("remade topic reused approval %s", firstID)
			}
		})
	}
}

func TestPublishLimit98Recipients(t *testing.T) {
	t.Parallel()
	const base = "/smn/v2/" + testProject + "/notifications/"
	a := newApprovalTestEnv(t, `{"id":"pub","actions":["smn:topic:publish"]}`)
	urn := a.createTopic(t, "alerts")
	pubPath := base + "topics/" + urn + "/publish"

	for i := range 98 {
		a.seedSub(t, "alerts", fmt.Sprintf("%032x", i+1), "http", fmt.Sprintf("http://192.0.2.%d/h", (i%250)+1), subStatusConfirmed)
	}
	// 1 main target + 1 topic self-entry + 98 recipients = 100 <= DefaultLimits.Targets -> 0901.
	a.refused(t, approval.CodeNeeded, http.MethodPost, pubPath, `{"message":"ok"}`)

	// 99 recipients -> 101 > 100 -> 0904.
	a.seedSub(t, "alerts", fmt.Sprintf("%032x", 99), "http", "http://192.0.2.99/h", subStatusConfirmed)
	a.refused(t, approval.CodeUnavailable, http.MethodPost, pubPath, `{"message":"too-many"}`)
}

func TestPublishAndDeleteCutInTheMiddle(t *testing.T) {
	t.Parallel()
	const base = "/smn/v2/" + testProject + "/notifications/"

	// The first delivery is stored; then a new subscriber is confirmed, and
	// the store fails or the client goes away.
	for _, cut := range []string{"store error", "client gone"} {
		t.Run("publish, "+cut, func(t *testing.T) {
			t.Parallel()
			a := newApprovalTestEnv(t, `{"id":"pub","actions":["smn:topic:publish"]}`)
			urn := a.createTopic(t, "alerts")
			first, second, late := strings.Repeat("1", 32), strings.Repeat("2", 32), strings.Repeat("3", 32)
			a.seedSub(t, "alerts", first, "https", "https://hooks.example.com/a", subStatusConfirmed)
			a.seedSub(t, "alerts", second, "https", "https://hooks.example.com/b", subStatusConfirmed)
			pubPath := base + "topics/" + urn + "/publish"
			a.approve(t, a.refused(t, approval.CodeNeeded, http.MethodPost, pubPath, `{"message":"cut"}`))

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var creates atomic.Int32
			a.fs.mu.Lock()
			a.fs.onCreate = func(kind string) error {
				if kind != kindDelivery || creates.Add(1) != 2 {
					return nil
				}
				a.seedSub(t, "alerts", late, "https", "https://late.example.com/", subStatusConfirmed)
				if cut == "client gone" {
					cancel() // the store itself then refuses this delivery
					return nil
				}
				return errors.New("disk full")
			}
			a.fs.mu.Unlock()
			if code, out := a.doCtx(ctx, a.user, http.MethodPost, pubPath, `{"message":"cut"}`); code == http.StatusOK {
				t.Fatalf("publish: %d %s, want an error", code, out)
			}
			if got := a.deliveries(t); len(got) != 1 || got[0].SubscriptionID != first {
				t.Fatalf("deliveries = %+v, want only %s", got, first)
			}
			// The approval is used up: the rest needs a new one.
			a.refused(t, approval.CodeNeeded, http.MethodPost, pubPath, `{"message":"cut"}`)
		})
	}

	t.Run("delete topic store error mid-subscription delete returns error", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore(store.NewMemory())
		t.Cleanup(func() { _ = fs.Close() })
		e := newEnvWith(t, envOptions{store: fs})
		_, urn := createTestTopic(t, e, "alerts")
		seedConfirmedSub(t, e, "alerts", "11111111111111111111111111111111", "https", "https://hooks.example.com/a", subStatusConfirmed)
		seedConfirmedSub(t, e, "alerts", "22222222222222222222222222222222", "https", "https://hooks.example.com/b", subStatusConfirmed)

		fs.mu.Lock()
		fs.failDelete[kindSubscription] = errors.New("sub delete failed")
		fs.failDelAt[kindSubscription] = 2
		fs.mu.Unlock()

		status, _ := e.call(t, http.MethodDelete, "/v2/{project}/notifications/topics/"+urn, "")
		if status != http.StatusInternalServerError {
			t.Fatalf("delete topic with mid-loop sub error: status = %d, want 500", status)
		}
		// Topic must still exist so a retry can clean up the remaining subscription.
		if _, err := e.svc.topics(testTenant).Get(context.Background(), "alerts"); err != nil {
			t.Errorf("topic was deleted despite subscription delete failure: %v", err)
		}
	})

	t.Run("delete topic store error on topic delete returns error", func(t *testing.T) {
		t.Parallel()
		fs := newFaultStore(store.NewMemory())
		t.Cleanup(func() { _ = fs.Close() })
		e := newEnvWith(t, envOptions{store: fs})
		_, urn := createTestTopic(t, e, "alerts")
		seedConfirmedSub(t, e, "alerts", "11111111111111111111111111111111", "https", "https://hooks.example.com/a", subStatusConfirmed)

		fs.mu.Lock()
		fs.failDelete[kindTopic] = errors.New("topic delete failed")
		fs.mu.Unlock()

		status, _ := e.call(t, http.MethodDelete, "/v2/{project}/notifications/topics/"+urn, "")
		if status != http.StatusInternalServerError {
			t.Fatalf("delete topic with topic store error: status = %d, want 500", status)
		}
	})
}

func TestPublishConcurrentRace(t *testing.T) {
	t.Parallel()
	const base = "/smn/v2/" + testProject + "/notifications/"
	a := newApprovalTestEnv(t, `{"id":"pub","actions":["smn:topic:publish"]}`)
	urn := a.createTopic(t, "alerts")
	approvedSub := "11111111111111111111111111111111"
	unapprovedSub := "99999999999999999999999999999999"
	a.seedSub(t, "alerts", approvedSub, "https", "https://hooks.example.com/a", subStatusConfirmed)
	pubPath := base + "topics/" + urn + "/publish"
	body := `{"message":"race"}`

	asked := a.refused(t, approval.CodeNeeded, http.MethodPost, pubPath, body)
	a.approve(t, asked)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		now := a.svc.nowMillis()
		_ = a.svc.subscriptions(testTenant).Create(context.Background(), unapprovedSub, Subscription{
			ID: unapprovedSub, TopicName: "alerts", Protocol: "https",
			Endpoint: "https://rogue.example.com/x", Status: subStatusConfirmed,
			CreatedAt: now, UpdatedAt: now,
		})
	}()
	go func() {
		defer wg.Done()
		_, _ = a.do(a.user, http.MethodPost, pubPath, body)
	}()
	wg.Wait()

	for _, d := range a.deliveries(t) {
		if d.SubscriptionID == unapprovedSub {
			t.Fatalf("unapproved subscriber %s received a delivery during race", unapprovedSub)
		}
	}
}

func TestTopicMadeAgainOnDelete(t *testing.T) {
	t.Parallel()
	const base = "/smn/v2/" + testProject + "/notifications/"

	for _, moment := range []string{"while pending", "once approved", "between gate and handler"} {
		t.Run(moment, func(t *testing.T) {
			t.Parallel()
			a := newApprovalTestEnv(t, `{"id":"topics","actions":["smn:topic:delete"]}`)
			urn := a.createTopic(t, "alerts")
			delPath := base + "topics/" + urn

			asked := a.refused(t, approval.CodeNeeded, http.MethodDelete, delPath, "")
			firstID := approvalIDOf(t, asked)
			if moment != "while pending" {
				a.approve(t, asked)
			}

			var remadeID string
			remake := func() {
				tpStore := store.Of[Topic](a.fs.Store, store.Scope{Region: testRegion, ProjectID: testProject, Kind: kindTopic})
				if err := tpStore.Delete(context.Background(), "alerts"); err != nil {
					t.Errorf("delete topic: %v", err)
					return
				}
				now := a.svc.nowMillis()
				remadeID = a.svc.ids.Hex32()
				tp := Topic{
					ID: remadeID, Name: "alerts", DisplayName: "d2",
					EnterpriseProjectID: "0", CreatedAt: now, UpdatedAt: now, AttributesUpdatedAt: now,
				}
				if err := tpStore.Create(context.Background(), "alerts", tp); err != nil {
					t.Errorf("recreate topic: %v", err)
				}
			}

			if moment == "between gate and handler" {
				var topicGets atomic.Int32
				a.fs.mu.Lock()
				a.fs.onGet = func(scope store.Scope, id string) {
					if scope.Kind == kindTopic && id == "alerts" && topicGets.Add(1) == 2 {
						remake()
					}
				}
				a.fs.mu.Unlock()
				a.refused(t, approval.CodeUnavailable, http.MethodDelete, delPath, "")
				a.fs.mu.Lock()
				a.fs.onGet = nil
				a.fs.mu.Unlock()
			} else {
				remake()
			}

			// The remade topic must still exist and require a new approval.
			tp, err := a.svc.topics(testTenant).Get(context.Background(), "alerts")
			if err != nil || tp.ID != remadeID {
				t.Fatalf("remade topic missing or wrong ID: tp=%+v err=%v want=%s", tp, err, remadeID)
			}
			again := a.refused(t, approval.CodeNeeded, http.MethodDelete, delPath, "")
			if approvalIDOf(t, again) == firstID {
				t.Errorf("remade topic reused approval %s", firstID)
			}
		})
	}
}

func TestDeleteTopicConfirmCatchesNewSubscription(t *testing.T) {
	t.Parallel()
	const base = "/smn/v2/" + testProject + "/notifications/"

	t.Run("between gate and handler", func(t *testing.T) {
		t.Parallel()
		a := newApprovalTestEnv(t, `{"id":"subs","actions":["smn:topic:deleteSubscription"]}`)
		urn := a.createTopic(t, "alerts")
		sub1 := "11111111111111111111111111111111"
		sub2 := "22222222222222222222222222222222"
		a.seedSub(t, "alerts", sub1, "https", "https://hooks.example.com/a", subStatusConfirmed)
		delPath := base + "topics/" + urn

		asked := a.refused(t, approval.CodeNeeded, http.MethodDelete, delPath, "")
		firstID := approvalIDOf(t, asked)
		a.approve(t, asked)

		var topicGets atomic.Int32
		a.fs.mu.Lock()
		a.fs.onGet = func(scope store.Scope, id string) {
			if scope.Kind == kindTopic && id == "alerts" && topicGets.Add(1) == 2 {
				now := a.svc.nowMillis()
				_ = store.Of[Subscription](a.fs.Store, store.Scope{Region: testRegion, ProjectID: testProject, Kind: kindSubscription}).
					Create(context.Background(), sub2, Subscription{
						ID: sub2, TopicName: "alerts", Protocol: "email",
						Endpoint: "new@example.com", Status: subStatusUnconfirmed,
						CreatedAt: now, UpdatedAt: now,
					})
			}
		}
		a.fs.mu.Unlock()

		again := a.refused(t, approval.CodeNeeded, http.MethodDelete, delPath, "")
		if approvalIDOf(t, again) == firstID {
			t.Errorf("new subscription reused approval %s", firstID)
		}
		if _, err := a.svc.topics(testTenant).Get(context.Background(), "alerts"); err != nil {
			t.Fatalf("topic deleted despite new subscription: %v", err)
		}
		subs, err := a.svc.subscriptionsOf(context.Background(), testTenant, "alerts")
		if err != nil || len(subs) != 2 {
			t.Fatalf("subscriptions after refusal = %+v, %v; want 2", subs, err)
		}
	})

	t.Run("concurrent race", func(t *testing.T) {
		t.Parallel()
		a := newApprovalTestEnv(t, `{"id":"subs","actions":["smn:topic:deleteSubscription"]}`)
		urn := a.createTopic(t, "alerts")
		sub1 := "11111111111111111111111111111111"
		sub2 := "22222222222222222222222222222222"
		a.seedSub(t, "alerts", sub1, "https", "https://hooks.example.com/a", subStatusConfirmed)
		delPath := base + "topics/" + urn

		asked := a.refused(t, approval.CodeNeeded, http.MethodDelete, delPath, "")
		a.approve(t, asked)

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			a.svc.mu.Lock()
			defer a.svc.mu.Unlock()
			if _, err := a.svc.topics(testTenant).Get(context.Background(), "alerts"); err == nil {
				now := a.svc.nowMillis()
				_ = a.svc.subscriptions(testTenant).Create(context.Background(), sub2, Subscription{
					ID: sub2, TopicName: "alerts", Protocol: "email",
					Endpoint: "race@example.com", Status: subStatusUnconfirmed,
					CreatedAt: now, UpdatedAt: now,
				})
			}
		}()
		var delStatus int
		go func() {
			defer wg.Done()
			delStatus, _ = a.do(a.user, http.MethodDelete, delPath, "")
		}()
		wg.Wait()

		// If the delete won before sub2 was added, sub2 was never created.
		// If sub2 was added before the delete, Confirm refused so both topic and sub2 remain.
		_, topicErr := a.svc.topics(testTenant).Get(context.Background(), "alerts")
		_, sub2Err := a.svc.subscriptions(testTenant).Get(context.Background(), sub2)
		if delStatus == http.StatusOK && sub2Err == nil {
			t.Fatal("delete succeeded while unapproved subscription exists")
		}
		if delStatus != http.StatusOK && topicErr != nil {
			t.Fatalf("delete failed (%d) yet topic is gone", delStatus)
		}
	})
}

// What was confirmed is what is sent or deleted: neither handler reads the
// subscriptions or templates a second time, and a delete reads them under
// the lock that keeps new ones out.
func TestRecipientsAreReadOnce(t *testing.T) {
	t.Parallel()
	fs := newFaultStore(store.NewMemory())
	t.Cleanup(func() { _ = fs.Close() })
	e := newEnvWith(t, envOptions{store: fs})
	_, urn := createTestTopic(t, e, "alerts")
	createTestTemplate(t, e, "welcome", "https", "hello {name}")
	seedConfirmedSub(t, e, "alerts", strings.Repeat("1", 32), "https", "https://hooks.example.com/a", subStatusConfirmed)

	reads := map[string]int{}
	unlocked := false
	fs.onList = func(kind string) {
		reads[kind]++
		if e.svc.mu.TryLock() {
			e.svc.mu.Unlock()
			unlocked = true
		}
	}
	path := "/v2/{project}/notifications/topics/" + urn
	if status, out := e.call(t, http.MethodPost, path+"/publish", `{"message_template_name":"welcome","tags":{"name":"Alice"}}`); status != http.StatusOK {
		t.Fatalf("publish: %d %s", status, out)
	}
	if reads[kindSubscription] != 1 || reads[kindTemplate] != 1 {
		t.Errorf("publish read %v, want the subscriptions and the templates once", reads)
	}
	clear(reads)
	unlocked = false
	if status, out := e.call(t, http.MethodDelete, path, ""); status != http.StatusOK {
		t.Fatalf("delete: %d %s", status, out)
	}
	if reads[kindSubscription] != 1 || unlocked {
		t.Errorf("delete read %v (without the lock: %t), want the subscriptions once, under the lock", reads, unlocked)
	}
}

// What a person would not see as it is sent cannot be approved.
func TestUnclearPublishCannotBeApproved(t *testing.T) {
	t.Parallel()
	a := newApprovalTestEnv(t, `{"id":"pub","actions":["smn:topic:publish"]}`)
	urn := a.createTopic(t, "alerts")
	a.createTemplate(t, "welcome", "https", "hello {name} {Secret}")
	a.seedSub(t, "alerts", strings.Repeat("1", 32), "https", "https://hooks.example.com/a", subStatusConfirmed)
	path := "/smn/v2/" + testProject + "/notifications/topics/" + urn + "/publish"
	for body, want := range map[string]string{
		`{"message_template_name":"welcome","tags":{"name":"Alice"}}`:                         approval.CodeNeeded,
		`{"message_template_name":"welcome","tags":{"name":"Alice","Secret":"pay"}}`:          approval.CodeUnavailable,
		`{"message_template_name":"welcome","tags":{"name":"Alice"},"message":"all is well"}`: approval.CodeUnavailable,
		`{"message_structure":"{\"default\":\"a\",\"https\":\"b\"}"}`:                         approval.CodeNeeded,
		`{"message_structure":"{\"default\":\"a\",\"https\":\"b\",\"https\":\"c\"}"}`:         approval.CodeUnavailable,
		`{"message_structure":"{\"default\":\"a\",\"sms\":\"b\"}"}`:                           approval.CodeNeeded,
		`{"message_structure":"{\"default\":\"a\",\"welinkRed\":\"b\"}"}`:                     approval.CodeNeeded,
		`{"message_structure":"{\"default\":\"a\",\"HTTPS\":\"b\"}"}`:                         approval.CodeUnavailable,
		`{"message_structure":"{\"default\":\"a\",\"pager\":\"b\"}"}`:                         approval.CodeUnavailable,
		`{"message_structure":"{\"default\":\"a\",\"callnotify\":\"b\"}"}`:                    approval.CodeUnavailable,
		`{"message_structure":"{\"default\":\"a\",\"https\":\"\"}"}`:                          approval.CodeUnavailable,
		`{"message_structure":"{\"default\":\"a\"}","message":"all is well"}`:                 approval.CodeUnavailable,
		`{"message_structure":"{\"default\":\"a\"}","message_template_name":"welcome"}`:       approval.CodeUnavailable,
		`{"message_structure":"{\"default\":\"a\"}","tags":{"name":"Alice"}}`:                 approval.CodeUnavailable,
		`{"message":"hi"}`:                         approval.CodeNeeded,
		`{"message":"hi","tags":{"name":"Alice"}}`: approval.CodeUnavailable,
	} {
		a.refused(t, want, http.MethodPost, path, body)
	}
}
