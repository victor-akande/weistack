package app

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/budget"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/core/vault"
	"github.com/victor-akande/weistack/internal/mcp"
	"github.com/victor-akande/weistack/internal/server"
)

// mutableRules is an ApprovalSource whose rules a test swaps between cases.
type mutableRules struct {
	mu    sync.Mutex
	rules *approval.Rules
	seq   int
}

func (m *mutableRules) Current() (*approval.Rules, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rules, strconv.Itoa(m.seq), nil
}

func (m *mutableRules) set(t *testing.T, actionList ...string) {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	if len(actionList) == 0 {
		m.rules = nil
		return
	}
	quoted := make([]string, len(actionList))
	for i, a := range actionList {
		quoted[i] = strconv.Quote(a)
	}
	raw := `{"version":1,"rules":[{"id":"r","actions":[` + strings.Join(quoted, ",") + `]}]}`
	parsed, err := approval.ParseRules([]byte(raw))
	if err != nil {
		t.Fatalf("ParseRules(%s): %v", raw, err)
	}
	m.rules = parsed
}

// approvalBench runs every changing operation against a real enforce-mode
// server with swappable approval rules.
type approvalBench struct {
	t       *testing.T
	srv     *server.Server
	rules   *mutableRules
	engine  *lifecycle.Engine
	admin   identity.Credentials
	user    identity.Credentials
	userID  string
	account identity.Account

	vars    map[string]string
	byOp    map[string]mcp.Operation
	covered map[string]bool
	actions map[string]bool

	// search, if any, makes each case one call, without a rule, and notes
	// what comes after it.
	search *effectSearch

	// full, if any, makes each case one call, without a rule, and the
	// deletes among them on a full store.
	full *fullData
}

func newApprovalBench(t *testing.T) *approvalBench {
	t.Helper()
	return newApprovalBenchWith(t, nil, nil)
}

func newApprovalBenchWith(t *testing.T, search *effectSearch, full *fullData) *approvalBench {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	acct, err := identity.NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	admin, err := identity.NewCredentials()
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
	var st store.Store = store.NewMemory()
	t.Cleanup(func() { _ = st.Close() })
	gen, dir := ids.New(), identity.NewDirectory(acct, admin)
	opts, sink := lifecycle.Options{Logger: log}, audit.Discard
	if search != nil {
		st, sink = search.noteWrites(st), search
		opts = lifecycle.Options{Logger: log, Clock: search.clock, Delay: heldFor, Audit: sink}
		dir.SetClock(search.clock.Now)
	}
	engine := lifecycle.New(opts)
	data := full.budget()
	services, hosted, err := buildServices(t.Context(), cfg, approvalProject, t.TempDir(), budget.Store(st, data), data,
		engine, gen, log, dir, vlt, audit.DirReader(t.TempDir()), sink)
	if err != nil {
		t.Fatal(err)
	}
	if search != nil {
		tellAddress(smnOf(services))
		search.of(engine, services, hosted)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); engine.Run(ctx) }()
	t.Cleanup(func() { stop(); <-done })

	listers, err := approvalListers(services, hosted)
	if err != nil {
		t.Fatal(err)
	}
	rules := &mutableRules{}
	srv, err := server.New(server.Options{
		Config: cfg, ProjectID: approvalProject, Logger: log, Store: st, Engine: engine, IDs: gen,
		Services: services, HostedReporters: hosted, Directory: dir, Tokens: tokenChecker(services),
		Permissions: permissions(services), Accounts: accounts(services), Sealer: vlt, Audit: sink, Now: engine.Clock().Now,
		Temporary: temporary(services), Agents: agentsOf(services),
		Approvals: rules, Dependents: listers,
	})
	if err != nil {
		t.Fatal(err)
	}
	b := &approvalBench{
		t: t, srv: srv, rules: rules, engine: engine, search: search, full: full, admin: admin, account: acct,
		vars: map[string]string{
			"project_id":            approvalProject,
			"domain_id":             acct.ID,
			"enterprise_project_id": "0",
		},
		byOp:    map[string]mcp.Operation{},
		covered: map[string]bool{},
		actions: map[string]bool{},
	}

	// Create a non-admin user holding *:*:*.
	uid := jsonField(t, b.mustAdmin(http.MethodPost, "/iam/v3/users", `{"user":{"name":"tester"}}`), "user", "id")
	k := b.mustAdmin(http.MethodPost, "/iam/v3.0/OS-CREDENTIAL/credentials", `{"credential":{"user_id":"`+uid+`"}}`)
	b.user = identity.Credentials{AccessKey: jsonField(t, k, "credential", "access"), SecretKey: jsonField(t, k, "credential", "secret")}
	b.userID = uid
	pol := b.mustAdmin(http.MethodPost, "/iam/v5/policies",
		`{"policy_name":"all","policy_document":"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"*:*:*\"]}]}"}`)
	b.mustAdmin(http.MethodPost, "/iam/v5/policies/"+jsonField(t, pol, "policy", "policy_id")+"/attach-user", `{"user_id":"`+uid+`"}`)

	// Read the operation catalogue from the server itself.
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/_weistack/operations", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /_weistack/operations = %d %s", w.Code, w.Body)
	}
	var cat mcp.Catalogue
	if err := json.Unmarshal(w.Body.Bytes(), &cat); err != nil {
		t.Fatal(err)
	}
	for _, op := range cat.Operations {
		b.byOp[op.Service+"."+op.Operation] = op
	}
	return b
}

func (b *approvalBench) waitIdle() {
	b.t.Helper()
	if b.search != nil {
		b.search.settle(b.t)
		return
	}
	if err := b.engine.WaitIdle(b.t.Context()); err != nil {
		b.t.Fatal(err)
	}
}

func (b *approvalBench) do(c identity.Credentials, method, path, body string, headers ...string) (int, string) {
	b.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	if strings.HasPrefix(path, "/obs/") {
		obsPath := strings.TrimPrefix(path, "/obs")
		r = httptest.NewRequest(method, obsPath, strings.NewReader(body))
		r.Host = "obs.ap-southeast-1.myhuaweicloud.com"
		for i := 0; i+1 < len(headers); i += 2 {
			r.Header.Set(headers[i], headers[i+1])
		}
		sigcheck.SignV2(r, "OBS", c.AccessKey, c.SecretKey, r.URL.Path, b.engine.Clock().Now())
	} else {
		r.Host = "localhost"
		if body != "" && r.Header.Get("Content-Type") == "" {
			r.Header.Set("Content-Type", "application/json")
		}
		sigcheck.SignSDKHMAC(r, c.AccessKey, c.SecretKey, r.URL.Path, []byte(body), b.engine.Clock().Now())
	}
	w := httptest.NewRecorder()
	b.srv.Handler().ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func (b *approvalBench) mustAdmin(method, path, body string, headers ...string) string {
	b.t.Helper()
	code, out := b.do(b.admin, method, path, body, headers...)
	if code/100 != 2 {
		b.t.Fatalf("admin %s %s = %d %s", method, path, code, out)
	}
	return out
}

func (b *approvalBench) inventory() string {
	b.t.Helper()
	b.waitIdle()
	return b.mustAdmin(http.MethodGet, "/_weistack/inventory", "")
}

func (b *approvalBench) approve(out string) {
	b.t.Helper()
	_, id, ok := strings.Cut(out, "waiting as ")
	if !ok {
		b.t.Fatalf("no approval ID in %s", out)
	}
	id, _, _ = strings.Cut(id, ":")
	shown := shownHash(b.mustAdmin(http.MethodGet, "/_weistack/approvals/"+id+"/details", ""))
	b.mustAdmin(http.MethodPost, "/_weistack/approvals/"+id+"/approve", `{"shown":"`+shown+`"}`)
}

func (b *approvalBench) expand(s string) string {
	b.t.Helper()
	return varRE.ReplaceAllStringFunc(s, func(name string) string {
		v, ok := b.vars[name[1:]]
		if !ok {
			b.t.Fatalf("no value for %s", name)
		}
		return v
	})
}

func (b *approvalBench) opPath(opKey, query string) (mcp.Operation, string) {
	b.t.Helper()
	op, ok := b.byOp[opKey]
	if !ok {
		b.t.Fatalf("no operation %s in catalogue", opKey)
	}
	path := catalogueParamRE.ReplaceAllStringFunc(op.Path, func(p string) string {
		name := catalogueParamRE.FindStringSubmatch(p)[1]
		v, ok := b.vars[name]
		if !ok {
			b.t.Fatalf("%s: no value for path param %s", opKey, name)
		}
		return v
	})
	return op, path + b.expand(query)
}

func parseJSONMap(t *testing.T, raw string) map[string]any {
	t.Helper()
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil
	}
	return m
}

func (b *approvalBench) keep(name string, raw string, fieldPath string) {
	b.t.Helper()
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		b.t.Fatalf("keep %s: %v: %s", name, err, raw)
	}
	for _, seg := range strings.Split(fieldPath, ".") {
		switch cur := v.(type) {
		case map[string]any:
			v = cur[seg]
		case []any:
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || idx >= len(cur) {
				b.t.Fatalf("keep %s: bad index %s in %s", name, seg, raw)
			}
			v = cur[idx]
		default:
			b.t.Fatalf("keep %s: cannot index %T with %s in %s", name, v, seg, raw)
		}
	}
	s, ok := v.(string)
	if !ok || s == "" {
		b.t.Fatalf("keep %s (%s) = %#v in %s", name, fieldPath, v, raw)
	}
	b.vars[name] = s
}

// adminOp runs a catalogue operation as the administrator (no approval needed),
// for setting up prerequisite resources.
func (b *approvalBench) adminOp(opKey, body, query string) string {
	b.t.Helper()
	b.waitIdle()
	op, path := b.opPath(opKey, query)
	out := b.mustAdmin(op.Method, path, b.expand(body))
	b.waitIdle()
	return out
}

func expectedCode(routePattern, _, body, action string) string {
	// iam:tokens:assume checks a classic URI rather than a URN on a route
	// without resource params, which WhyNotApprovable does not classify.
	if action == "iam:tokens:assume" {
		return approval.CodeUnavailable
	}
	var params []string
	for _, m := range paramNameRE.FindAllStringSubmatch(routePattern, -1) {
		params = append(params, m[1])
	}
	if why := server.WhyNotApprovable(action); why != "" {
		switch {
		case why == "it reads whatever there is":
			// A read-only co-target (such as kms:cmk:list beside a pinned key)
			// is approvable as part of the call.
		case strings.HasPrefix(why, "when it "), strings.HasPrefix(why, action):
			// Only some calls cannot be approved. Of objects, no case here
			// is one; of takesAlong, the body and the path say it below.
		default:
			if _, noParamWhy := server.ApprovableByRoute(action, nil); why == noParamWhy {
				if ok, _ := server.ApprovableByRoute(action, params); ok {
					return approval.CodeNeeded
				}
			}
			return approval.CodeUnavailable
		}
	}
	lowerBody := strings.ToLower(body)
	switch action {
	case "evs:volumes:create":
		if strings.Contains(lowerBody, `"server_id"`) {
			return approval.CodeUnavailable
		}
	case "eip:publicIps:create":
		if strings.Contains(lowerBody, `"port_id"`) {
			return approval.CodeUnavailable
		}
	case "eip:publicIps:update":
		if strings.Contains(lowerBody, `"port_id"`) || strings.Contains(lowerBody, `"associate_instance_type"`) || strings.Contains(lowerBody, `"associate_instance_id"`) {
			return approval.CodeUnavailable
		}
	}
	return approval.CodeNeeded
}

type caseOpts struct {
	actions   []string
	query     string
	headers   []string
	runIf0904 bool
}

type caseOpt func(*caseOpts)

func forActions(a ...string) caseOpt  { return func(o *caseOpts) { o.actions = a } }
func withQuery(q string) caseOpt      { return func(o *caseOpts) { o.query = q } }
func withHeaders(h ...string) caseOpt { return func(o *caseOpts) { o.headers = h } }
func withRunAfter0904() caseOpt       { return func(o *caseOpts) { o.runIf0904 = true } }

// checkOp verifies a catalogue operation under an approval rule for each of its
// actions alone: 403 WeiStack.0901 (or 0904) with an unchanged inventory, and
// for 0901 it succeeds with exactly one approval.
func (b *approvalBench) checkOp(opKey, body string, opts ...caseOpt) string {
	b.t.Helper()
	var o caseOpts
	for _, fn := range opts {
		fn(&o)
	}
	op, path := b.opPath(opKey, o.query)
	b.covered[opKey] = true
	acts := o.actions
	if len(acts) == 0 {
		acts = op.Actions
	}
	if len(acts) == 0 {
		b.t.Fatalf("%s has no actions", opKey)
	}
	return b.checkCall(opKey, op.Method, op.Path, path, b.expand(body), acts, o.headers, o.runIf0904)
}

// checkOBS verifies an OBS operation (not in /_weistack/operations) in the same way.
func (b *approvalBench) checkOBS(name, method, path, body string, acts []string, opts ...caseOpt) string {
	b.t.Helper()
	var o caseOpts
	for _, fn := range opts {
		fn(&o)
	}
	b.covered[name] = true
	return b.checkCall(name, method, "", b.expand(path), b.expand(body), acts, o.headers, o.runIf0904)
}

func (b *approvalBench) checkCall(label, method, routePattern, path, body string, acts, headers []string, runIf0904 bool) string {
	b.t.Helper()
	if b.search != nil {
		return b.search.call(b.t, label, func() (int, string) { return b.do(b.user, method, path, body, headers...) })
	}
	if b.full != nil {
		return b.full.call(b, label, method, path, body, acts, headers)
	}
	b.waitIdle()
	var lastResp string
	executed := false
	for i, act := range acts {
		b.actions[act] = true
		wantCode := expectedCode(routePattern, path, body, act)
		b.rules.set(b.t, act)
		before := b.inventory()

		status, out := b.do(b.user, method, path, body, headers...)
		if status != http.StatusForbidden || !strings.Contains(out, wantCode) {
			b.t.Fatalf("%s [rule %s]: %s %s = %d %s, want 403 %s", label, act, method, path, status, out, wantCode)
		}
		if after := b.inventory(); after != before {
			b.t.Fatalf("%s [rule %s]: inventory changed on refusal\nbefore: %s\nafter:  %s", label, act, before, after)
		}

		// Approve and execute on the last action (or only action) when 0901.
		if wantCode == approval.CodeNeeded && i == len(acts)-1 {
			b.approve(out)
			status, out = b.do(b.user, method, path, body, headers...)
			if status/100 != 2 {
				b.t.Fatalf("%s [rule %s] after 1 approval: %s %s = %d %s, want 2xx", label, act, method, path, status, out)
			}
			lastResp = out
			executed = true
			b.waitIdle()
		}
	}
	b.rules.set(b.t)
	if !executed && runIf0904 {
		status, out := b.do(b.user, method, path, body, headers...)
		if status/100 != 2 {
			b.t.Fatalf("%s without rules: %s %s = %d %s, want 2xx", label, method, path, status, out)
		}
		lastResp = out
		b.waitIdle()
	}
	return lastResp
}

// approvalExceptions lists every non-read-only catalogue operation that
// has no IAM action a rule can name, with the reason each cannot be held.
// TestEveryChangeCanNeedApproval fails if an unexempted operation has no
// case or if an entry here is stale.
var approvalExceptions = map[string]string{
	"cts.UpdateConfiguration":        "no IAM action is defined for updating CTS configuration",
	"iam.KeystoneCreateUserToken":    "sign-in with password requires no permission and carries no action",
	"iam.KeystoneUpdateUserPassword": "changing one's own password has no IAM action",
	"smn.ConfirmSubscription":        "public confirmation link carries no action",
	"smn.UnsubscribeSubscription":    "public unsubscribe link carries no action",
}

// approvalCaseGroups are the cases, each group on a server of its own.
var approvalCaseGroups = map[string]func(*approvalBench){
	"network":      approvalNetworkCases,
	"compute":      approvalComputeCases,
	"nat":          approvalNATCases,
	"elb":          approvalELBCases,
	"kms_csms_kps": approvalDEWCases,
	"iam_sts":      approvalIdentityCases,
	"obs":          approvalOBSCases,
	"cts_smn_rms":  approvalEventsCases,
}

// TestEveryChangeCanNeedApproval runs every changing operation of the catalogue,
// OBS's changing operations and batch operations with a rule on each action alone,
// checking that each is held back without changing inventory and, when approvable,
// succeeds with one approval.
func TestEveryChangeCanNeedApproval(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	allCovered := map[string]bool{}
	allActions := map[string]bool{}
	var catalog map[string]mcp.Operation

	t.Run("groups", func(t *testing.T) {
		for name, run := range approvalCaseGroups {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				b := newApprovalBench(t)
				run(b)
				mu.Lock()
				if catalog == nil {
					catalog = b.byOp
				}
				for k := range b.covered {
					allCovered[k] = true
				}
				for k := range b.actions {
					allActions[k] = true
				}
				mu.Unlock()
			})
		}
	})

	// Every changing operation of the catalogue must either have a case
	// or be listed with a reason in approvalExceptions.
	for key, op := range catalog {
		if op.ReadOnly {
			continue
		}
		if reason, exempt := approvalExceptions[key]; exempt {
			if reason == "" {
				t.Errorf("%s: approvalExceptions entry needs a reason", key)
			}
			if len(op.Actions) > 0 {
				t.Errorf("%s has actions %v and should be tested instead of exempted", key, op.Actions)
			}
			continue
		}
		if len(op.Actions) == 0 {
			t.Errorf("%s (%s %s) is not read-only and has no actions; add a case or list it in approvalExceptions with a reason", key, op.Method, op.Path)
			continue
		}
		if !allCovered[key] {
			t.Errorf("%s (%s %s, actions %v) has no case in TestEveryChangeCanNeedApproval", key, op.Method, op.Path, op.Actions)
		}
		for _, act := range op.Actions {
			if !allActions[act] {
				t.Errorf("%s: action %s was never tested in TestEveryChangeCanNeedApproval", key, act)
			}
		}
	}
	for key := range approvalExceptions {
		op, ok := catalog[key]
		if !ok || op.ReadOnly {
			t.Errorf("approvalExceptions entry %s is stale (not a non-read-only catalogue operation)", key)
		}
	}

	// OBS changing operations and batch operations must all be covered.
	for _, obsOp := range []string{
		"obs.CreateBucket", "obs.PutBucketEncryption", "obs.DeleteBucketEncryption",
		"obs.PutObject", "obs.CopyObject", "obs.DeleteObject", "obs.DeleteObjects",
		"obs.InitiateMultipartUpload", "obs.UploadPart", "obs.CompleteMultipartUpload",
		"obs.AbortMultipartUpload", "obs.DeleteBucket",
	} {
		if !allCovered[obsOp] {
			t.Errorf("%s has no case in TestEveryChangeCanNeedApproval", obsOp)
		}
	}
}
