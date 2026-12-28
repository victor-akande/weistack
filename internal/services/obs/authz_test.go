package obs

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/cmk"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

// policyProvider grants one document.
type policyProvider struct{ sources []policy.Source }

func (p policyProvider) Grants(context.Context, identity.Principal, authz.Scope) (authz.Grants, error) {
	return authz.Grants{Sources: p.sources}, nil
}

// authzEnv serves OBS's routes to a caller holding doc.
func authzEnv(t *testing.T, doc string) func(method, path, body string, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	return authzEnvKeys(t, doc, nil)
}

// authzEnvKeys is authzEnv with a KMS.
func authzEnvKeys(t *testing.T, doc string, keys cmk.Keys) func(method, path, body string, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	var sources []policy.Source
	if doc != "" {
		p, err := policy.Parse([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		sources = []policy.Source{{Name: "test", Policy: p}}
	}
	st := store.NewMemory()
	t.Cleanup(func() { _ = st.Close() })
	svc, err := New(Deps{Store: st, IDs: ids.NewSeeded(3), Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), DataDir: t.TempDir(), Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	svc.Routes(router)
	return func(method, path, body string, headers ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = testHost
		for i := 0; i+1 < len(headers); i += 2 {
			r.Header.Set(headers[i], headers[i+1])
		}
		g := authz.NewGate(authz.GateOptions{Principal: identity.Principal{UserID: "u1", UserName: "dev"}, Provider: policyProvider{sources}})
		ctx := reqctx.With(r.Context(), &reqctx.Info{RequestID: "r", Service: "obs", Region: testRegion})
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r.WithContext(authz.WithGate(ctx, g)))
		return w
	}
}

func TestAuthorizationDeniesEveryOperation(t *testing.T) {
	t.Parallel()
	call := authzEnv(t, "")
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/"},
		{http.MethodPut, "/b"},
		{http.MethodHead, "/b"},
		{http.MethodDelete, "/b"},
		{http.MethodGet, "/b"},
		{http.MethodGet, "/b?location"},
		{http.MethodGet, "/b?uploads"},
		{http.MethodGet, "/b?acl"},
		{http.MethodGet, "/b?storageClass"},
		{http.MethodPut, "/b/k"},
		{http.MethodGet, "/b/k"},
		{http.MethodHead, "/b/k"},
		{http.MethodDelete, "/b/k"},
		{http.MethodPost, "/b/k?uploads"},
		{http.MethodPut, "/b/k?uploadId=u&partNumber=1"},
		{http.MethodPost, "/b/k?uploadId=u"},
		{http.MethodDelete, "/b/k?uploadId=u"},
		{http.MethodGet, "/b/k?uploadId=u"},
	} {
		w := call(c.method, c.path, "")
		if w.Code != http.StatusForbidden {
			t.Errorf("%s %s = %d %s", c.method, c.path, w.Code, w.Body)
			continue
		}
		if c.method != http.MethodHead && !strings.Contains(w.Body.String(), "<Code>AccessDenied</Code>") {
			t.Errorf("%s %s body = %s", c.method, c.path, w.Body)
		}
	}
	// Every operation in the table names a catalogued action.
	for op, a := range opActions {
		if err := checkCatalogued(a.action); err != nil {
			t.Errorf("%s: %v", op, err)
		}
	}
	for sub, a := range configActions {
		if err := checkCatalogued(a); err != nil {
			t.Errorf("%s: %v", sub, err)
		}
	}
}

func checkCatalogued(action string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = r.(error)
		}
	}()
	authz.Action(action)
	return nil
}

func TestAuthorizationObjects(t *testing.T) {
	t.Parallel()
	call := authzEnv(t, `{"Version":"1.1","Statement":[
		{"Effect":"Allow","Action":["obs:bucket:*"],"Resource":["obs:*:*:bucket:bkt"]},
		{"Effect":"Allow","Action":["obs:object:putObject","obs:object:getObject","obs:object:deleteObject"],"Resource":["obs:*:*:object:bkt/allowed*"]}]}`)

	if w := call(http.MethodPut, "/bkt", ""); w.Code != http.StatusOK {
		t.Fatalf("create bucket = %d %s", w.Code, w.Body)
	}
	if w := call(http.MethodPut, "/cbk", ""); w.Code != http.StatusForbidden {
		t.Errorf("create another bucket = %d", w.Code)
	}
	if w := call(http.MethodPut, "/bkt/allowed1", "data"); w.Code != http.StatusOK {
		t.Fatalf("put allowed = %d %s", w.Code, w.Body)
	}
	if w := call(http.MethodPut, "/bkt/other", "data"); w.Code != http.StatusForbidden {
		t.Errorf("put other = %d", w.Code)
	}

	// Copying reads the source: it must be allowed too.
	if w := call(http.MethodPut, "/bkt/allowed2", "", "x-obs-copy-source", "/bkt/other"); w.Code != http.StatusForbidden {
		t.Errorf("copy from an unreadable source = %d %s", w.Code, w.Body)
	}
	if w := call(http.MethodPut, "/bkt/allowed2", "", "x-obs-copy-source", "/bkt/allowed1"); w.Code != http.StatusOK {
		t.Errorf("copy = %d %s", w.Code, w.Body)
	}

	// A batch delete refuses only the keys the caller may not delete.
	body := `<Delete><Object><Key>allowed1</Key></Object><Object><Key>other</Key></Object></Delete>`
	w := call(http.MethodPost, "/bkt?delete", body)
	if w.Code != http.StatusOK {
		t.Fatalf("batch delete = %d %s", w.Code, w.Body)
	}
	out := w.Body.String()
	if !strings.Contains(out, "<Deleted><Key>allowed1</Key>") || !strings.Contains(out, "<Key>other</Key><Code>AccessDenied</Code>") {
		t.Errorf("batch delete result = %s", out)
	}
}

// A key that policy denies does not shift the errors of those after it.
func TestBatchTellsWhichKeyFailedAfterADeniedOne(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	mustStatus(t, e.do(t, req{Method: http.MethodPut, Path: "/data"}), http.StatusOK)
	for _, k := range []string{"x1", "a1", "a2", "a3"} {
		mustStatus(t, e.do(t, req{Method: http.MethodPut, Path: "/data/" + k, Body: k}), http.StatusOK)
	}
	e.svc.store = failingDelete{e.store, objectScope("data").Kind, "a2"}
	p, err := policy.Parse([]byte(`{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["obs:object:deleteObject"],"Resource":["obs:*:*:object:data/a*"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	g := authz.NewGate(authz.GateOptions{Principal: identity.Principal{UserID: "u1"}, Provider: policyProvider{[]policy.Source{{Name: "test", Policy: p}}}})
	r := httptest.NewRequest(http.MethodPost, "/data?delete", strings.NewReader(
		`<Delete><Object><Key>x1</Key></Object><Object><Key>a1</Key></Object><Object><Key>a2</Key></Object><Object><Key>a3</Key></Object></Delete>`))
	r.Host = testHost
	router := chi.NewRouter()
	e.svc.Routes(router)
	w := httptest.NewRecorder()
	ctx := reqctx.With(r.Context(), &reqctx.Info{RequestID: "r", Service: "obs", Region: testRegion})
	router.ServeHTTP(w, r.WithContext(authz.WithGate(ctx, g)))
	for _, want := range []string{"<Key>x1</Key><Code>AccessDenied</Code>", "<Deleted><Key>a1</Key></Deleted>", "<Key>a2</Key><Code>InternalError</Code>", "<Deleted><Key>a3</Key></Deleted>"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("%d %s does not say %s", w.Code, w.Body, want)
		}
	}
}

// countingKeys is a KMS that counts the data keys it makes: making one makes
// the service's default key, too.
type countingKeys struct {
	fakeKeys
	made int
}

func (k *countingKeys) NewDataKey(ctx context.Context, region, keyID, service string) (cmk.DataKey, error) {
	k.made++
	return k.fakeKeys.NewDataKey(ctx, region, keyID, service)
}

// A copy that may not read its encrypted source is refused before a data
// key is made for the target.
func TestRefusedCopyMakesNoDataKey(t *testing.T) {
	t.Parallel()
	keys := &countingKeys{}
	call := authzEnvKeys(t, `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["obs:*:*","kms:cmk:createDataKey"]}]}`, keys)
	for _, c := range []struct {
		path    string
		headers []string
		want    int
	}{
		{"/bkt", nil, http.StatusOK},
		{"/bkt/sealed", []string{"x-obs-server-side-encryption", "kms"}, http.StatusOK},
		{"/bkt/copy", []string{"x-obs-server-side-encryption", "kms", "x-obs-copy-source", "/bkt/sealed"}, http.StatusForbidden},
	} {
		if w := call(http.MethodPut, c.path, "", c.headers...); w.Code != c.want {
			t.Fatalf("PUT %s = %d %s, want %d", c.path, w.Code, w.Body, c.want)
		}
	}
	if keys.made != 1 {
		t.Errorf("%d data keys were made, want 1: the source's", keys.made)
	}
}

type obsApprover struct {
	calls    [][]approval.Check
	protect  string // URN that needs approval
	approved bool
}

func (a *obsApprover) Allow(_ context.Context, checks ...approval.Check) (string, error) {
	cp := make([]approval.Check, len(checks))
	copy(cp, checks)
	a.calls = append(a.calls, cp)
	if a.approved {
		return "ap-ok", nil
	}
	for _, c := range checks {
		if c.Refused {
			continue
		}
		for _, u := range c.URNs {
			if u == a.protect {
				return "ap-wait", apierr.New(http.StatusForbidden, approval.CodeNeeded, "needs approval")
			}
		}
	}
	return "", nil
}

func TestBatchDeleteIsAllOrNothing(t *testing.T) {
	t.Parallel()
	// Policy allows deleting a and c, denies b.
	p, err := policy.Parse([]byte(`{"Version":"1.1","Statement":[
		{"Effect":"Allow","Action":["obs:bucket:*"],"Resource":["obs:*:*:bucket:bkt"]},
		{"Effect":"Allow","Action":["obs:object:putObject","obs:object:getObject","obs:object:deleteObject"],"Resource":["obs:*:*:object:bkt/a","obs:*:*:object:bkt/c"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	st := store.NewMemory()
	t.Cleanup(func() { _ = st.Close() })
	svc, err := New(Deps{Store: st, IDs: ids.NewSeeded(4), Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	svc.Routes(router)

	callAs := func(p identity.Principal, prov authz.Provider, ap authz.Approver, method, path, body string, headers ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = testHost
		for i := 0; i+1 < len(headers); i += 2 {
			r.Header.Set(headers[i], headers[i+1])
		}
		g := authz.NewGate(authz.GateOptions{Principal: p, Provider: prov, Approver: ap})
		ctx := reqctx.With(r.Context(), &reqctx.Info{RequestID: "r", Service: "obs", Region: testRegion})
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r.WithContext(authz.WithGate(ctx, g)))
		return w
	}

	admin := identity.Principal{UserID: "admin", Admin: true}
	user := identity.Principal{UserID: "u1", UserName: "dev"}
	prov := policyProvider{sources: []policy.Source{{Name: "test", Policy: p}}}

	// Create bucket and three objects as admin.
	if w := callAs(admin, prov, nil, http.MethodPut, "/bkt", ""); w.Code != http.StatusOK {
		t.Fatalf("create bucket = %d %s", w.Code, w.Body)
	}
	for _, k := range []string{"a", "b", "c"} {
		if w := callAs(admin, prov, nil, http.MethodPut, "/bkt/"+k, "data-"+k); w.Code != http.StatusOK {
			t.Fatalf("put %s = %d %s", k, w.Code, w.Body)
		}
	}

	// One protected key (c) of three (a allowed, b policy-denied, c protected):
	// whole request must be 403 WeiStack.0901, nothing deleted, approver asked once with all three.
	ap := &obsApprover{protect: "obs:::object:bkt/c"}
	body := `<Delete><Object><Key>a</Key></Object><Object><Key>b</Key></Object><Object><Key>c</Key></Object></Delete>`
	w := callAs(user, prov, ap, http.MethodPost, "/bkt?delete", body)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "<Code>"+approval.CodeNeeded+"</Code>") {
		t.Fatalf("protected batch delete = %d %s, want 403 %s", w.Code, w.Body, approval.CodeNeeded)
	}
	if len(ap.calls) != 1 || len(ap.calls[0]) != 3 {
		t.Fatalf("approver calls = %+v, want 1 call with 3 checks", ap.calls)
	}
	if ap.calls[0][0].Refused || !ap.calls[0][1].Refused || ap.calls[0][2].Refused {
		t.Errorf("check Refused flags = [%v %v %v], want [false true false]",
			ap.calls[0][0].Refused, ap.calls[0][1].Refused, ap.calls[0][2].Refused)
	}
	for _, k := range []string{"a", "b", "c"} {
		if w := callAs(admin, prov, nil, http.MethodHead, "/bkt/"+k, ""); w.Code != http.StatusOK {
			t.Errorf("object %s disappeared before approval: %d", k, w.Code)
		}
	}

	// After approval, a and c are deleted while b stays a per-key AccessDenied error.
	ap.approved = true
	ap.calls = nil
	w = callAs(user, prov, ap, http.MethodPost, "/bkt?delete", body)
	if w.Code != http.StatusOK {
		t.Fatalf("approved batch delete = %d %s", w.Code, w.Body)
	}
	out := w.Body.String()
	if !strings.Contains(out, "<Deleted><Key>a</Key></Deleted>") || !strings.Contains(out, "<Deleted><Key>c</Key></Deleted>") {
		t.Errorf("approved batch delete missing deleted keys: %s", out)
	}
	if !strings.Contains(out, "<Key>b</Key><Code>AccessDenied</Code>") {
		t.Errorf("approved batch delete missing per-key refusal for b: %s", out)
	}
	if w := callAs(admin, prov, nil, http.MethodHead, "/bkt/a", ""); w.Code != http.StatusNotFound {
		t.Errorf("a still exists: %d", w.Code)
	}
	if w := callAs(admin, prov, nil, http.MethodHead, "/bkt/c", ""); w.Code != http.StatusNotFound {
		t.Errorf("c still exists: %d", w.Code)
	}
	if w := callAs(admin, prov, nil, http.MethodHead, "/bkt/b", ""); w.Code != http.StatusOK {
		t.Errorf("refused key b was deleted: %d", w.Code)
	}
}

func TestCopyChecksOnce(t *testing.T) {
	t.Parallel()
	p, err := policy.Parse([]byte(`{"Version":"1.1","Statement":[
		{"Effect":"Allow","Action":["obs:bucket:*"],"Resource":["obs:*:*:bucket:bkt"]},
		{"Effect":"Allow","Action":["obs:object:putObject","obs:object:getObject"],"Resource":["obs:*:*:object:bkt/src","obs:*:*:object:bkt/dst"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	st := store.NewMemory()
	t.Cleanup(func() { _ = st.Close() })
	svc, err := New(Deps{Store: st, IDs: ids.NewSeeded(5), Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	svc.Routes(router)

	callAs := func(p identity.Principal, prov authz.Provider, ap authz.Approver, method, path, body string, headers ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = testHost
		for i := 0; i+1 < len(headers); i += 2 {
			r.Header.Set(headers[i], headers[i+1])
		}
		g := authz.NewGate(authz.GateOptions{Principal: p, Provider: prov, Approver: ap})
		ctx := reqctx.With(r.Context(), &reqctx.Info{RequestID: "r", Service: "obs", Region: testRegion})
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r.WithContext(authz.WithGate(ctx, g)))
		return w
	}

	admin := identity.Principal{UserID: "admin", Admin: true}
	user := identity.Principal{UserID: "u1", UserName: "dev"}
	prov := policyProvider{sources: []policy.Source{{Name: "test", Policy: p}}}

	if w := callAs(admin, prov, nil, http.MethodPut, "/bkt", ""); w.Code != http.StatusOK {
		t.Fatalf("create bucket = %d %s", w.Code, w.Body)
	}
	if w := callAs(admin, prov, nil, http.MethodPut, "/bkt/src", "hello"); w.Code != http.StatusOK {
		t.Fatalf("put src = %d %s", w.Code, w.Body)
	}

	// Copy gives putObject and getObject together in one Allow call.
	ap := &obsApprover{protect: "obs:::object:bkt/src"}
	w := callAs(user, prov, ap, http.MethodPut, "/bkt/dst", "", "x-obs-copy-source", "/bkt/src")
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "<Code>"+approval.CodeNeeded+"</Code>") {
		t.Fatalf("copy = %d %s, want 403 %s", w.Code, w.Body, approval.CodeNeeded)
	}
	if len(ap.calls) != 1 || len(ap.calls[0]) != 2 {
		t.Fatalf("copy approver calls = %+v, want 1 call with 2 checks", ap.calls)
	}
	if ap.calls[0][0].Action.Name != "obs:object:putObject" || ap.calls[0][1].Action.Name != "obs:object:getObject" {
		t.Errorf("copy actions = [%s %s]", ap.calls[0][0].Action.Name, ap.calls[0][1].Action.Name)
	}

	// Policy denial on the source refuses without asking the approver.
	apDenied := &obsApprover{protect: "obs:::object:bkt/dst"}
	w = callAs(user, prov, apDenied, http.MethodPut, "/bkt/dst", "", "x-obs-copy-source", "/bkt/secret")
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "<Code>AccessDenied</Code>") {
		t.Fatalf("copy denied source = %d %s", w.Code, w.Body)
	}
	if len(apDenied.calls) != 0 {
		t.Errorf("policy-denied copy asked approver: %+v", apDenied.calls)
	}
}

type obsActionApprover struct {
	calls    [][]approval.Check
	action   string
	approved bool
}

func (a *obsActionApprover) Allow(_ context.Context, checks ...approval.Check) (string, error) {
	cp := make([]approval.Check, len(checks))
	copy(cp, checks)
	a.calls = append(a.calls, cp)
	if a.approved {
		return "ap-ok", nil
	}
	for _, c := range checks {
		if !c.Refused && c.Action.Name == a.action {
			return "ap-wait", apierr.New(http.StatusForbidden, approval.CodeNeeded, "needs approval")
		}
	}
	return "", nil
}

func TestCreateBucketEncryptionHeaderForRulesOnly(t *testing.T) {
	t.Parallel()
	// User may create buckets, but has NO putEncryptionConfiguration permission.
	p, err := policy.Parse([]byte(`{"Version":"1.1","Statement":[
		{"Effect":"Allow","Action":["obs:bucket:createBucket"],"Resource":["obs:*:*:bucket:bkt-*"]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	st := store.NewMemory()
	t.Cleanup(func() { _ = st.Close() })
	svc, err := New(Deps{Store: st, IDs: ids.NewSeeded(6), Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	svc.Routes(router)

	callAs := func(p identity.Principal, prov authz.Provider, ap authz.Approver, method, path string, headers ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, http.NoBody)
		r.Host = testHost
		for i := 0; i+1 < len(headers); i += 2 {
			r.Header.Set(headers[i], headers[i+1])
		}
		g := authz.NewGate(authz.GateOptions{Principal: p, Provider: prov, Approver: ap})
		ctx := reqctx.With(r.Context(), &reqctx.Info{RequestID: "r", Service: "obs", Region: testRegion})
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r.WithContext(authz.WithGate(ctx, g)))
		return w
	}

	admin := identity.Principal{UserID: "admin", Admin: true}
	user := identity.Principal{UserID: "u1", UserName: "dev"}
	prov := policyProvider{sources: []policy.Source{{Name: "test", Policy: p}}}

	// Without rules, creating a bucket with an encryption header still succeeds
	// even though the user lacks obs:bucket:putEncryptionConfiguration.
	if w := callAs(user, prov, nil, http.MethodPut, "/bkt-norules", "x-obs-server-side-encryption", "AES256"); w.Code != http.StatusOK {
		t.Fatalf("create encrypted bucket without rules = %d %s, want 200", w.Code, w.Body)
	}

	// With a rule on putEncryptionConfiguration, creating a bucket with an
	// encryption header waits in one call with both actions and does not create the bucket.
	ap := &obsActionApprover{action: "obs:bucket:putEncryptionConfiguration"}
	w := callAs(user, prov, ap, http.MethodPut, "/bkt-enc", "x-obs-server-side-encryption", "AES256")
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "<Code>"+approval.CodeNeeded+"</Code>") {
		t.Fatalf("create encrypted bucket under rule = %d %s, want 403 %s", w.Code, w.Body, approval.CodeNeeded)
	}
	if len(ap.calls) != 1 || len(ap.calls[0]) != 2 {
		t.Fatalf("approver calls = %+v, want 1 call with 2 checks", ap.calls)
	}
	if ap.calls[0][0].Action.Name != "obs:bucket:createBucket" || ap.calls[0][1].Action.Name != "obs:bucket:putEncryptionConfiguration" {
		t.Errorf("checks = [%s %s]", ap.calls[0][0].Action.Name, ap.calls[0][1].Action.Name)
	}
	if w := callAs(admin, prov, nil, http.MethodHead, "/bkt-enc"); w.Code != http.StatusNotFound {
		t.Fatalf("bucket created before approval: %d", w.Code)
	}

	// Once approved, creating the encrypted bucket succeeds.
	ap.approved = true
	if w := callAs(user, prov, ap, http.MethodPut, "/bkt-enc", "x-obs-server-side-encryption", "AES256"); w.Code != http.StatusOK {
		t.Fatalf("create encrypted bucket after approval = %d %s", w.Code, w.Body)
	}

	// Without an encryption header, putEncryptionConfiguration is not checked.
	apPlain := &obsActionApprover{action: "obs:bucket:putEncryptionConfiguration"}
	if w := callAs(user, prov, apPlain, http.MethodPut, "/bkt-plain"); w.Code != http.StatusOK {
		t.Fatalf("create plain bucket = %d %s", w.Code, w.Body)
	}
	if len(apPlain.calls) != 1 || len(apPlain.calls[0]) != 1 {
		t.Fatalf("plain bucket approver calls = %+v, want 1 call with 1 check", apPlain.calls)
	}

	// Policy denial on createBucket refuses without asking the approver.
	apDenied := &obsActionApprover{action: "obs:bucket:putEncryptionConfiguration"}
	if w := callAs(user, prov, apDenied, http.MethodPut, "/denied-bkt", "x-obs-server-side-encryption", "AES256"); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "<Code>AccessDenied</Code>") {
		t.Fatalf("denied encrypted bucket = %d %s, want 403 AccessDenied", w.Code, w.Body)
	}
	if len(apDenied.calls) != 0 {
		t.Errorf("policy-denied create asked approver: %+v", apDenied.calls)
	}
}
