package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
)

// Every action of the rows is in one place, and is an action that has
// words.
func TestRowsAreWhole(t *testing.T) {
	t.Parallel()
	for name, groups := range map[string]map[string]approvalRows{
		"two groups with one action": {
			"a": {listed: map[string]string{"smn:topic:publish": "w"}}, "b": {refused: map[string]string{"smn:topic:publish": "w"}},
		},
		"along and holds": {"a": {
			along: map[string]taken{"evs:volumes:delete": {actions: []string{"evs:snapshots:delete"}}},
			holds: map[string]taken{"evs:volumes:delete": {actions: []string{"evs:snapshots:delete"}}},
		}},
	} {
		if _, err := joinRows(groups); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	for _, table := range []map[string]taken{takesAlong, alsoHolds} {
		for action, row := range table {
			if _, ok := actions.Lookup(action); !ok || len(row.actions) == 0 {
				t.Errorf("%s is no action, or its row is empty", action)
			}
			for _, a := range row.actions {
				if _, ok := actions.Lookup(a); !ok || (alongWords[a] == "") == (doesWords[a] == "") {
					t.Errorf("%s: %s is no action, or does not have one wording", action, a)
				}
			}
		}
	}
	for _, table := range []map[string]string{listed, notApprovable} {
		for action, why := range table {
			if _, ok := actions.Lookup(action); !ok || why == "" {
				t.Errorf("%s is no action, or has no reason", action)
			}
		}
	}
}

// What a rule's author is told.
func TestWhyNotApprovable(t *testing.T) {
	t.Parallel()
	for action, want := range map[string]string{
		"smn:topic:delete":               "",
		"smn:topic:publish":              "",
		"vpc:securityGroups:delete":      "",
		"elb:loadbalancers:create":       "",
		"ecs:cloudServers:createServers": "",
		"evs:volumes:delete":             "",
		"eip:publicIps:update":           "",
		"elb:pools:delete":               "",
		"nat:snatRules:update":           "",
		"kps:SSHKeyPair:bind":            listed["kps:SSHKeyPair:bind"],
		"iam:policies:createVersionV5":   "when it changes the version of a policy that applies, WeiStack cannot list it",
		"cts:tracker:create":             notApprovable["cts:tracker:create"],
		"vpc:vpcs:list":                  whyRead,
		"rds:instance:restart":           "",
		"no:such:action":                 "",
		"vpc:vpcs:delete":                "",
		"kms:cmk:scheduleDeletion":       "",
		"obs:object:deleteObject":        "",
		"obs:object:putObject":           "obs:object:putObject with a body over 16 KiB or in chunks, or with a query other than x-id=PutObject and a body that is not JSON or XML, because WeiStack cannot show it to a person",
		"obs:object:getObject":           "obs:object:getObject, except as the source of a copy, because it reads whatever is there",
	} {
		if got := WhyNotApprovable(action); got != want {
			t.Errorf("%s: %q, want %q", action, got, want)
		}
	}
	i := slices.IndexFunc(TakesAlong(), func(k Taken) bool { return k.Action == "iam:policies:createVersionV5" })
	j := slices.IndexFunc(AlsoHolds(), func(k Taken) bool { return k.Action == "vpc:securityGroups:delete" })
	if i < 0 || TakesAlong()[i].Always || len(TakesAlong()[i].Also) != 1 || j < 0 || !AlsoHolds()[j].Always {
		t.Errorf("TakesAlong: %+v; AlsoHolds: %+v", TakesAlong(), AlsoHolds())
	}
	if TakesAlong()[i].Also[0] = "changed"; takesAlong["iam:policies:createVersionV5"].actions[0] == "changed" {
		t.Error("a caller can change takesAlong")
	}
	if AlsoHolds()[j].Also[0] = "changed"; alsoHolds["vpc:securityGroups:delete"].actions[0] == "changed" {
		t.Error("a caller can change alsoHolds")
	}
}

// A lister that gives one of holds, on a server that has one.
func listerEnv(t *testing.T, rules string, list approval.Lister) *hookEnv {
	t.Helper()
	return newHookEnv(t, rules, func(o *Options) { o.Dependents = map[string]approval.Lister{"rds:instance:deleteInstance": list} })
}

// What a lister says of its entries stays, and it is asked where the call
// is, also when the rules change after the first check.
func TestListerKeepsItsNames(t *testing.T) {
	t.Parallel()
	const project = "p1"
	var asked []approval.Where
	e := listerEnv(t, deleteRule, func(_ context.Context, w approval.Where, _ approval.Request, x approval.Target) ([]approval.Target, error) {
		asked = append(asked, w)
		db2 := strings.Replace(x.URN, "db1", "db2", 1)
		return []approval.Target{
			{URN: db2, Of: x.URN, Effect: approval.EffectUses, ID: "its own", Name: "its name"},
			{URN: db2, Of: x.URN, Effect: approval.EffectDeleted},
		}, nil
	})
	request := func() (*http.Request, *approver) {
		route := chi.NewRouteContext()
		route.URLParams.Add("project_id", project)
		r := httptest.NewRequest(http.MethodDelete, dbPath+"db1", http.NoBody)
		return e.approver(t, r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, route)), "rds")
	}
	r, a := request()
	id, _ := a.Allow(r.Context(), checkOf("rds:instance:deleteInstance", db1))
	got, ok := e.srv.approvals.Get(id)
	if !ok || len(got.Targets) != 3 {
		t.Fatalf("waiting: %+v", got.Targets)
	}
	for _, x := range got.Targets {
		if x.Effect == approval.EffectUses && (x.ID != "its own" || x.Name != "its name") {
			t.Errorf("the lister's words are gone: %+v", x)
		}
		if x.Effect == approval.EffectDeleted && x.ID != "db2" {
			t.Errorf("the inventory did not fill in %+v", x)
		}
	}

	e.src.use(nil, "2")
	r, a = request()
	if _, err := a.Allow(r.Context(), checkOf("rds:instance:deleteInstance", db1)); err != nil {
		t.Fatal(err)
	}
	e.src.use(rulesOf(t, deleteRule), "3")
	if id, _ := a.Allow(r.Context(), checkOf("rds:instance:restart", db1)); id == "" {
		t.Error("the rules that arrived did not hold it back")
	}
	// While its body arrives, the call has only the last check's word for
	// where it is: the router found the project after the call began.
	e.src.use(rulesOf(t, `{"id":"other","actions":["evs:volumes:delete"]}`), "4")
	r, a = e.approver(t, httptest.NewRequest(http.MethodDelete, dbPath+"db1", strings.NewReader("{}")), "rds")
	route := chi.NewRouteContext()
	route.URLParams.Add("project_id", project)
	if _, err := a.Allow(context.WithValue(r.Context(), chi.RouteCtxKey, route), checkOf("rds:instance:deleteInstance", db1)); err != nil {
		t.Fatal(err)
	}
	asked = asked[:2]
	e.src.use(rulesOf(t, deleteRule), "5")
	time.Sleep(recheckAfter + 20*time.Millisecond)
	if _, err := r.Body.Read(make([]byte, 8)); err == nil {
		t.Error("the rules that arrived did not stop the body")
	}
	if len(asked) < 3 {
		t.Fatalf("asked %d times", len(asked))
	}
	for _, w := range asked {
		if w != (approval.Where{AccountID: enforceAccount.ID, Region: "ap-southeast-1", ProjectID: project}) {
			t.Errorf("asked for %+v", w)
		}
	}
}

// A lister may give the actions of its row in holds. Another one is an
// error, as rules test would not say it; and a request that was not read
// to its end may do all of them.
func TestListersGiveWhatTheyHold(t *testing.T) {
	t.Parallel()
	x := approval.Target{Action: "rds:instance:deleteInstance", URN: "rds:r:a:instance:x"}
	calls := 0
	s := &Server{listers: map[string]approval.Lister{
		x.Action: func(_ context.Context, _ approval.Where, _ approval.Request, x approval.Target) ([]approval.Target, error) {
			calls++
			return []approval.Target{{Action: "evs:snapshots:delete", URN: "evs:r:a:snapshot:y", Of: x.URN}}, nil
		},
	}}
	r := httptest.NewRequest(http.MethodDelete, "/", http.NoBody)
	if got, err := s.dependents(true)(r.Context(), approval.Request{}, x); err == nil {
		t.Errorf("an action that holds does not have: %+v", got)
	}
	if got, err := s.dependents(false)(r.Context(), approval.Request{}, x); err != nil || len(got) != 0 || calls != 1 {
		t.Errorf("half a body: %+v, %v, asked %d times", got, err, calls)
	}
	table := map[string]taken{x.Action: {actions: []string{"evs:snapshots:delete"}, inBody: []string{"force"}}}
	if got := unlisted(table, false, approval.Request{}, x); len(got) != 1 || got[0].URN != "" || got[0].Of != x.URN {
		t.Errorf("half a body with a row in holds: %+v", got)
	}
}

// Rows and listers that do not fit each other stop the server, and the
// error says which action it is.
func TestListersFitTheRows(t *testing.T) {
	t.Parallel()
	list := func(_ context.Context, _ approval.Where, _ approval.Request, x approval.Target) ([]approval.Target, error) {
		return approval.Nothing(x), nil
	}
	const action = "cts:tracker:create" // nothing lists it yet
	row := map[string]taken{action: {actions: []string{"obs:bucket:createBucket"}}}
	for name, tt := range map[string]struct {
		rows    approvalRows
		listers map[string]approval.Lister
		ok      bool
	}{
		"a lister and a refusal":         {approvalRows{along: row}, map[string]approval.Lister{action: list}, false},
		"holds without a lister":         {approvalRows{holds: row}, nil, false},
		"holds with a nil lister":        {approvalRows{holds: row}, map[string]approval.Lister{action: nil}, false},
		"no row and a nil lister":        {approvalRows{}, map[string]approval.Lister{action: nil}, false},
		"holds with its lister":          {approvalRows{holds: row}, map[string]approval.Lister{action: list}, true},
		"a refusal and no lister":        {approvalRows{along: row}, nil, true},
		"a lister without other actions": {approvalRows{}, map[string]approval.Lister{action: list}, true},
	} {
		if err := checkListers(tt.rows, tt.listers); (err == nil) != tt.ok || err != nil && !strings.Contains(err.Error(), action) {
			t.Errorf("%s: %v", name, err)
		}
	}
	e := newHookEnv(t, deleteRule)
	_, err := New(Options{
		Config: e.srv.cfg, ProjectID: testProject, Logger: e.srv.log, Store: e.srv.store, Engine: e.srv.engine, IDs: e.srv.ids,
		Directory: e.srv.dir, Approvals: e.src, Audit: e.sink, Dependents: withAllListers(map[string]approval.Lister{action: list}),
	})
	if err == nil || !strings.Contains(err.Error(), action) {
		t.Errorf("a server with a lister beside a refusal: %v", err)
	}
}

// An empty answer of a lister is a mistake, unless it says so or there is
// nothing to list for. A mistake refuses what a rule names, or could name,
// and nothing else.
func TestListerThatDoesNotAnswer(t *testing.T) {
	t.Parallel()
	const restartRule = `{"id":"r","actions":["rds:instance:restart"]}`
	empty := func(context.Context, approval.Where, approval.Request, approval.Target) ([]approval.Target, error) {
		return nil, nil
	}
	fails := func(context.Context, approval.Where, approval.Request, approval.Target) ([]approval.Target, error) {
		return nil, errors.New("the store is gone")
	}
	stray := func(context.Context, approval.Where, approval.Request, approval.Target) ([]approval.Target, error) {
		return []approval.Target{{Of: "another"}}, nil
	}
	nothing := func(_ context.Context, _ approval.Where, _ approval.Request, x approval.Target) ([]approval.Target, error) {
		return approval.Nothing(x), nil
	}
	for name, tt := range map[string]struct {
		list      approval.Lister
		rule, db  string
		want      string // the text of the error, "" for none
		wantCount int    // the targets that wait
	}{
		"empty":                      {empty, deleteRule, "db1", "did not say", 0},
		"empty, no rule on it":       {empty, restartRule, "db1", "", 0},
		"empty, for nothing":         {empty, deleteRule, "db9", approval.CodeUnavailable, 0},
		"it says nothing goes along": {nothing, deleteRule, "db1", approval.CodeNeeded, 1},
		"an error":                   {fails, deleteRule, "db1", "the store is gone", 0},
		"an error, no rule on it":    {fails, restartRule, "db1", "", 0},
		"of another target":          {stray, restartRule, "db1", "another target", 0},
	} {
		e := listerEnv(t, tt.rule, tt.list)
		r, a := e.approver(t, httptest.NewRequest(http.MethodDelete, dbPath+tt.db, http.NoBody), "rds")
		id, err := a.Allow(r.Context(), checkOf("rds:instance:deleteInstance", strings.Replace(db1, "db1", tt.db, 1)))
		if tt.want == "" && err != nil || tt.want != "" && !told(err, tt.want) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
		if got, _ := e.srv.approvals.Get(id); len(got.Targets) != tt.wantCount {
			t.Errorf("%s: %+v waits, want %d", name, got.Targets, tt.wantCount)
		}
		if tt.want != "" || tt.rule != restartRule {
			continue
		}
		// Nothing that this request does next can be approved.
		if id, err := a.Allow(r.Context(), checkOf("rds:instance:restart", db1)); id != "" || err == nil {
			t.Errorf("%s: a person would see a part of the call: %q %v", name, id, err)
		}
	}
}

// A lister that does not answer refuses the call also when a rule names
// only what its row says that it may give, on whatever resource.
func TestListerThatDoesNotAnswerMayGiveItsRow(t *testing.T) {
	t.Parallel()
	const action = "evs:volumes:delete"
	for name, tt := range map[string]struct {
		err  error
		rule string
		want bool // the call is refused
	}{
		"empty":                 {nil, `"actions":["evs:snapshots:delete"]`, true},
		"an error":              {errors.New("broken"), `"actions":["evs:snapshots:delete"]`, true},
		"on another resource":   {errors.New("broken"), `"actions":["evs:snapshots:delete"],"resources":["evs:*:*:snapshot:other"]`, true},
		"on nothing of its row": {errors.New("broken"), `"actions":["eip:publicIps:delete"]`, false},
	} {
		e := newHookEnv(t, `{"id":"r",`+tt.rule+`}`, func(o *Options) {
			o.Dependents = map[string]approval.Lister{action: func(context.Context, approval.Where, approval.Request, approval.Target) ([]approval.Target, error) {
				return nil, tt.err
			}}
		})
		r, a := e.approver(t, httptest.NewRequest(http.MethodDelete, dbPath+"db1", http.NoBody), "evs")
		// It names no disk, so nobody can tell that there is none.
		if _, err := a.Allow(r.Context(), checkOf(action, "evs:*:*:volume:*")); (err != nil) != tt.want {
			t.Errorf("%s: %v, want refused %t", name, err, tt.want)
		}
	}
}

// told reports whether an error, or what caused it, has a code or a text.
func told(err error, want string) bool {
	if e := (*apierr.Error)(nil); errors.As(err, &e) && e.Code == want {
		return true
	}
	for ; err != nil; err = errors.Unwrap(err) {
		if strings.Contains(err.Error(), want) {
			return true
		}
	}
	return false
}
