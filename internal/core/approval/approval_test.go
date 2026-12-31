package approval

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/identity"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func testStore(l Limits, fail *atomic.Bool) (*Store, *clock) {
	ck := &clock{t: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)}
	return NewStore(ck.now, l, func(_ context.Context, _ string, _ Approval, _ Asker, flush bool) error {
		if flush && fail != nil && fail.Load() {
			return errors.New("disk full")
		}
		return nil
	}), ck
}

var alice = identity.Principal{AccountID: "acct", UserID: "u1", UserName: "alice", RootKey: "KEY1", RootUser: "alice"}

const delAction = "rds:instance:deleteInstance"

func testCall(t *testing.T, s *Store, path string) *Call {
	t.Helper()
	rs, err := ParseRules([]byte(`{"version":1,"rules":[{"id":"databases","actions":["rds:instance:deleteInstance"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	return NewCall(CallOptions{
		Store: s, Rules: rs, Principal: alice,
		Request:  Request{Identity: IdentityOf(alice), Service: "rds", Method: "DELETE", Path: path},
		Describe: func(_ context.Context, ts []Target) ([]Target, error) { return ts, nil },
	})
}

func del(ids ...string) Check {
	c := Check{Action: actions.MustLookup(delAction)}
	for _, id := range ids {
		c.URNs = append(c.URNs, "rds:r:acct:instance:"+id)
	}
	return c
}

func code(err error) string {
	var e *apierr.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestApprovalIsUsedOnce(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, ck := testStore(DefaultLimits, nil)
	id, err := testCall(t, s, "/1").Allow(ctx, del("1"))
	if code(err) != CodeNeeded || id == "" {
		t.Fatalf("first call: %q %v", id, err)
	}
	if _, err := testCall(t, s, "/1").Allow(ctx, del("1")); code(err) != CodeWaiting {
		t.Fatalf("second call: %v", err)
	}
	a, _ := s.Get(id)
	if _, err := s.Decide(ctx, id, Digest{}, true, HowAdministrator, Asker{}); !errors.Is(err, ErrChanged) {
		t.Fatalf("another set: %v", err)
	}
	if _, err := s.Decide(ctx, id, a.Set, true, HowAdministrator, Asker{}); err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 100 {
		c := testCall(t, s, "/1")
		wg.Go(func() {
			if _, err := c.Allow(ctx, del("1")); err == nil {
				wins.Add(1)
				// The same request may check again.
				if _, err := c.Allow(ctx, del("1")); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Errorf("%d callers used one approval", wins.Load())
	}
	ck.add(s.limits.PendingFor)
	s.Sweep(ctx)
	states := map[State]int{}
	for _, a := range s.List() {
		states[a.State]++
	}
	if states[Used] != 1 || states[Expired] != 1 || len(states) != 2 {
		t.Errorf("states: %v", states)
	}
}

func TestApprovalThatIsNotRecordedDoesNotCount(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var fail atomic.Bool
	s, _ := testStore(DefaultLimits, &fail)
	id, _ := testCall(t, s, "/1").Allow(ctx, del("1"))
	a, _ := s.Get(id)
	fail.Store(true)
	if _, err := s.Decide(ctx, id, a.Set, true, HowAdministrator, Asker{}); !errors.Is(err, ErrRecord) {
		t.Fatalf("Decide: %v", err)
	}
	if a, _ = s.Get(id); a.State != Pending {
		t.Fatalf("state %s", a.State)
	}
	fail.Store(false)
	if _, err := s.Decide(ctx, id, a.Set, true, HowAdministrator, Asker{}); err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	if _, err := testCall(t, s, "/1").Allow(ctx, del("1")); code(err) != CodeUnavailable {
		t.Fatalf("a use that is not recorded: %v", err)
	}
}

func TestLaterCheckAsksForEverything(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _ := testStore(DefaultLimits, nil)
	yes := func(id string) {
		a, _ := s.Get(id)
		if _, err := s.Decide(ctx, id, a.Set, true, HowAdministrator, Asker{}); err != nil {
			t.Fatal(err)
		}
	}
	id, _ := testCall(t, s, "/1").Allow(ctx, del("1"))
	yes(id)
	c := testCall(t, s, "/1")
	if _, err := c.Allow(ctx, del("1")); err != nil {
		t.Fatal(err)
	}
	id, err := c.Allow(ctx, del("2"))
	if code(err) != CodeNeeded {
		t.Fatal(err)
	}
	if a, _ := s.Get(id); len(a.Targets) != 2 {
		t.Fatalf("targets %+v", a.Targets)
	}
	yes(id)
	c = testCall(t, s, "/1")
	for _, x := range []string{"1", "2"} {
		if _, err := c.Allow(ctx, del(x)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestConfirm(t *testing.T) {
	t.Parallel()
	s, _ := testStore(DefaultLimits, nil)
	dep := func(id string) Target {
		return Target{Action: "evs:volumes:delete", URN: "evs:r:acct:volume:" + id, Of: "rds:r:acct:instance:1", Effect: EffectDeleted}
	}
	deps := []Target{dep("a")}
	call := func() (*Call, context.Context) {
		c := testCall(t, s, "/1")
		c.o.Dependents = func(context.Context, Request, Target) ([]Target, error) { return deps, nil }
		return c, With(context.Background(), c)
	}
	c, ctx := call()
	id, _ := c.Allow(ctx, del("1"))
	a, _ := s.Get(id)
	if _, err := s.Decide(ctx, id, a.Set, true, HowAdministrator, Asker{}); err != nil {
		t.Fatal(err)
	}
	c, ctx = call()
	if _, err := c.Allow(ctx, del("1")); err != nil {
		t.Fatal(err)
	}
	if err := Confirm(ctx, delAction, one, deps); err != nil {
		t.Fatal(err)
	}
	if err := Confirm(ctx, delAction, one, nil); err != nil {
		t.Fatalf("a disk has gone: %v", err)
	}
	if err := Confirm(ctx, delAction, one, []Target{dep("a"), dep("b")}); code(err) != CodeNeeded {
		t.Fatalf("a disk joined: %v", err)
	}
}

func TestLimits(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	l := DefaultLimits
	l.PerIdentity, l.Targets = 2, 3
	s, _ := testStore(l, nil)
	for i := range l.PerIdentity {
		if _, err := testCall(t, s, "/"+strings.Repeat("x", i)).Allow(ctx, del("1")); code(err) != CodeNeeded {
			t.Fatal(err)
		}
	}
	if _, err := testCall(t, s, "/more").Allow(ctx, del("1")); code(err) != CodeTooMany {
		t.Fatal(err)
	}
	bob := testCall(t, s, "/bob")
	bob.o.Request.Identity.RootKey = "KEY2"
	s.limits.Total = l.PerIdentity
	if _, err := bob.Allow(ctx, del("1")); code(err) != CodeTooMany || strings.Contains(err.Error(), "your") {
		t.Fatalf("the limit for everybody: %v", err)
	}
	if _, err := testCall(t, s, "/big").Allow(ctx, del("1", "2", "3", "4")); code(err) != CodeUnavailable {
		t.Fatal(err)
	}
}

func TestDigest(t *testing.T) {
	t.Parallel()
	base := func() Request {
		return Request{Identity: IdentityOf(alice), Service: "obs", Region: "r", Method: "PUT", Path: "/a", RawQuery: "a=1&b=2", Header: http.Header{"X-Obs-Acl": {"private"}}, Body: []byte("{}")}
	}
	want := base().Digest()
	same := map[string]func(*Request){
		"date":    func(r *Request) { r.Header.Set("X-Sdk-Date", "x") },
		"attempt": func(r *Request) { r.Header.Set("amz-sdk-request", "attempt=2") },
	}
	for name, f := range same {
		if r := base(); func() bool { f(&r); return r.Digest() != want }() {
			t.Errorf("%s changes the digest", name)
		}
	}
	other := map[string]func(*Request){
		"query order": func(r *Request) { r.RawQuery = "b=2&a=1" },
		"body":        func(r *Request) { r.Body = []byte("{ }") }, "header": func(r *Request) { r.Header.Set("X-Obs-Acl", "public-read") },
		"bucket": func(r *Request) { r.Bucket = "b" }, "root key": func(r *Request) { r.Identity.RootKey = "KEY2" },
		"session": func(r *Request) { r.Identity.Session[0]++ }, "path": func(r *Request) { r.Path = "/b" },
	}
	for name, f := range other {
		if r := base(); func() bool { f(&r); return r.Digest() == want }() {
			t.Errorf("%s is not bound", name)
		}
	}
}

func TestDuplicateKeys(t *testing.T) {
	t.Parallel()
	for in, want := range map[string][2]bool{
		`{"a":1,"b":{"a":2},"c":[{"a":1},{"a":2}]}`: {false, true},
		`{"a":1,"A":2}`:                  {true, true},
		`{"x":[1,{"b":1,"b":[]}],"y":1}`: {true, true},
		`{"k":1,"\u212a":2}`:             {true, true},
		`[1,2]`:                          {false, true},
		`1`:                              {false, true},
		`{"a":1} {"a":1}`:                {false, false},
		`{"a":`:                          {false, false},
		``:                               {false, false},
		`{"a":1}}`:                       {false, false},
		`{"a":1}]`:                       {false, false},
		`{"a":1e999}`:                    {false, true},
		`{"s":1,"\u017f":2}`:             {true, true},
	} {
		if dup, ok := DuplicateKeys([]byte(in)); dup != want[0] || ok != want[1] {
			t.Errorf("%s: %v %v, want %v", in, dup, ok, want)
		}
	}
}

func TestRulesMatch(t *testing.T) {
	t.Parallel()
	a := actions.MustLookup("obs:bucket:deleteBucket")
	rs := &Rules{Rules: []Rule{{ID: "prod", Actions: []string{"obs:bucket:deleteBucket"}, Resources: []string{"obs:*:*:bucket:prod-*"}, Principals: []string{"user:alice"}}}}
	bob := identity.Principal{UserName: "bob", RootUser: "bob"}
	session := identity.Principal{Temporary: true, AgencyID: "a", AgencyName: "ops", RootUser: "alice"}
	old := identity.Principal{Temporary: true, AgencyID: "a", AgencyName: "ops"}
	for _, tt := range []struct {
		name string
		p    identity.Principal
		urn  string
		want int
	}{
		{"named", alice, "obs:::bucket:prod-1", 1}, {"another bucket", alice, "obs:::bucket:dev", 0},
		{"no resource", alice, "", 1}, {"every resource", alice, "obs:::bucket:*", 1},
		{"another user", bob, "obs:::bucket:prod-1", 0}, {"alice's session", session, "obs:::bucket:prod-1", 1},
		{"a session of unknown root", old, "obs:::bucket:prod-1", 1},
	} {
		if got := len(rs.Match(tt.p, a, tt.urn)); got != tt.want {
			t.Errorf("%s: %d rules, want %d", tt.name, got, tt.want)
		}
	}
}

func TestParseRulesRefuses(t *testing.T) {
	t.Parallel()
	for name, in := range map[string]string{
		"high tier": `{"version":1,"rules":[{"id":"a","tier":"high","actions":["rds:*"]}]}`, "version": `{"version":2,"rules":[]}`,
		"unknown field": `{"version":1,"rules":[],"x":1}`, "repeated": `{"version":1,"rules":[],"Rules":[]}`,
		"no match": `{"version":1,"rules":[{"id":"a","actions":["rds:nothing"]}]}`, "no actions": `{"version":1,"rules":[{"id":"a","actions":[]}]}`,
		"empty resources": `{"version":1,"rules":[{"id":"a","actions":["rds:*"],"resources":[]}]}`, "no rules": `{"version":1}`,
	} {
		if _, err := ParseRules([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// approveAll answers yes to id.
func approveAll(t *testing.T, s *Store, id string) {
	t.Helper()
	a, _ := s.Get(id)
	if _, err := s.Decide(context.Background(), id, a.Set, true, HowAdministrator, Asker{}); err != nil {
		t.Fatal(err)
	}
}

func TestEveryCheckedTargetIsListed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _ := testStore(DefaultLimits, nil)
	restart := Check{Action: actions.MustLookup("rds:instance:restart"), URNs: []string{"rds:r:acct:instance:2"}}
	refused := del("3")
	refused.Refused = true
	c := testCall(t, s, "/1")
	if id, err := c.Allow(ctx, restart); err != nil || id != "" {
		t.Fatalf("a check no rule names: %q %v", id, err)
	}
	id, err := c.Allow(ctx, del("1"), refused)
	if code(err) != CodeNeeded {
		t.Fatal(err)
	}
	a, _ := s.Get(id)
	if len(a.Targets) != 3 || len(a.Targets[0].Rules) != 0 || len(a.Targets[1].Rules) != 1 || !a.Targets[2].Refused {
		t.Fatalf("targets: %+v", a.Targets)
	}
	approveAll(t, s, id)
	c = testCall(t, s, "/1")
	for _, chs := range [][]Check{{restart}, {del("1"), refused}} {
		if _, err := c.Allow(ctx, chs...); err != nil {
			t.Fatal(err)
		}
	}
	// One more, which no rule names, was not shown.
	if _, err := c.Allow(ctx, Check{Action: restart.Action, URNs: []string{"rds:r:acct:instance:9"}}); code(err) != CodeNeeded {
		t.Fatalf("a target that was not shown: %v", err)
	}
}

// A rule on an action also holds when another action does the same.
func TestRuleSeesWhatGoesWithATarget(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _ := testStore(DefaultLimits, nil)
	rs, err := ParseRules([]byte(`{"version":1,"rules":[{"id":"disks","actions":["evs:volumes:delete"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	disks := []Target{{Action: "evs:volumes:delete", URN: "evs:r:acct:volume:a", Of: "ecs:r:acct:instance:1", Effect: EffectDeleted}}
	call := func(deps []Target) (*Call, context.Context) {
		c := testCall(t, s, "/delete")
		c.o.Rules, c.o.Dependents = rs, func(context.Context, Request, Target) ([]Target, error) { return deps, nil }
		return c, With(ctx, c)
	}
	server := Check{Action: actions.MustLookup("ecs:cloudServers:deleteServers"), URNs: []string{"ecs:r:acct:instance:1"}}
	c, _ := call(disks)
	if _, err := c.Allow(ctx, server); code(err) != CodeNeeded {
		t.Fatalf("a server with a disk: %v", err)
	}
	c, cctx := call(nil)
	if _, err := c.Allow(ctx, server); err != nil {
		t.Fatalf("a server without: %v", err)
	}
	if err := Confirm(cctx, server.Action.Name, server.URNs, disks); code(err) == "" {
		t.Fatal("a disk that joined after the gate went unseen")
	}
}

// KPS checks bind without naming a resource.
func TestConfirmWithoutAResource(t *testing.T) {
	t.Parallel()
	s, _ := testStore(DefaultLimits, nil)
	rs := &Rules{Rules: []Rule{{ID: "bind", Actions: []string{"kps:SSHKeyPair:bind"}}}}
	bind := Check{Action: actions.MustLookup("kps:SSHKeyPair:bind")}
	pin := func(hash string) []Target {
		return []Target{{URN: "kps:r:acct:SSHKeyPair:k", Effect: EffectUses, Hash: hash}}
	}
	call := func() (*Call, context.Context) {
		c := testCall(t, s, "/bind")
		c.o.Rules, c.o.Dependents = rs, func(context.Context, Request, Target) ([]Target, error) { return pin("one"), nil }
		return c, With(context.Background(), c)
	}
	c, ctx := call()
	id, _ := c.Allow(ctx, bind)
	if a, _ := s.Get(id); len(a.Targets) != 2 || a.Targets[0].For != "" || a.Targets[1].For != bind.Action.Name || a.Targets[1].Of != "" {
		t.Fatalf("shown: %+v", a.Targets)
	}
	approveAll(t, s, id)
	c, ctx = call()
	if _, err := c.Allow(ctx, bind); err != nil {
		t.Fatal(err)
	}
	if err := Confirm(ctx, bind.Action.Name, []string{""}, pin("one")); err != nil {
		t.Fatalf("the same key: %v", err)
	}
	if err := Confirm(ctx, bind.Action.Name, []string{""}, pin("two")); code(err) != CodeNeeded {
		t.Fatalf("another key: %v", err)
	}
}

func TestClocks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ask := func(s *Store) string {
		id, err := testCall(t, s, "/1").Allow(ctx, del("1"))
		if code(err) != CodeNeeded {
			t.Fatal(err)
		}
		approveAll(t, s, id)
		return id
	}
	state := func(s *Store, id string) State {
		s.Sweep(ctx)
		a, _ := s.Get(id)
		return a.State
	}
	// The machine slept: only the wall clock moved.
	s, ck := testStore(DefaultLimits, nil)
	var awake atomic.Int64
	s.awake = func(time.Time) time.Duration { return time.Duration(awake.Load()) }
	id := ask(s)
	ck.add(s.limits.ApprovedFor)
	if got := state(s, id); got != Expired {
		t.Errorf("after a sleep: %s", got)
	}
	// The wall clock was set back.
	id = ask(s)
	ck.add(-time.Hour)
	if got := state(s, id); got != Invalidated {
		t.Errorf("after the clock went back: %s", got)
	}
	// The wall clock stands still, and time passes.
	id = ask(s)
	awake.Add(int64(s.limits.ApprovedFor))
	if got := state(s, id); got != Expired && got != Invalidated {
		t.Errorf("on the other clock: %s", got)
	}
}

func TestShownHeaders(t *testing.T) {
	t.Parallel()
	got := Request{Service: "obs", Header: http.Header{
		"X-Obs-Copy-Source": {"/a/b"}, "Authorization": {"x"}, "X-Subject-Token": {"secret"},
		"X-Amz-Server-Side-Encryption-Customer-Key": {"secret"}, "X-Amz-Server-Side-Encryption-Customer-Key-Md5": {"m"},
	}}.ShownHeaders()
	if len(got) != 4 {
		t.Fatalf("%+v", got)
	}
	for _, h := range got {
		if h.Hidden != (h.Value == "") || h.Value == "secret" || h.Hidden == strings.HasSuffix(h.Name, "Md5") && h.Hidden {
			t.Errorf("%+v", h)
		}
	}
}

// Handlers take the first of a repeated name, and %49 is an I.
func TestRepeatedQueryNameIsBound(t *testing.T) {
	t.Parallel()
	seen := map[Digest]string{}
	for _, q := range []string{"uploadId=A&uploadId=B", "uploadId=B&uploadId=A", "upload%49d=A&uploadId=B", "uploadId=B&upload%49d=A", "uploadId=A"} {
		d := Request{RawQuery: q}.Digest()
		if other, dup := seen[d]; dup {
			t.Errorf("%s and %s share a digest", q, other)
		}
		seen[d] = q
	}
}

func TestDeniedApprovalDropsItsBody(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _ := testStore(DefaultLimits, nil)
	c := testCall(t, s, "/1")
	c.o.Request.Body, c.o.Request.Header = []byte("{}"), http.Header{"X-A": {"1"}}
	id, _ := c.Allow(ctx, del("1"))
	a, _ := s.Get(id)
	if a.Request.Body == nil || a.Headers == nil {
		t.Fatal("nothing to show")
	}
	if _, err := s.Decide(ctx, id, a.Set, false, HowAdministrator, Asker{}); err != nil {
		t.Fatal(err)
	}
	if a, _ = s.Get(id); a.State != Denied || a.Request.Body != nil || a.Headers != nil {
		t.Errorf("kept: %+v", a)
	}
}

func TestUnclearTargetIsRefused(t *testing.T) {
	t.Parallel()
	s, _ := testStore(DefaultLimits, nil)
	c := testCall(t, s, "/1")
	c.o.Describe = func(context.Context, []Target) ([]Target, error) { return nil, ErrUnclear }
	if _, err := c.Allow(context.Background(), del("1")); code(err) != CodeUnavailable || len(s.List()) != 0 {
		t.Errorf("%v, %d kept", err, len(s.List()))
	}
}
