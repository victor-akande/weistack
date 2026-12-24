package approval

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// journal is a Recorder that keeps what it was given.
type journal struct {
	mu     sync.Mutex
	events []string // with "!" where a flush was asked for
	seen   func(event string, a Approval)
	fail   error // for events that are flushed
}

func (j *journal) record(_ context.Context, event string, a Approval, _ Asker, flush bool) error {
	if j.seen != nil {
		j.seen(event, a)
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if flush {
		event += "!"
	}
	j.events = append(j.events, event)
	if flush {
		return j.fail
	}
	return nil
}

func (j *journal) take() []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := j.events
	j.events = nil
	return out
}

func journalStore(l Limits) (*Store, *clock, *journal) {
	ck, j := &clock{t: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)}, &journal{}
	return NewStore(ck.now, l, j.record), ck, j
}

// want is a request for path that acts on ids.
func want(path string, ids ...string) Approval {
	r := Request{Identity: IdentityOf(alice), Service: "rds", Method: "DELETE", Path: path, Header: http.Header{"X-A": {"1"}}, Body: []byte("{}")}
	a := Approval{Request: r, Digest: r.Digest(), Rules: []string{"databases"}}
	for _, id := range ids {
		a.Targets = append(a.Targets, Target{Action: delAction, URN: "rds:r:acct:instance:" + id, ID: id, Found: true})
	}
	return a
}

func (s *Store) mustGet(t *testing.T, id string) Approval {
	t.Helper()
	a, ok := s.Get(id)
	if !ok {
		t.Fatalf("%s is gone", id)
	}
	return a
}

// Every state with every event: what comes of it, and what the audit log
// hears.
func TestTransitions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	decide := func(yes bool, set func(Approval) Digest) func(*Store, *clock, Approval) string {
		return func(s *Store, _ *clock, a Approval) string {
			_, err := s.Decide(ctx, a.ID, set(a), yes, HowAdministrator, Asker{})
			return fmt.Sprint(err)
		}
	}
	right, wrong := func(a Approval) Digest { return a.Set }, func(Approval) Digest { return Digest{1} }
	outcomes := map[Outcome]string{OutcomeUsed: "used", OutcomeNew: "new", OutcomeWaiting: "waiting", OutcomeDenied: "denied"}
	ask := func(ids ...string) func(*Store, *clock, Approval) string {
		return func(s *Store, _ *clock, a Approval) string {
			got, out := s.Ask(ctx, want("/1", ids...))
			if (got.ID != a.ID) != (out == OutcomeNew) {
				return "another approval's ID"
			}
			return outcomes[out]
		}
	}
	pass := func(d time.Duration) func(*Store, *clock, Approval) string {
		return func(s *Store, ck *clock, _ Approval) string {
			ck.add(d)
			s.Sweep(ctx)
			return ""
		}
	}
	events := map[string]func(*Store, *clock, Approval) string{
		"approve":           decide(true, right),
		"deny":              decide(false, right),
		"approve, not seen": decide(true, wrong),
		"deny, not seen":    decide(false, wrong),
		"ask again":         ask("1"),
		"ask, more targets": ask("1", "2"),
		"ask, others":       ask("2"),
		"time":              pass(DefaultLimits.PendingFor),
		"no time":           pass(0),
		"clock set back": func(s *Store, ck *clock, _ Approval) string {
			awake := s.awake(ck.now())
			s.awake = func(time.Time) time.Duration { return awake }
			ck.add(-time.Minute)
			s.Sweep(ctx)
			return ""
		},
		"invalidate": func(s *Store, _ *clock, _ Approval) string {
			return fmt.Sprint(s.Invalidate(ctx, "the rules changed", nil))
		},
	}
	setup := map[State]func(*Store, *clock, Approval){
		Pending:     func(*Store, *clock, Approval) {},
		Approved:    func(s *Store, ck *clock, a Approval) { events["approve"](s, ck, a) },
		Denied:      func(s *Store, ck *clock, a Approval) { events["deny"](s, ck, a) },
		Expired:     func(s *Store, ck *clock, a Approval) { events["time"](s, ck, a) },
		Invalidated: func(s *Store, ck *clock, a Approval) { events["invalidate"](s, ck, a) },
		Used:        func(s *Store, ck *clock, a Approval) { events["approve"](s, ck, a); events["ask again"](s, ck, a) },
	}
	type result struct {
		answer string
		state  State
		log    []string
	}
	ended := func(st State) map[string]result {
		return map[string]result{
			"approve": {ErrEnded.Error(), st, nil}, "deny": {ErrEnded.Error(), st, nil},
			"approve, not seen": {ErrEnded.Error(), st, nil}, "deny, not seen": {ErrEnded.Error(), st, nil},
			"ask again": {"new", st, []string{EventRequested}}, "ask, more targets": {"new", st, []string{EventRequested}},
			"ask, others": {"new", st, []string{EventRequested}},
			"time":        {"", st, nil}, "no time": {"", st, nil}, "clock set back": {"", st, nil}, "invalidate": {"0", st, nil},
		}
	}
	denied := ended(Denied)
	for _, e := range []string{"ask again", "ask, more targets", "ask, others"} {
		denied[e] = result{"denied", Denied, nil}
	}
	changed := result{"new", Invalidated, []string{EventInvalidated, EventRequested}}
	table := map[State]map[string]result{
		Pending: {
			"approve": {"<nil>", Approved, []string{EventApproved + "!"}}, "deny": {"<nil>", Denied, []string{EventDenied + "!"}},
			"approve, not seen": {ErrChanged.Error(), Pending, nil}, "deny, not seen": {ErrChanged.Error(), Pending, nil},
			"ask again": {"waiting", Pending, nil}, "ask, more targets": changed, "ask, others": changed,
			"time": {"", Expired, []string{EventExpired}}, "no time": {"", Pending, nil},
			"clock set back": {"", Invalidated, []string{EventInvalidated}}, "invalidate": {"1", Invalidated, []string{EventInvalidated}},
		},
		Approved: {
			"approve": {ErrEnded.Error(), Approved, nil}, "deny": {ErrEnded.Error(), Approved, nil},
			"approve, not seen": {ErrEnded.Error(), Approved, nil}, "deny, not seen": {ErrEnded.Error(), Approved, nil},
			"ask again": {"used", Used, []string{EventUsed + "!"}}, "ask, more targets": changed, "ask, others": changed,
			"time": {"", Expired, []string{EventExpired}}, "no time": {"", Approved, nil},
			"clock set back": {"", Invalidated, []string{EventInvalidated}}, "invalidate": {"1", Invalidated, []string{EventInvalidated}},
		},
		Denied: denied, Expired: ended(Expired), Invalidated: ended(Invalidated), Used: ended(Used),
	}
	for st, prepare := range setup {
		for name, event := range events {
			t.Run(string(st)+"/"+name, func(t *testing.T) {
				t.Parallel()
				s, ck, j := journalStore(DefaultLimits)
				a, out := s.Ask(ctx, want("/1", "1"))
				if out != OutcomeNew {
					t.Fatalf("the first request: %v", out)
				}
				prepare(s, ck, a)
				if got := s.mustGet(t, a.ID).State; got != st {
					t.Fatalf("before: %s", got)
				}
				j.take()
				w, ok := table[st][name]
				if !ok {
					t.Fatal("no row for this event")
				}
				answer := event(s, ck, a)
				got := s.mustGet(t, a.ID)
				if log := j.take(); answer != w.answer || got.State != w.state || !slices.Equal(log, w.log) {
					t.Errorf("%q, %s, %v; want %q, %s, %v", answer, got.State, log, w.answer, w.state, w.log)
				}
				if final := got.State != Pending && got.State != Approved; final != !got.Ended.IsZero() ||
					final != (got.Request.Body == nil) || final != (got.Headers == nil) {
					t.Errorf("%s: ended %s, body %q, headers %v", got.State, got.Ended, got.Request.Body, got.Headers)
				}
			})
		}
	}
}

// A deadline is over at the instant itself, on both clocks and on each.
func TestDeadlines(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const tick = time.Nanosecond
	decide := func(yes bool) func(*testing.T, *Store, Approval) {
		return func(t *testing.T, s *Store, a Approval) {
			if _, err := s.Decide(ctx, a.ID, a.Set, yes, HowAdministrator, Asker{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Each limit differs, so that one taken for another shows.
	l := Limits{PendingFor: 7 * time.Minute, ApprovedFor: 5 * time.Minute, DeniedFor: 3 * time.Minute, KeepFor: time.Hour, PerIdentity: 2, Total: 2, Targets: 2, Ended: 2, EndedTotal: 2}
	for name, tt := range map[string]struct {
		prepare func(*testing.T, *Store, Approval)
		after   time.Duration
		before  Outcome // asking again before the deadline
		expired State
	}{
		"pending":  {func(*testing.T, *Store, Approval) {}, l.PendingFor, OutcomeWaiting, Expired},
		"approved": {decide(true), l.ApprovedFor, OutcomeUsed, Expired},
		"denied":   {decide(false), l.DeniedFor, OutcomeDenied, Denied},
	} {
		for _, clocks := range []string{"both", "wall", "awake"} {
			for _, d := range []time.Duration{-tick, 0, tick} {
				t.Run(fmt.Sprintf("%s/%s/%d", name, clocks, d), func(t *testing.T) {
					t.Parallel()
					s, ck, _ := journalStore(l)
					var awake time.Duration
					s.awake = func(time.Time) time.Duration { return awake }
					a, _ := s.Ask(ctx, want("/1", "1"))
					if name != "pending" { // an answer starts a deadline of its own
						ck.add(time.Minute)
						awake += time.Minute
					}
					tt.prepare(t, s, a)
					if clocks != "awake" {
						ck.add(tt.after + d)
					}
					if clocks != "wall" {
						awake += tt.after + d
					}
					got := s.mustGet(t, a.ID)
					if got.Expires.IsZero() {
						t.Error("no deadline to show")
					}
					_, out := s.Ask(ctx, want("/1", "1"))
					if d < 0 {
						// A wall clock that stands still has fallen behind.
						if clocks == "awake" && name != "denied" {
							if st := s.mustGet(t, a.ID).State; st != Invalidated {
								t.Errorf("a clock that stands still: %s", st)
							}
							return
						}
						if out != tt.before {
							t.Errorf("before: outcome %d", out)
						}
						return
					}
					st := s.mustGet(t, a.ID).State
					if out != OutcomeNew || st != tt.expired && (clocks != "awake" || st != Invalidated) {
						t.Errorf("after: outcome %d, %s", out, st)
					}
				})
			}
		}
	}
	for _, d := range []time.Duration{-tick, 0, tick} {
		s, ck, _ := journalStore(l)
		a, _ := s.Ask(ctx, want("/1", "1"))
		s.Invalidate(ctx, "x", nil)
		ck.add(l.KeepFor + d)
		s.Sweep(ctx)
		if _, kept := s.Get(a.ID); kept != (d < 0) || len(s.List()) == 1 != kept {
			t.Errorf("kept, %d after its time: %v", d, kept)
		}
	}
}

// A clock that is corrected by a little ends nothing.
func TestClockSlack(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, tt := range []struct {
		back time.Duration
		want State
	}{{clockSlack, Pending}, {clockSlack + 1, Invalidated}} {
		s, ck, _ := journalStore(DefaultLimits)
		s.awake = func(time.Time) time.Duration { return 0 }
		a, _ := s.Ask(ctx, want("/1", "1"))
		ck.add(-tt.back)
		s.Sweep(ctx)
		if got := s.mustGet(t, a.ID); got.State != tt.want || got.State == Invalidated && got.Reason != "the clock was set back" {
			t.Errorf("%s back: %s, %q", tt.back, got.State, got.Reason)
		}
	}
}

// An answer counts once it is on disk; a use is spent before it is.
func TestOrderOfAuditAndState(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, yes := range []bool{true, false} {
		s, _, j := journalStore(DefaultLimits)
		a, _ := s.Ask(ctx, want("/1", "1"))
		during := map[string]State{}
		j.seen = func(event string, x Approval) { during[event] = s.mustGet(t, x.ID).State }
		j.fail = errors.New("disk full")
		if _, err := s.Decide(ctx, a.ID, a.Set, yes, HowAdministrator, Asker{}); !errors.Is(err, ErrRecord) || !errors.Is(err, j.fail) {
			t.Fatalf("a failed flush: %v", err)
		}
		if got := s.mustGet(t, a.ID); got.State != Pending || got.How != "" || got.Request.Body == nil {
			t.Errorf("after a failed flush: %+v", got)
		}
		j.fail = nil
		got, err := s.Decide(ctx, a.ID, a.Set, yes, HowAdministrator, Asker{})
		if err != nil || got.How != HowAdministrator {
			t.Fatalf("%+v, %v", got, err)
		}
		if !yes {
			if during[EventDenied] != Pending {
				t.Errorf("states during the flush: %v", during)
			}
			continue
		}
		j.fail = errors.New("disk full")
		if got, out := s.Ask(ctx, want("/1", "1")); out != OutcomeFailed || got.ID != a.ID {
			t.Errorf("a use that is not recorded: %d", out)
		}
		if during[EventApproved] != Pending || during[EventUsed] != Used || s.mustGet(t, a.ID).State != Used {
			t.Errorf("states during the flush: %v", during)
		}
		j.fail = nil
		if _, out := s.Ask(ctx, want("/1", "1")); out != OutcomeNew {
			t.Errorf("after a use that was not recorded: %d", out)
		}
	}
}

// While an answer is written, nothing else may answer, use or expire it;
// ending it wins over the answer.
func TestWhileAnAnswerIsWritten(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, tt := range map[string]struct {
		during func(*testing.T, *Store, *clock, Approval)
		err    error
		state  State
	}{
		"another answer": {func(t *testing.T, s *Store, _ *clock, a Approval) {
			if _, err := s.Decide(ctx, a.ID, a.Set, false, HowAdministrator, Asker{}); !errors.Is(err, ErrEnded) {
				t.Errorf("a second answer: %v", err)
			}
		}, nil, Approved},
		"the request again": {func(t *testing.T, s *Store, _ *clock, _ Approval) {
			if _, out := s.Ask(ctx, want("/1", "1")); out != OutcomeWaiting {
				t.Errorf("the request again: %d", out)
			}
		}, nil, Approved},
		"other targets": {func(t *testing.T, s *Store, _ *clock, _ Approval) {
			if _, out := s.Ask(ctx, want("/1", "2")); out != OutcomeWaiting {
				t.Errorf("with other targets: %d", out)
			}
		}, nil, Approved},
		"its time": {func(_ *testing.T, s *Store, ck *clock, _ Approval) {
			ck.add(s.limits.PendingFor)
			s.Sweep(ctx)
		}, nil, Approved},
		"the rules": {func(_ *testing.T, s *Store, _ *clock, _ Approval) { s.Invalidate(ctx, "the rules changed", nil) }, ErrEnded, Invalidated},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, ck, j := journalStore(DefaultLimits)
			a, _ := s.Ask(ctx, want("/1", "1"))
			j.seen = func(event string, _ Approval) {
				if event == EventApproved {
					tt.during(t, s, ck, a)
				}
			}
			if _, err := s.Decide(ctx, a.ID, a.Set, true, HowAdministrator, Asker{}); !errors.Is(err, tt.err) {
				t.Errorf("the answer: %v", err)
			}
			got := s.mustGet(t, a.ID)
			if got.State != tt.state {
				t.Errorf("state %s", got.State)
			}
			// What was approved is what was shown.
			if _, out := s.Ask(ctx, want("/1", "2")); out != OutcomeNew {
				t.Errorf("other targets afterwards: %d", out)
			}
		})
	}
}

func TestStoreLimits(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	l := DefaultLimits
	l.PerIdentity, l.Total = 2, 3
	s, _, _ := journalStore(l)
	by := func(root, path string) Approval {
		a := want(path, "1")
		a.Request.Identity.RootKey = root
		a.Digest = a.Request.Digest()
		return a
	}
	ask := func(root, path string, wantOut Outcome) Approval {
		t.Helper()
		a, out := s.Ask(ctx, by(root, path))
		if out != wantOut {
			t.Fatalf("%s %s: outcome %d, want %d", root, path, out, wantOut)
		}
		return a
	}
	first := ask("K1", "/1", OutcomeNew)
	ask("K1", "/2", OutcomeNew)
	ask("K1", "/3", OutcomeTooMany)
	ask("K1", "/1", OutcomeWaiting) // no new one
	ask("K2", "/1", OutcomeNew)
	ask("K3", "/1", OutcomeFull)
	ask("K1", "/3", OutcomeTooMany) // one's own limit is told first
	if n := len(s.List()); n != l.Total {
		t.Fatalf("%d kept", n)
	}
	// An answered one no longer waits.
	approveAll(t, s, first.ID)
	ask("K1", "/3", OutcomeNew)
}

func TestInvalidateOnlyWhatMatches(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _, j := journalStore(DefaultLimits)
	one, _ := s.Ask(ctx, want("/1", "1"))
	two, _ := s.Ask(ctx, want("/2", "2"))
	approveAll(t, s, two.ID)
	j.take()
	if n := s.Invalidate(ctx, "the agent was suspended", func(a Approval) bool { return a.ID == two.ID }); n != 1 {
		t.Errorf("%d ended", n)
	}
	if got := s.mustGet(t, two.ID); got.State != Invalidated || got.Reason != "the agent was suspended" {
		t.Errorf("%s, %q", got.State, got.Reason)
	}
	if got := s.mustGet(t, one.ID); got.State != Pending {
		t.Errorf("the other: %s", got.State)
	}
}

func TestStoreAnswersAboutOthers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, ck, _ := journalStore(DefaultLimits)
	if _, ok := s.Get("ap-none"); ok || len(s.List()) != 0 {
		t.Error("an empty store has an approval")
	}
	if _, err := s.Decide(ctx, "ap-none", Digest{}, true, HowAdministrator, Asker{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("no such approval: %v", err)
	}
	id := regexp.MustCompile(`^ap-[abcdefghijkmnpqrstuvwxyz23456789]{16}$`)
	var ids []string
	for i := range 5 {
		a, _ := s.Ask(ctx, want(fmt.Sprint("/", i), "1"))
		if !id.MatchString(a.ID) || slices.Contains(ids, a.ID) {
			t.Errorf("ID %q", a.ID)
		}
		ids = append(ids, a.ID)
		ck.add(time.Second)
	}
	var got []string
	for _, a := range s.List() {
		got = append(got, a.ID)
	}
	if !slices.Equal(got, ids) {
		t.Errorf("listed %v, want the oldest first: %v", got, ids)
	}
	a := s.mustGet(t, ids[0])
	if a.Request.Header != nil || len(a.Headers) != 1 || a.Set != SetHash(a.Targets) || !a.Created.Add(DefaultLimits.PendingFor).Equal(a.Expires) {
		t.Errorf("kept: %+v", a)
	}
}

// Between requests, the inventory must say the same of each target.
func TestTargetsMustBeTheSame(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	made := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	base := func() []Target {
		return []Target{
			{Action: delAction, URN: "u", ID: "i", Name: "n", Created: made, Found: true},
			{Action: "evs:volumes:delete", URN: "v", For: delAction, Of: "u", Effect: EffectDeleted, Hash: "h", Found: true},
		}
	}
	changes := map[string]func([]Target) []Target{
		"action":           func(ts []Target) []Target { ts[1].Action = "evs:snapshots:delete"; return ts },
		"urn":              func(ts []Target) []Target { ts[1].URN = "w"; return ts },
		"id":               func(ts []Target) []Target { ts[0].ID = "j"; return ts },
		"name":             func(ts []Target) []Target { ts[0].Name = "m"; return ts },
		"creation time":    func(ts []Target) []Target { ts[0].Created = made.Add(1); return ts },
		"found":            func(ts []Target) []Target { ts[0].Found = false; return ts },
		"for":              func(ts []Target) []Target { ts[1].For = "x"; return ts },
		"of":               func(ts []Target) []Target { ts[1].Of = "x"; return ts },
		"effect":           func(ts []Target) []Target { ts[1].Effect = EffectReleased; return ts },
		"hash":             func(ts []Target) []Target { ts[1].Hash = "x"; return ts },
		"refused":          func(ts []Target) []Target { ts[0].Refused = true; return ts },
		"a dependent more": func(ts []Target) []Target { return append(ts, Target{URN: "w", For: delAction, Of: "u"}) },
		"a dependent less": func(ts []Target) []Target { return ts[:1] },
	}
	same := map[string]func([]Target) []Target{
		"nothing":         func(ts []Target) []Target { return ts },
		"order":           func(ts []Target) []Target { slices.Reverse(ts); return ts },
		"the same time":   func(ts []Target) []Target { ts[0].Created = made.In(time.FixedZone("x", 3600)); return ts },
		"twice":           func(ts []Target) []Target { return append(ts, ts[0]) },
		"a rule names it": func(ts []Target) []Target { ts[0].Rules = []string{"x"}; return ts },
	}
	try := func(change func([]Target) []Target) (Outcome, bool) {
		s, _, _ := journalStore(DefaultLimits)
		w := want("/1")
		w.Targets = base()
		a, _ := s.Ask(ctx, w)
		approveAll(t, s, a.ID)
		w = want("/1")
		w.Targets = change(base())
		_, out := s.Ask(ctx, w)
		return out, SetHash(change(base())) == SetHash(base())
	}
	for name, change := range changes {
		if out, equal := try(change); out != OutcomeNew || equal {
			t.Errorf("%s: outcome %d, the same set %v", name, out, equal)
		}
	}
	for name, change := range same {
		if out, equal := try(change); out != OutcomeUsed || !equal {
			t.Errorf("%s: outcome %d, the same set %v", name, out, equal)
		}
	}
	// A first check asks for a part of what a later one completed.
	other := Target{Action: "rds:instance:restart", URN: "w"}
	if have := append(base(), other); !indexOf(have).covers(indexOf(base())) || !indexOf(have).covers(indexOf([]Target{other})) || indexOf(base()).covers(indexOf(have)) {
		t.Error("covers: a part must pass, and more must not")
	}
}

// Asking with other targets ends the approval before, each time. What is
// kept of it is bounded, and nobody pays for it but the caller.
func TestEndedApprovalsAreBounded(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	l := DefaultLimits
	l.Ended, l.EndedTotal = 3, 5
	s, _, j := journalStore(l)
	by := func(root, path, target string) Approval {
		a := want(path, target)
		a.Request.Identity.RootKey, a.Request.RawQuery = root, "q=1"
		a.Digest = a.Request.Digest()
		return a
	}
	pending, _ := s.Ask(ctx, by("OTHER", "/1", "1"))
	ready, _ := s.Ask(ctx, by("OTHER", "/2", "1"))
	approveAll(t, s, ready.ID)
	denied, _ := s.Ask(ctx, by("LOUD", "/no", "1"))
	if _, err := s.Decide(ctx, denied.ID, denied.Set, false, HowAdministrator, Asker{}); err != nil {
		t.Fatal(err)
	}
	history, _ := s.Ask(ctx, by("OTHER", "/3", "1"))
	s.Invalidate(ctx, "x", func(a Approval) bool { return a.ID == history.ID })
	var told int
	j.seen = func(event string, a Approval) {
		if event == EventInvalidated && len(a.Targets) == 1 && a.Request.RawQuery != "" {
			told++
		}
	}
	const rounds = 50
	count := func(root string) (n int) {
		for _, a := range s.List() {
			if a.Request.Identity.RootKey == root && a.State == Invalidated {
				n++
				if a.Targets != nil || a.Request.RawQuery != "" || a.Request.Body != nil || a.Headers != nil {
					t.Fatalf("kept of an ended one: %+v", a)
				}
			}
		}
		return n
	}
	for i := range rounds {
		s.Ask(ctx, by("LOUD", "/x", fmt.Sprint(i%2)))
		if n := count("LOUD"); n > l.Ended {
			t.Fatalf("%d ended ones are kept", n)
		}
	}
	if told != rounds-1 {
		t.Errorf("the audit log heard of the targets of %d, want %d", told, rounds-1)
	}
	if count("OTHER") != 1 {
		t.Error("another caller's history is gone, below the limit of all")
	}
	for i := range rounds { // many callers
		s.Ask(ctx, by(fmt.Sprint("K", i%7), "/x", fmt.Sprint(i)))
	}
	ended := 0
	for _, a := range s.List() {
		if a.State == Invalidated {
			ended++
		}
	}
	if ended != l.EndedTotal {
		t.Errorf("%d ended ones are kept, want %d", ended, l.EndedTotal)
	}
	s.mustGet(t, denied.ID) // it still answers, so it is not one of them
	if s.mustGet(t, pending.ID).State != Pending || s.mustGet(t, ready.ID).State != Approved {
		t.Error("another caller's approvals changed")
	}
	if _, out := s.Ask(ctx, by("LOUD", "/no", "1")); out != OutcomeDenied {
		t.Errorf("a denied request, afterwards: %d", out)
	}
	if _, out := s.Ask(ctx, by("OTHER", "/2", "1")); out != OutcomeUsed {
		t.Errorf("an approved one, afterwards: %d", out)
	}
}

func TestPanicOfTheRecorder(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, ck, j := journalStore(DefaultLimits)
	a, _ := s.Ask(ctx, want("/1", "1"))
	j.seen = func(string, Approval) { panic("broken") }
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic was swallowed")
			}
		}()
		_, _ = s.Decide(ctx, a.ID, a.Set, true, HowAdministrator, Asker{})
	}()
	j.seen = nil
	if got := s.mustGet(t, a.ID); got.State != Pending {
		t.Fatalf("after the panic: %s", got.State)
	}
	ck.add(DefaultLimits.PendingFor)
	s.Sweep(ctx)
	if got := s.mustGet(t, a.ID); got.State != Expired {
		t.Errorf("after its time: %s", got.State)
	}
}

// Recording that another approval has expired can panic too.
func TestPanicWhileRecordingAnother(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, ck, j := journalStore(DefaultLimits)
	s.Ask(ctx, want("/old", "1"))
	ck.add(DefaultLimits.PendingFor - time.Second)
	a, _ := s.Ask(ctx, want("/new", "2"))
	ck.add(2 * time.Second)
	j.seen = func(string, Approval) { panic("broken") }
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic was swallowed")
			}
		}()
		_, _ = s.Decide(ctx, a.ID, a.Set, true, HowAdministrator, Asker{})
	}()
	j.seen = nil
	if got, err := s.Decide(ctx, a.ID, a.Set, true, HowAdministrator, Asker{}); err != nil || got.State != Approved {
		t.Fatalf("answered again after the panic: %s, %v", got.State, err)
	}
}

func TestEndedOnesGoOnEitherClock(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, ck, _ := journalStore(DefaultLimits)
	var awake time.Duration
	s.awake = func(time.Time) time.Duration { return awake }
	a, _ := s.Ask(ctx, want("/1", "1"))
	s.Invalidate(ctx, "x", nil)
	ck.add(-24 * time.Hour)
	awake += DefaultLimits.KeepFor - 1
	s.Sweep(ctx)
	s.mustGet(t, a.ID)
	awake++
	s.Sweep(ctx)
	if _, kept := s.Get(a.ID); kept {
		t.Error("kept beyond its time, after the clock went back")
	}
}

// The comparison runs under the lock that every call needs. Not in
// parallel: it counts allocations.
func TestComparingTargetsIsCheap(t *testing.T) {
	var ts []Target
	for i := range DefaultLimits.Targets {
		x := Target{Action: "a", URN: fmt.Sprint(i)}
		if i%2 == 1 {
			x.For, x.Of = "a", fmt.Sprint(i-1)
		}
		ts = append(ts, x)
	}
	have, again := indexOf(ts), indexOf(ts)
	if !have.covers(again) {
		t.Fatal("a set does not cover itself")
	}
	if n := testing.AllocsPerRun(10, func() { have.covers(again) }); n != 0 {
		t.Errorf("%v allocations: the keys are made again", n)
	}
}

// An answer and the end of writing it are one step. Between two, another
// answer could begin, and an approval could be used while it is written.
func TestAnswerIsOneStep(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for range 5 {
		s, _, j := journalStore(DefaultLimits)
		w, _ := s.Ask(ctx, want("/1", "1"))
		a := s.byID[w.ID]
		var watchers sync.WaitGroup
		var between atomic.Bool
		j.seen = func(string, Approval) {
			// The watchers wait for the lock before Decide does, and hold
			// it for so long that it goes to who waits, in turn. So one of
			// them has it next whenever Decide lets go of it.
			held := make(chan bool, 3)
			for range cap(held) {
				watchers.Go(func() {
					for deciding, first := true, true; deciding; first = false {
						s.mu.Lock()
						if first {
							held <- true
						}
						deciding = a.deciding
						if !deciding && a.State == Pending {
							between.Store(true)
						}
						time.Sleep(2 * time.Millisecond)
						s.mu.Unlock()
					}
				})
			}
			for range cap(held) {
				<-held
			}
		}
		if _, err := s.Decide(ctx, a.ID, w.Set, true, HowAdministrator, Asker{}); err != nil {
			t.Fatal(err)
		}
		watchers.Wait()
		if between.Load() {
			t.Fatal("the answer was written, and did not count yet")
		}
	}
}

// Whatever else is wrong, other targets never use an approval.
func TestOtherTargetsNeverUseAnApproval(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _, _ := journalStore(DefaultLimits)
	a, _ := s.Ask(ctx, want("/1", "1"))
	approveAll(t, s, a.ID)
	s.byID[a.ID].deciding = true
	if _, out := s.Ask(ctx, want("/1", "2")); out != OutcomeNew || s.mustGet(t, a.ID).State != Invalidated {
		t.Errorf("outcome %d, %s", out, s.mustGet(t, a.ID).State)
	}
}

func TestManyAnswersAndOtherTargets(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for range 500 {
		s, _, _ := journalStore(DefaultLimits)
		a, _ := s.Ask(ctx, want("/1", "1"))
		var wg sync.WaitGroup
		var answers atomic.Int32
		for range 4 {
			wg.Go(func() {
				if _, err := s.Decide(ctx, a.ID, a.Set, true, HowAdministrator, Asker{}); err == nil {
					answers.Add(1)
				}
			})
			wg.Go(func() {
				if _, out := s.Ask(ctx, want("/1", "OTHER")); out == OutcomeUsed {
					t.Error("an approval let other targets through")
				}
			})
		}
		wg.Wait()
		if answers.Load() > 1 {
			t.Fatalf("%d answers counted", answers.Load())
		}
	}
}
