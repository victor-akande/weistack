package approval

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/apierr"
)

// restart is a check that testCall's rule does not name.
func restart(id string) Check {
	return Check{Action: actions.MustLookup("rds:instance:restart"), URNs: []string{"rds:r:acct:instance:" + id}}
}

// approved answers yes to what the checks ask for, and returns the call
// of the retry, which has used the approval, and the approval's ID.
func approved(t *testing.T, s *Store, checks ...Check) (*Call, string) {
	t.Helper()
	id, err := testCall(t, s, "/1").Allow(t.Context(), checks...)
	if code(err) != CodeNeeded {
		t.Fatal(err)
	}
	approveAll(t, s, id)
	c := testCall(t, s, "/1")
	if used, err := c.Allow(t.Context(), checks...); err != nil || used != id {
		t.Fatalf("the approved request: %q, %v", used, err)
	}
	return c, id
}

func urns(ts []Target) []string {
	var out []string
	for _, t := range ts {
		out = append(out, t.URN[strings.LastIndex(t.URN, ":")+1:])
	}
	return out
}

// One request with several checks uses at most one approval.
func TestSeveralChecksOfOneRequest(t *testing.T) {
	t.Parallel()
	newOne := func(t *testing.T, s *Store, first, id string, err error, want ...string) {
		t.Helper()
		if code(err) != CodeNeeded || id == first {
			t.Fatalf("%q, %v", id, err)
		}
		if a := s.mustGet(t, id); !slices.Equal(urns(a.Targets), want) {
			t.Errorf("listed %v, want %v", urns(a.Targets), want)
		}
		if st := s.mustGet(t, first).State; st != Used {
			t.Errorf("the first approval: %s", st)
		}
	}
	t.Run("no rule", func(t *testing.T) {
		t.Parallel()
		s, _, j := journalStore(DefaultLimits)
		c := testCall(t, s, "/1")
		c.o.Describe = nil // not even asked
		if id, err := c.Allow(t.Context(), restart("1"), restart("2")); id != "" || err != nil {
			t.Errorf("%q, %v", id, err)
		}
		if len(s.List()) != 0 || len(j.take()) != 0 {
			t.Error("it left a trace")
		}
	})
	t.Run("no rule, then a rule", func(t *testing.T) {
		t.Parallel()
		s, _, _ := journalStore(DefaultLimits)
		c := testCall(t, s, "/1")
		if _, err := c.Allow(t.Context(), restart("1")); err != nil {
			t.Fatal(err)
		}
		id, err := c.Allow(t.Context(), del("2"))
		if a := s.mustGet(t, id); code(err) != CodeNeeded || !slices.Equal(urns(a.Targets), []string{"1", "2"}) || !slices.Equal(a.Rules, []string{"databases"}) {
			t.Errorf("%v, %+v", err, a)
		}
	})
	t.Run("the same again, and in parts", func(t *testing.T) {
		t.Parallel()
		s, _, j := journalStore(DefaultLimits)
		c, id := approved(t, s, del("1", "2"), restart("3"))
		j.take()
		for _, ch := range []Check{del("1", "2"), del("2"), restart("3"), del("1")} {
			if got, err := c.Allow(t.Context(), ch); err != nil || got != id {
				t.Errorf("%v: %q, %v", ch.URNs, got, err)
			}
		}
		if log := j.take(); len(log) != 0 {
			t.Errorf("recorded again: %v", log)
		}
	})
	t.Run("a later one that a rule names", func(t *testing.T) {
		t.Parallel()
		s, _, _ := journalStore(DefaultLimits)
		c, first := approved(t, s, del("1"))
		id, err := c.Allow(t.Context(), del("2"))
		newOne(t, s, first, id, err, "1", "2")
	})
	t.Run("a later one that no rule names", func(t *testing.T) {
		t.Parallel()
		s, _, _ := journalStore(DefaultLimits)
		c, first := approved(t, s, del("1"))
		id, err := c.Allow(t.Context(), restart("2"))
		newOne(t, s, first, id, err, "1", "2")
	})
	t.Run("after a refusal", func(t *testing.T) {
		t.Parallel()
		s, _, j := journalStore(DefaultLimits)
		c := testCall(t, s, "/1")
		_, refusal := c.Allow(t.Context(), del("1"))
		id, _ := s.List()[0].ID, j.take()
		approveAll(t, s, id) // too late for this request
		j.take()
		for _, ch := range []Check{del("1"), del("2"), restart("3")} {
			if _, err := c.Allow(t.Context(), ch); err != refusal { //nolint:errorlint // the same one
				t.Errorf("%v: %v", ch.URNs, err)
			}
		}
		if err := Confirm(With(t.Context(), c), delAction, one, nil); err != refusal { //nolint:errorlint // the same one
			t.Errorf("Confirm: %v", err)
		}
		if len(s.List()) != 1 || len(j.take()) != 0 {
			t.Error("a refused request went on")
		}
	})
}

// Every reason that this package gives, and which one comes first.
func TestReasonsAndTheirOrder(t *testing.T) {
	t.Parallel()
	l := DefaultLimits
	l.Targets = 2
	type options struct {
		blocked  string
		describe error
		many     bool
	}
	broken := errors.New("inventory")
	for _, tt := range []struct {
		name string
		o    options
		want string
	}{
		{"off", options{blocked: ReasonOff}, ReasonOff},
		{"unavailable", options{blocked: ReasonUnavailable}, ReasonUnavailable},
		{"too large", options{blocked: ReasonTooLarge}, ReasonTooLarge},
		{"unreadable", options{blocked: ReasonUnreadable}, ReasonUnreadable},
		{"pre-signed", options{blocked: ReasonPresigned}, ReasonPresigned},
		{"unclear", options{describe: ErrUnclear}, ReasonUnclear},
		{"missing", options{describe: ErrMissing}, ReasonMissing},
		{"too many", options{many: true}, ReasonTargets(l.Targets)},
		{"blocked before unclear", options{blocked: ReasonPresigned, describe: ErrUnclear, many: true}, ReasonPresigned},
		{"unclear before too many", options{describe: ErrUnclear, many: true}, ReasonUnclear},
		{"missing before too many", options{describe: ErrMissing, many: true}, ReasonMissing},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s, _, j := journalStore(l)
			c := testCall(t, s, "/1")
			c.o.Blocked = tt.o.blocked
			if tt.o.describe != nil {
				c.o.Describe = func(context.Context, []Target) ([]Target, error) { return nil, tt.o.describe }
			}
			if _, err := c.Allow(t.Context(), restart("1")); err != nil {
				t.Fatalf("a check no rule names: %v", err)
			}
			check := del("1")
			if tt.o.many {
				check = del("1", "2")
			}
			id, err := c.Allow(t.Context(), check)
			var e *apierr.Error
			if !errors.As(err, &e) || id != "" || *e != *errUnavailable(tt.want).(*apierr.Error) { //nolint:errorlint // made here
				t.Errorf("%q, %v", id, err)
			}
			if len(s.List()) != 0 || len(j.take()) != 0 {
				t.Error("something was kept")
			}
		})
	}
	// A failure is never "allowed", and is no reason either.
	for name, prepare := range map[string]func(*Call){
		"describe": func(c *Call) { c.o.Describe = func(context.Context, []Target) ([]Target, error) { return nil, broken } },
		"dependents": func(c *Call) {
			c.o.Dependents = func(context.Context, Request, Target) ([]Target, error) { return nil, broken }
		},
	} {
		s, _, _ := journalStore(l)
		c := testCall(t, s, "/1")
		prepare(c)
		if _, err := c.Allow(t.Context(), del("1")); !errors.Is(err, broken) || len(s.List()) != 0 {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := c.Allow(t.Context(), restart("1")); !errors.Is(err, broken) {
			t.Errorf("%s, the next check: %v", name, err)
		}
	}
	// A dependent's action that the catalogue lacks is a fault of ours.
	s, _, _ := journalStore(l)
	c := testCall(t, s, "/1")
	c.o.Dependents = func(context.Context, Request, Target) ([]Target, error) { return []Target{{Action: "a:b:c"}}, nil }
	if _, err := c.Allow(t.Context(), restart("1")); code(err) != apierr.CodeInternal {
		t.Errorf("an unknown action: %v", err)
	}
}

func TestErrorTexts(t *testing.T) {
	t.Parallel()
	const (
		id    = "ap-abcdefghijkmnpqr"
		retry = "a person must approve this call: tell them the ID, then send exactly the same request again; do not change it"
		never = "this call cannot be approved here: ask the administrator"
	)
	unavailable := func(reason string) string {
		return "This request needs a person's approval, and it cannot be given here: " + reason + "."
	}
	for _, tt := range []struct {
		err                 error
		code, message, hint string
	}{
		{errNeeded(id, Command{}), "WeiStack.0901", `This request needs a person's approval. It is waiting as ` + id + `: where WeiStack runs, the administrator can approve it with "weistack approve ` + id +
			`". Send the same request again once it is approved.`, retry},
		{errWaiting(id, Command{}), "WeiStack.0902", "Approval " + id + ` is still waiting for a person: where WeiStack runs, the administrator can approve it with "weistack approve ` + id +
			`". Send the same request again once it is approved.`, retry},
		{errDenied(id), "WeiStack.0903", "A person denied this request (" + id + "). Do not send it again; ask them what they want instead.",
			"do not send this request again; ask the person what they want instead"},
		{errUnavailable(ReasonOff), "WeiStack.0904", unavailable("approvals are off on this server (-approvals=deny)"), never},
		{errUnavailable(ReasonUnavailable), "WeiStack.0904", unavailable("approvals are not available on this server now"), never},
		{errUnavailable(ReasonTooLarge), "WeiStack.0904", unavailable("the request is too large to show"), never},
		{errUnavailable(ReasonUnreadable), "WeiStack.0904", unavailable("the request cannot be shown"), never},
		{errUnavailable(ReasonPresigned), "WeiStack.0904", unavailable("it is a pre-signed URL"), never},
		{errUnavailable(ReasonUnclear), "WeiStack.0904", unavailable("WeiStack cannot tell exactly which resource it acts on"), never},
		{errUnavailable(ReasonMissing), "WeiStack.0904", unavailable("it names a resource that does not exist"), never},
		{errUnavailable(ReasonTargets(7)), "WeiStack.0904", unavailable("it acts on more than 7 resources; send smaller batches"), never},
		{errTooMany(7), "WeiStack.0905", "Too many of your requests are waiting for approval (7). Wait for a person to answer them.",
			"wait until a person has answered your earlier requests"},
		{errFull(), "WeiStack.0905", "Too many requests are waiting for approval on this server. Wait for a person to answer some of them.",
			"wait until a person has answered some of the waiting requests"},
	} {
		var e *apierr.Error
		if !errors.As(tt.err, &e) || e.Status != http.StatusForbidden || e.Code != tt.code || e.Message != tt.message || e.Hint != tt.hint {
			t.Errorf("%+v, want %s %q %q", e, tt.code, tt.message, tt.hint)
		}
	}
}

// Each answer of the store reaches the caller as its own error.
func TestAnswersOfTheStore(t *testing.T) {
	t.Parallel()
	l := DefaultLimits
	l.PerIdentity, l.Total = 1, 2
	s, _, _ := journalStore(l)
	same := func(got error, want error) bool {
		var g, w *apierr.Error
		return errors.As(got, &g) && errors.As(want, &w) && *g == *w
	}
	ask := func(path, root string) (string, error) {
		c := testCall(t, s, path)
		c.o.Request.Identity.RootKey = root
		return c.Allow(t.Context(), del("1"))
	}
	id, err := ask("/1", "K1")
	if !same(err, errNeeded(id, Command{})) {
		t.Errorf("first: %v", err)
	}
	if again, err := ask("/1", "K1"); again != id || !same(err, errWaiting(id, Command{})) {
		t.Errorf("again: %v", err)
	}
	if _, err := ask("/2", "K1"); !same(err, errTooMany(l.PerIdentity)) {
		t.Errorf("one more: %v", err)
	}
	if _, err := ask("/1", "K2"); code(err) != CodeNeeded {
		t.Errorf("somebody else: %v", err)
	}
	if _, err := ask("/1", "K3"); !same(err, errFull()) {
		t.Errorf("one more for everybody: %v", err)
	}
	if _, err := s.Decide(t.Context(), id, s.mustGet(t, id).Set, false, HowAdministrator, Asker{}); err != nil {
		t.Fatal(err)
	}
	if again, err := ask("/1", "K1"); again != id || !same(err, errDenied(id)) {
		t.Errorf("denied: %v", err)
	}
}

func TestConfirmComparesWhatIsThere(t *testing.T) {
	t.Parallel()
	disk := func(id string) Target {
		return Target{Action: "evs:volumes:delete", URN: "evs:r:acct:volume:" + id, Of: "rds:r:acct:instance:1", Effect: EffectDeleted}
	}
	at := func(c *Call, deps ...Target) *Call {
		c.o.Dependents = func(_ context.Context, _ Request, t Target) ([]Target, error) {
			if t.Action != delAction {
				return nil, nil
			}
			return deps, nil
		}
		return c
	}
	for name, tt := range map[string]struct {
		now  []Target
		want []string // the new approval's targets; none when it goes on
	}{
		"the same":    {[]Target{disk("a"), disk("b")}, nil},
		"other order": {[]Target{disk("b"), disk("a")}, nil},
		"fewer":       {[]Target{disk("b")}, nil},
		"none":        {nil, nil},
		"more":        {[]Target{disk("a"), disk("b"), disk("c")}, []string{"9", "1", "a", "b", "c"}},
		"another":     {[]Target{disk("a"), disk("c")}, []string{"9", "1", "a", "c"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, _, _ := journalStore(DefaultLimits)
			checks := []Check{restart("9"), del("1")}
			first, _ := at(testCall(t, s, "/1"), disk("a"), disk("b")).Allow(t.Context(), checks...)
			approveAll(t, s, first)
			c := at(testCall(t, s, "/1"), disk("a"), disk("b"))
			if _, err := c.Allow(t.Context(), checks...); err != nil {
				t.Fatal(err)
			}
			err := Confirm(With(t.Context(), c), delAction, one, tt.now)
			if tt.want == nil {
				if err != nil || len(s.List()) != 1 {
					t.Errorf("%v, %d approvals", err, len(s.List()))
				}
				return
			}
			if code(err) != CodeNeeded {
				t.Fatal(err)
			}
			i := slices.IndexFunc(s.List(), func(a Approval) bool { return a.State == Pending })
			next := s.List()[i]
			if !slices.Equal(urns(next.Targets), tt.want) {
				t.Errorf("listed %v, want %v", urns(next.Targets), tt.want)
			}
			// The retry sees the set as it is now, and needs nothing more.
			approveAll(t, s, next.ID)
			c = at(testCall(t, s, "/1"), tt.now...)
			if _, err := c.Allow(t.Context(), checks...); err != nil {
				t.Errorf("the retry: %v", err)
			}
			if err := Confirm(With(t.Context(), c), delAction, one, tt.now); err != nil {
				t.Errorf("the retry's Confirm: %v", err)
			}
		})
	}

	s, _, _ := journalStore(DefaultLimits)
	if err := Confirm(t.Context(), delAction, one, []Target{disk("a")}); err != nil {
		t.Errorf("without rules: %v", err)
	}
	// No rule names the call or what joined it.
	c := testCall(t, s, "/1")
	if _, err := c.Allow(t.Context(), restart("1")); err != nil {
		t.Fatal(err)
	}
	if err := Confirm(With(t.Context(), c), "rds:instance:restart", one, []Target{disk("a")}); err != nil || len(s.List()) != 0 {
		t.Errorf("no rule: %v", err)
	}
	// What joins can be unapprovable as well.
	c, _ = approved(t, s, del("1"))
	c.o.Blocked = ReasonUnavailable
	if err := Confirm(With(t.Context(), c), delAction, one, []Target{disk("a")}); code(err) != CodeUnavailable {
		t.Errorf("blocked: %v", err)
	}
	c, _ = approved(t, s, del("1"))
	if err := Confirm(With(t.Context(), c), delAction, one, []Target{{Action: "a:b:c"}}); code(err) != apierr.CodeInternal {
		t.Errorf("an unknown action: %v", err)
	}
}

// one is the target that del("1") checks.
var one = del("1").URNs
