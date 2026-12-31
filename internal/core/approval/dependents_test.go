package approval

import (
	"context"
	"errors"
	"testing"

	"github.com/victor-akande/weistack/internal/core/apierr"
)

func TestHashOfKeepsItsPartsApart(t *testing.T) {
	t.Parallel()
	seen := map[string][]string{}
	for _, parts := range [][]string{nil, {""}, {"", ""}, {"abc"}, {"ab", "c"}, {"a", "bc"}, {"a", "b", "c"}} {
		h := HashOf(parts...)
		if len(h) != 64 {
			t.Errorf("%q: %q is no SHA-256 in hex", parts, h)
		}
		if was, ok := seen[h]; ok {
			t.Errorf("%q and %q have one hash", was, parts)
		}
		seen[h] = parts
		if HashOf(parts...) != h {
			t.Errorf("%q: two hashes", parts)
		}
	}
}

func TestDependentsAsksTheActionsLister(t *testing.T) {
	t.Parallel()
	where, broken := Where{AccountID: "a", Region: "r", ProjectID: "p"}, errors.New("broken")
	deps := Dependents(where, map[string]Lister{
		"x:y:good": func(_ context.Context, w Where, r Request, x Target) ([]Target, error) {
			if w != where || r.Path != "/1" {
				t.Errorf("asked with %+v, %q", w, r.Path)
			}
			return []Target{{URN: "goes", Of: x.URN}}, nil
		},
		"x:y:broken": func(context.Context, Where, Request, Target) ([]Target, error) { return nil, broken },
		"x:y:stray": func(context.Context, Where, Request, Target) ([]Target, error) {
			return []Target{{URN: "goes", Of: "another"}}, nil
		},
	})
	ask := func(action string) ([]Target, error) {
		return deps(t.Context(), Request{Path: "/1"}, Target{Action: action, URN: "it"})
	}
	if got, err := ask("x:y:good"); err != nil || len(got) != 1 || got[0].URN != "goes" {
		t.Errorf("%+v, %v", got, err)
	}
	if got, err := ask("x:y:none"); err != nil || got != nil {
		t.Errorf("without a lister: %+v, %v", got, err)
	}
	if _, err := ask("x:y:broken"); !errors.Is(err, broken) {
		t.Errorf("a lister that fails: %v", err)
	}
	if _, err := ask("x:y:stray"); code(err) != apierr.CodeInternal {
		t.Errorf("something that goes with another target: %v", err)
	}
}

// A lister that fails refuses the call only if a rule names the target, or
// one of the actions that it may give, whatever its resources.
func TestListerThatFails(t *testing.T) {
	t.Parallel()
	broken := errors.New("broken")
	for name, tt := range map[string]struct {
		rule    string
		actions []string
		want    bool // the call is refused
	}{
		"on the target":            {`"actions":["rds:instance:restart"]`, nil, true},
		"on what it may give":      {`"actions":["evs:volumes:delete"]`, []string{"evs:snapshots:delete", "evs:volumes:delete"}, true},
		"on one of those":          {`"actions":["evs:volumes:delete"],"resources":["evs:*:*:volume:x"]`, []string{"evs:volumes:delete"}, true},
		"on something else":        {`"actions":["evs:volumes:create"]`, []string{"evs:volumes:delete"}, false},
		"on another's":             {`"actions":["evs:volumes:delete"],"principals":["user:nobody"]`, []string{"evs:volumes:delete"}, false},
		"which gives who knows":    {`"actions":["evs:volumes:create"]`, []string{"x:y:z"}, true},
		"on another of the target": {`"actions":["rds:instance:restart"],"resources":["rds:*:*:instance:2"]`, nil, false},
	} {
		rules, err := ParseRules([]byte(`{"version":1,"rules":[{"id":"r",` + tt.rule + `}]}`))
		if err != nil {
			t.Fatal(err)
		}
		s, _ := testStore(DefaultLimits, nil)
		c := testCall(t, s, "/1")
		c.o.Rules = rules
		c.o.Dependents = func(context.Context, Request, Target) ([]Target, error) {
			return nil, &UnlistedError{Actions: tt.actions, Err: broken}
		}
		if _, err := c.Allow(t.Context(), restart("1")); errors.Is(err, broken) != tt.want || err != nil && !tt.want {
			t.Errorf("a rule %s: %v, want refused %t", name, err, tt.want)
		}
	}
}
