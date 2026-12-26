package approval

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/identity"
)

// viaPassword is a session of the agency ops that the user, who signed in
// with a password, began.
func viaPassword(t *testing.T, userID string) identity.Principal {
	t.Helper()
	p, ok := identity.Principal{AccountID: "acct", AgencyID: "ops", AgencyName: "ops"}.DerivedFrom(identity.Principal{
		AccountID: "acct", UserID: userID, UserName: "name-" + userID,
		RootKey: identity.RootPassword, RootUser: "name-" + userID, RootUserID: userID,
	})
	if !ok {
		t.Fatal("no session")
	}
	return p
}

func callAs(t *testing.T, s *Store, p identity.Principal) *Call {
	c := testCall(t, s, "/1")
	c.o.Principal, c.o.Request.Identity = p, IdentityOf(p)
	return c
}

// Two users who signed in with a password and assume one agency are the
// same agency, with the same root key and no lineage. Only the user at
// the root tells them apart.
func TestOneUsersApprovalIsNotAnothers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _ := testStore(DefaultLimits, nil)
	alices, bobs := viaPassword(t, "alice"), viaPassword(t, "bob")
	id, err := callAs(t, s, alices).Allow(ctx, del("1"))
	if code(err) != CodeNeeded {
		t.Fatal(err)
	}
	if got := s.mustGet(t, id).Request.Identity.RootUserID; got != "alice" {
		t.Errorf("a person is shown the root user %q", got)
	}
	approveAll(t, s, id)
	if other, err := callAs(t, s, bobs).Allow(ctx, del("1")); code(err) != CodeNeeded || other == id {
		t.Fatalf("Bob, with Alice's approval: %q, %v", other, err)
	}
	if used, err := callAs(t, s, alices).Allow(ctx, del("1")); err != nil || used != id {
		t.Errorf("Alice: %q, %v", used, err)
	}
	if a, b := IdentityOf(alices), IdentityOf(bobs); a.LimitKey() == b.LimitKey() || a.Key() == b.Key() {
		t.Error("they share a limit, or an approval's state")
	}
	// The same through a chain.
	chain := func(p identity.Principal) Identity {
		p.Temporary = true
		q, _ := identity.Principal{AccountID: "acct", AgencyID: "next"}.DerivedFrom(p)
		return IdentityOf(q)
	}
	if chain(alices).Key() == chain(bobs).Key() {
		t.Error("two hops on, they are one")
	}
}

// Principals that differ only in how they began.
func TestIdentitiesDoNotCollapse(t *testing.T) {
	t.Parallel()
	user := identity.Principal{AccountID: "acct", UserID: "u", UserName: "dev", RootKey: "KEY1", RootUser: "dev", RootUserID: "u"}
	token := user
	token.RootKey = identity.RootPassword
	other := user
	other.RootKey = "KEY2"
	taken := user // the same key, given to somebody else
	taken.RootUserID = "v"
	agencyOf := func(p identity.Principal) identity.Principal {
		q, _ := identity.Principal{AccountID: "acct", AgencyID: "g"}.DerivedFrom(p)
		return q
	}
	old := func(key string) identity.Principal { // from before roots were kept: bound to itself
		return identity.Principal{AccountID: "acct", AgencyID: "g", Temporary: true, RootKey: key}
	}
	elsewhere := agencyOf(user)
	elsewhere.AccountID = "acct2"
	seen := map[Digest]string{}
	for name, p := range map[string]identity.Principal{
		"a key": user, "the user's token": token, "the user's other key": other, "the key's next owner": taken,
		"a key's agency": agencyOf(user), "a token's agency": agencyOf(token), "another key's agency": agencyOf(other), "another account's": elsewhere,
		"an old session": old("TEMP1"), "another old session": old("TEMP2"),
	} {
		k := IdentityOf(p).Key()
		if was := seen[k]; was != "" {
			t.Errorf("%s and %s are one identity", name, was)
		}
		seen[k] = name
	}
}

func TestUnknownRootCannotBeApproved(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*identity.Principal){
		"no root":               func(p *identity.Principal) { p.RootKey, p.RootUserID = "", "" },
		"a user and no key":     func(p *identity.Principal) { p.RootKey = "" },
		"a password, nobody's":  func(p *identity.Principal) { p.RootUserID = "" },
		"a password, by a name": func(p *identity.Principal) { p.RootUserID, p.RootUser = "", "bob" },
	} {
		s, _ := testStore(DefaultLimits, nil)
		p := viaPassword(t, "bob")
		change(&p)
		c := callAs(t, s, p)
		c.o.Blocked = ReasonPresigned // a later reason
		if _, err := c.Allow(t.Context(), del("1")); code(err) != CodeUnavailable || !strings.Contains(err.Error(), ReasonUnavailable) || len(s.List()) != 0 {
			t.Errorf("%s: %v, %d kept", name, err, len(s.List()))
		}
		c = callAs(t, s, p)
		c.o.Blocked = ReasonOff
		if _, err := c.Allow(t.Context(), del("1")); !strings.Contains(err.Error(), ReasonOff) {
			t.Errorf("%s, approvals off: %v", name, err)
		}
		if _, err := callAs(t, s, p).Allow(t.Context(), restart("1")); err != nil {
			t.Errorf("%s, no rule: %v", name, err)
		}
		// Nor by asking the store itself.
		w := want("/1", "1")
		w.Request.Identity = IdentityOf(p)
		if _, out := s.Ask(t.Context(), w); out != OutcomeFailed || len(s.List()) != 0 {
			t.Errorf("%s: outcome %d", name, out)
		}
	}
	// Without a root key, the limit counts by the user.
	one, two := Identity{AccountID: "a", UserID: "u"}, Identity{AccountID: "a", UserID: "v"}
	if one.LimitKey() == two.LimitKey() {
		t.Error("two users without a root key share a limit")
	}
}

// A resource made again between two checks of one request is another one.
func TestReplacedResourceIsNotApproved(t *testing.T) {
	t.Parallel()
	made := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	disk := Target{Action: "evs:volumes:delete", URN: "evs:r:acct:volume:d", Of: "rds:r:acct:instance:2", Effect: EffectDeleted}
	for name, second := range map[string]func(context.Context, *Call) error{
		"the same check": func(ctx context.Context, c *Call) error { _, err := c.Allow(ctx, del("1", "2")); return err },
		"a part of it":   func(ctx context.Context, c *Call) error { _, err := c.Allow(ctx, del("2")); return err },
		"Confirm": func(ctx context.Context, c *Call) error {
			return Confirm(With(ctx, c), delAction, del("2").URNs, []Target{disk})
		},
		"Confirm, with nothing that goes along": func(ctx context.Context, c *Call) error {
			return Confirm(With(ctx, c), delAction, del("2").URNs, nil)
		},
	} {
		for change, at := range map[string]func(*Target){
			"nothing": nil, "created": func(x *Target) { x.Created = made.Add(1) }, "id": func(x *Target) { x.ID = "new" },
		} {
			s, _ := testStore(DefaultLimits, nil)
			var now func(*Target)
			call := func() *Call {
				c := testCall(t, s, "/1")
				c.o.Dependents = func(_ context.Context, _ Request, x Target) ([]Target, error) {
					if x.URN != disk.Of {
						return nil, nil
					}
					return []Target{disk}, nil
				}
				c.o.Describe = func(_ context.Context, ts []Target) ([]Target, error) {
					for i := range ts {
						ts[i].Found, ts[i].Created, ts[i].ID = true, made, "id"
						if now != nil && strings.HasSuffix(ts[i].URN, ":2") {
							now(&ts[i])
						}
					}
					return ts, nil
				}
				return c
			}
			id, _ := call().Allow(t.Context(), del("1", "2"))
			approveAll(t, s, id)
			c := call()
			if _, err := c.Allow(t.Context(), del("1", "2")); err != nil {
				t.Fatal(err)
			}
			now = at
			err := second(t.Context(), c)
			if at == nil && err != nil || at != nil && code(err) != CodeNeeded {
				t.Errorf("%s, changed: %s: %v", name, change, err)
			}
		}
	}
	// And one that has gone.
	s, _ := testStore(DefaultLimits, nil)
	c, _ := approved(t, s, del("1"))
	c.o.Describe = func(context.Context, []Target) ([]Target, error) { return nil, ErrMissing }
	if _, err := c.Allow(t.Context(), del("1")); code(err) != CodeUnavailable {
		t.Errorf("gone: %v", err)
	}
}

// A handler that checks and deletes one after the other goes on: what it
// has deleted itself is not looked for again.
func TestCheckAndDeleteInTurn(t *testing.T) {
	t.Parallel()
	s, _ := testStore(DefaultLimits, nil)
	gone := map[string]bool{}
	call := func() *Call {
		c := testCall(t, s, "/1")
		c.o.Describe = func(_ context.Context, ts []Target) ([]Target, error) {
			for _, x := range ts {
				if gone[x.URN] {
					return nil, ErrMissing
				}
			}
			return ts, nil
		}
		return c
	}
	id, _ := call().Allow(t.Context(), del("a", "b", "c"))
	approveAll(t, s, id)
	c := call()
	for _, x := range []string{"a", "b", "c"} {
		if used, err := c.Allow(t.Context(), del(x)); err != nil || used != id {
			t.Fatalf("%s: %q, %v", x, used, err)
		}
		gone[del(x).URNs[0]] = true
	}
	// Going back to one that has gone is refused.
	if _, err := c.Allow(t.Context(), del("a")); code(err) != CodeUnavailable {
		t.Errorf("one that has gone: %v", err)
	}
}

// What is clear only beside the targets before it is described with them.
func TestLaterTargetInContext(t *testing.T) {
	t.Parallel()
	s, _ := testStore(DefaultLimits, nil)
	call := func() *Call {
		c := testCall(t, s, "/1")
		c.o.Describe = func(_ context.Context, ts []Target) ([]Target, error) {
			if len(ts) == 1 && strings.HasSuffix(ts[0].URN, ":*") {
				return nil, ErrUnclear
			}
			return ts, nil
		}
		return c
	}
	id, _ := call().Allow(t.Context(), del("1", "*"))
	approveAll(t, s, id)
	c := call()
	for _, x := range []string{"1", "*"} {
		if _, err := c.Allow(t.Context(), del(x)); err != nil {
			t.Fatalf("%s: %v", x, err)
		}
	}
}

// A handler confirms the targets it acts on now, one after the other or
// together, and never one that no check named.
func TestConfirmNamesItsTargets(t *testing.T) {
	t.Parallel()
	s, _ := testStore(DefaultLimits, nil)
	gone := map[string]bool{}
	var extra string // a disk that joined the target it is named after
	disks := func(urn string) []Target {
		out := []Target{{Action: "evs:volumes:delete", URN: urn + ":disk", Of: urn, Effect: EffectDeleted}}
		if urn == extra {
			out = append(out, Target{Action: "evs:volumes:delete", URN: urn + ":other", Of: urn, Effect: EffectDeleted})
		}
		return out
	}
	call := func() *Call {
		c := testCall(t, s, "/1")
		c.o.Dependents = func(_ context.Context, _ Request, x Target) ([]Target, error) { return disks(x.URN), nil }
		c.o.Describe = func(_ context.Context, ts []Target) ([]Target, error) {
			for _, x := range ts {
				if gone[x.URN] {
					return nil, ErrMissing
				}
			}
			return ts, nil
		}
		return c
	}
	batch := del("a", "b", "c")
	id, _ := call().Allow(t.Context(), batch)
	approveAll(t, s, id)
	c := call()
	if _, err := c.Allow(t.Context(), batch); err != nil {
		t.Fatal(err)
	}
	ctx := With(t.Context(), c)
	for _, urn := range batch.URNs {
		if err := Confirm(ctx, delAction, []string{urn}, disks(urn)); err != nil {
			t.Fatalf("%s: %v", urn, err)
		}
		gone[urn], gone[urn+":disk"] = true, true
	}
	if err := Confirm(ctx, delAction, batch.URNs[:1], nil); code(err) != CodeUnavailable {
		t.Errorf("one that has gone: %v", err)
	}

	clear(gone)
	for name, tt := range map[string]struct {
		on   []string
		deps []Target
		want string
	}{
		"all of them":                {batch.URNs, slices.Concat(disks(batch.URNs[0]), disks(batch.URNs[1])), ""},
		"none":                       {nil, nil, apierr.CodeInternal},
		"what goes with another one": {batch.URNs[:1], disks(batch.URNs[1]), apierr.CodeInternal},
		"one that no check named":    {del("9").URNs, nil, CodeNeeded},
	} {
		s, _ = testStore(DefaultLimits, nil)
		id, _ := call().Allow(t.Context(), batch)
		approveAll(t, s, id)
		c := call()
		if _, err := c.Allow(t.Context(), batch); err != nil {
			t.Fatal(err)
		}
		if err := Confirm(With(t.Context(), c), delAction, tt.on, tt.deps); code(err) != tt.want {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
	}
	// One that policy refused was shown as such: acting on it is new.
	s, _ = testStore(DefaultLimits, nil)
	refused := del("a")
	refused.Refused = true
	id, _ = call().Allow(t.Context(), refused, del("b"))
	approveAll(t, s, id)
	c = call()
	if _, err := c.Allow(t.Context(), refused, del("b")); err != nil {
		t.Fatal(err)
	}
	if err := Confirm(With(t.Context(), c), delAction, refused.URNs, nil); code(err) != CodeNeeded {
		t.Errorf("a target that policy refused: %v", err)
	}
	// Without an approval, a target that no check named meets the rules.
	c = testCall(t, s, "/2")
	if _, err := c.Allow(t.Context(), restart("1")); err != nil {
		t.Fatal(err)
	}
	if err := Confirm(With(t.Context(), c), delAction, one, nil); code(err) != CodeNeeded {
		t.Errorf("a target that was not checked: %v", err)
	}

	// A lister can say that nothing goes along, also to Confirm.
	c, _ = approved(t, s, del("1"))
	if err := Confirm(With(t.Context(), c), delAction, one, Nothing(Target{URN: one[0]})); err != nil {
		t.Errorf("nothing goes along: %v", err)
	}

	// What joined the second is shown with the others.
	s, _ = testStore(DefaultLimits, nil)
	id, _ = call().Allow(t.Context(), batch)
	approveAll(t, s, id)
	c = call()
	if _, err := c.Allow(t.Context(), batch); err != nil {
		t.Fatal(err)
	}
	extra = batch.URNs[1]
	if err := Confirm(With(t.Context(), c), delAction, []string{extra}, disks(extra)); code(err) != CodeNeeded {
		t.Fatalf("a disk that joined: %v", err)
	}
	for _, a := range s.List() {
		if a.State == Pending && len(a.Targets) != 7 {
			t.Errorf("shown: %v, want all three and four disks", urns(a.Targets))
		}
	}
}
