package authority

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/passkey"
)

func testKey(id string) passkey.Key {
	return passkey.Key{ID: []byte(id), PublicKey: []byte("public key of " + id), Algorithm: -7, Counter: 1}
}

func mustInvite(t *testing.T, o Options) string {
	t.Helper()
	code, err := Invite(o, "alice", "")
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// mustEnroll adds a passkey, confirmed by the passkey by, if any.
func mustEnroll(t *testing.T, o Options, id, by string) Passkey {
	t.Helper()
	p, err := enroll(mustOpen(t, o), mustInvite(t, o), id, by)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func enroll(a *Authority, code, id, by string) (Passkey, error) {
	inv, err := a.Redeem(code, "")
	if err != nil {
		return Passkey{}, err
	}
	return a.Activate(inv.ID, []byte(by), testKey(id), "key "+id)
}

func recordOf(t *testing.T, o Options) *record {
	t.Helper()
	b, err := os.ReadFile(o.inside(recordName))
	if err != nil {
		t.Fatal(err)
	}
	r, err := parseRecord(b)
	if err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	return r
}

func mustState(t *testing.T, o Options) State {
	t.Helper()
	s, err := mustOpen(t, o).State()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func active(s State) (names string) {
	for _, p := range s.Passkeys {
		if p.Active() {
			names += string(p.ID) + " "
		}
	}
	return strings.TrimSpace(names)
}

// TestFirstPasskey is the change to passkey mode: the rules stay as they
// are, every approval ends, and nobody approves without a passkey again.
func TestFirstPasskey(t *testing.T) {
	o := options(t)
	epoch := mustApply(t, o, testRules)
	before := recordOf(t, o)
	if before.Format != formatRules {
		t.Fatalf("format %d before the first invitation", before.Format)
	}
	a := mustOpen(t, o)

	code := mustInvite(t, o)
	invited := recordOf(t, o)
	if invited.Format != formatPasskeys || invited.Mode != modeAdministrator || len(invited.UserHandle) != userHandleSize {
		t.Fatalf("invited: %+v", invited)
	}
	if _, now, err := a.Current(); err != nil || now != epoch {
		t.Fatalf("an invitation changed something: %s, %v", now, err)
	}
	if b, _ := os.ReadFile(o.inside(recordName)); bytes.Contains(b, []byte(code)) || bytes.Contains(b, []byte(strings.ReplaceAll(code, "-", ""))) {
		t.Fatal("the code is on disk")
	}

	p, err := enroll(a, strings.ToLower(strings.ReplaceAll(code, "-", " ")), "one", "")
	if err != nil {
		t.Fatal(err)
	}
	after := recordOf(t, o)
	if after.Mode != modePasskey || after.Epoch != before.Epoch+1 || after.RulesSHA256 != before.RulesSHA256 || len(after.Invitations) != 0 || p.Approver != "alice" {
		t.Fatalf("enrolled: %+v", after)
	}
	if b, err := os.ReadFile(o.inside(rulesName)); err != nil || string(b) != testRules {
		t.Fatal("the rules file changed")
	}
	var ops []string
	for _, e := range after.Journal {
		ops = append(ops, e.Op)
	}
	if want := []string{OpRulesChanged, OpPasskeyInvited, OpPasskeyEnrolled, OpModeChanged}; !slices.Equal(ops, want) {
		t.Fatalf("the journal has %v, want %v", ops, want)
	}
	rules, now, err := a.Current()
	if ids(rules) != "databases" || now == epoch || !errors.Is(err, ErrPasskeyMode) {
		t.Fatalf("Current: %s, %s, %v", ids(rules), now, err)
	}
	if s := mustState(t, o); !s.PasskeyMode || active(s) != "one" || !bytes.Equal(s.UserHandle, invited.UserHandle) {
		t.Fatalf("State: %+v", s)
	}
	if err := Revoke(o, p.Name()); err != nil {
		t.Fatal(err)
	}
	if s, err := a.State(); err != nil || !s.PasskeyMode || active(s) != "" || ids(s.Rules) != "databases" {
		t.Fatalf("without a passkey: %+v, %v", s, err)
	}
	if _, err := Invite(o, "alice", ""); !errors.Is(err, ErrNoPasskey) {
		t.Fatalf("Invite without a passkey: %v", err)
	}
}

// Without rules there is nothing to approve, so passkey mode is no
// problem: a problem without rules makes a server refuse every call.
func TestPasskeyModeWithoutRules(t *testing.T) {
	o := options(t)
	mustEnroll(t, o, "one", "")
	if rules, _, err := mustOpen(t, o).Current(); rules != nil || err != nil {
		t.Fatalf("%v, %v", rules, err)
	}
}

// TestPasskeyCrashMatrix stops the change to passkey mode after each
// write: administrator mode before the witness, never after it.
func TestPasskeyCrashMatrix(t *testing.T) {
	steps := []string{stepPasskeyWitness, stepPasskeyRecord}
	for i, step := range steps {
		t.Run(step, func(t *testing.T) {
			o := options(t)
			mustApply(t, o, testRules)
			a := mustOpen(t, o)
			inv, err := a.Redeem(mustInvite(t, o), "")
			if err != nil {
				t.Fatal(err)
			}
			if s := mustState(t, o); s.PasskeyMode {
				t.Fatal("passkey mode before a passkey")
			}
			got := until(t, i, func() error { return second(a.Activate(inv.ID, nil, testKey("one"), "one")) })
			if !slices.Equal(got, steps[:i+1]) {
				t.Fatalf("the steps are %q", got)
			}
			s := mustState(t, o)
			if !s.PasskeyMode || ids(s.Rules) != "databases" || active(s) != []string{"", "one"}[i] {
				t.Fatalf("after the stop: %+v", s)
			}
			if i == 0 {
				if _, err := Invite(o, "alice", ""); !errors.Is(err, ErrNoPasskey) {
					t.Fatalf("Invite: %v", err)
				}
				if _, err := a.Activate(inv.ID, nil, testKey("one"), "one"); !errors.Is(err, ErrInvitation) {
					t.Fatalf("the old invitation: %v", err)
				}
			}
			code, err := Recover(o, "alice", "")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := enroll(a, code, "two", ""); err != nil {
				t.Fatal(err)
			}
			if s := mustState(t, o); active(s) != "two" || ids(s.Rules) != "databases" {
				t.Fatalf("recovered: %+v", s)
			}
		})
	}
}

// TestNoWayBack: whatever is done to a machine that had a passkey, it is
// refused or stays in passkey mode.
func TestNoWayBack(t *testing.T) {
	const missing, damaged = "the approvals record is missing", "the approvals record is damaged"
	for name, c := range map[string]struct {
		change func(t *testing.T, o Options, old []byte)
		refuse string
	}{
		"the record of before": {func(t *testing.T, o Options, old []byte) { mustWrite(t, o.inside(recordName), string(old), fileMode) }, ""},
		"administrator by hand": {func(t *testing.T, o Options, _ []byte) {
			mustWrite(t, o.inside(recordName), recordJSON(true, hashOf([]byte(testRules))), fileMode)
		}, ""},
		"no second witness": {func(t *testing.T, o Options, _ []byte) { remove(t, o.path(PasskeyWitnessName)) }, ""},
		"no record":         {func(t *testing.T, o Options, _ []byte) { remove(t, o.inside(recordName)) }, missing},
		"only the second witness": {func(t *testing.T, o Options, _ []byte) {
			remove(t, o.path(DirName))
			remove(t, o.path(WitnessName))
		}, missing},
		"a damaged record": {func(t *testing.T, o Options, _ []byte) { mustWrite(t, o.inside(recordName), "{", fileMode) }, damaged},
		"a damaged record, no second witness": {func(t *testing.T, o Options, _ []byte) {
			edit(t, o.inside(recordName), `"epoch"`, `"extra":1,"epoch"`)
			remove(t, o.path(PasskeyWitnessName))
		}, damaged},
	} {
		t.Run(name, func(t *testing.T) {
			o := options(t)
			mustApply(t, o, testRules)
			old, err := os.ReadFile(o.inside(recordName))
			if err != nil {
				t.Fatal(err)
			}
			mustEnroll(t, o, "one", "")
			c.change(t, o, old)
			lost := strings.Contains(name, "before") || strings.Contains(name, "by hand")

			var log bytes.Buffer
			o.Log = slog.New(slog.NewTextHandler(&log, nil))
			a, err := Open(o)
			if c.refuse != "" {
				var re *RefusedError
				if !errors.As(err, &re) || re.Why != c.refuse {
					t.Fatalf("a start: %v, want %s", err, c.refuse)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				s, err := a.State()
				if err != nil || !s.PasskeyMode || ids(s.Rules) != "databases" || (active(s) == "") != lost {
					t.Fatalf("a start: %+v, %v", s, err)
				}
				if strings.Contains(log.String(), "approvals recover") != lost {
					t.Fatalf("the log says %s", &log)
				}
				if _, f := look(o, false); !f.passkey.exists {
					t.Fatal("the start did not write the second witness again")
				}
				mustApply(t, o, otherRules)
				if r := recordOf(t, o); r.Mode != modePasskey {
					t.Fatal("Apply left administrator mode")
				}
			}
			if _, err := Reset(o); err != nil {
				t.Fatal(err)
			}
			s := mustState(t, o)
			if r := recordOf(t, o); !s.PasskeyMode || r.Mode != modePasskey || active(s) != "" || s.Rules != nil {
				t.Fatalf("after Reset: %+v", s)
			}
			if _, f := look(o, false); !f.passkey.exists {
				t.Fatal("Reset left no second witness")
			}
			if _, err := Recover(o, "alice", ""); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// The function that writes the record keeps the promise by itself.
func TestWritingAdministratorModeIsRefused(t *testing.T) {
	admin := &record{base: base{Format: formatRules, Mode: modeAdministrator, Epoch: 9}}
	o := options(t)
	mustEnroll(t, o, "one", "")
	before := tree(t, o.TLSDir)
	if err := writeRecord(o, admin); !errors.Is(err, errNoWayBack) {
		t.Fatalf("with both: %v", err)
	}
	if after := tree(t, o.TLSDir); !maps.Equal(before, after) {
		t.Fatal("something changed")
	}
	remove(t, o.path(PasskeyWitnessName))
	if err := writeRecord(o, admin); !errors.Is(err, errNoWayBack) {
		t.Fatalf("with the record: %v", err)
	}
	mustWrite(t, o.path(PasskeyWitnessName), "", fileMode)
	remove(t, o.path(DirName))
	if _, err := create(o, admin); !errors.Is(err, errNoWayBack) {
		t.Fatalf("with the witness: %v", err)
	}
}

// An invitation alone is not passkey mode: Reset goes back to the start.
func TestResetOfAnInvitedMachine(t *testing.T) {
	o := options(t)
	mustApply(t, o, testRules)
	code := mustInvite(t, o)
	if _, err := Reset(o); err != nil {
		t.Fatal(err)
	}
	if r := recordOf(t, o); r.Format != formatRules || r.Mode != modeAdministrator {
		t.Fatalf("%+v", r)
	}
	if _, err := mustOpen(t, o).Redeem(code, ""); !errors.Is(err, ErrInvitation) {
		t.Fatalf("the code still works: %v", err)
	}
}

func TestInvitation(t *testing.T) {
	now := time.Date(2027, 1, 4, 9, 0, 0, 0, time.UTC)
	o := options(t)
	o.Now = func() time.Time { return now }
	a := mustOpen(t, o)
	if _, err := a.Redeem("x", ""); !errors.Is(err, ErrInvitation) {
		t.Fatalf("on a new machine: %v", err)
	}
	if left := tree(t, o.TLSDir); len(left) > 1 {
		t.Fatalf("a code made files: %v", left)
	}
	mustApply(t, o, testRules)
	wrong := "AAAA-AAAA-AAAA-AAAA"

	code := mustInvite(t, o)
	for i := range 50 {
		if _, err := a.Redeem(wrong, ""); !errors.Is(err, ErrCode) {
			t.Fatalf("wrong code %d: %v", i, err)
		}
	}
	if _, err := a.Redeem(code, ""); err != nil {
		t.Fatalf("wrong codes ended the right one: %v", err)
	}

	first := mustInvite(t, o)
	code = mustInvite(t, o)
	if _, err := a.Redeem(first, ""); !errors.Is(err, ErrCode) {
		t.Fatalf("a replaced code: %v", err)
	}
	inv, err := a.Redeem(code, "")
	if err != nil {
		t.Fatal(err)
	}
	for name, by := range map[string]time.Duration{"over": InvitationLife, "clock set back": -time.Minute} {
		start := now
		now = now.Add(by)
		if _, err := a.Redeem(code, ""); !errors.Is(err, ErrInvitation) {
			t.Errorf("%s: Redeem: %v", name, err)
		}
		if _, err := a.Activate(inv.ID, nil, testKey("one"), "one"); !errors.Is(err, ErrInvitation) {
			t.Errorf("%s: Activate: %v", name, err)
		}
		now = start
	}
	if _, err := a.Activate(inv.ID, nil, testKey("one"), "one"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Activate(inv.ID, []byte("one"), testKey("two"), "two"); !errors.Is(err, ErrInvitation) {
		t.Errorf("used twice: %v", err)
	}
	for _, bad := range []string{"", " alice", "a\nb", "a\x1b[2J", "a\u202eb", strings.Repeat("a", maxApprover+1), "\xff"} {
		if _, err := Invite(o, bad, ""); err == nil {
			t.Errorf("invited %q", bad)
		}
		if _, err := Recover(o, bad, ""); err == nil {
			t.Errorf("recovered for %q", bad)
		}
	}
}

func TestSecondPasskey(t *testing.T) {
	o := options(t)
	mustApply(t, o, testRules)
	mustEnroll(t, o, "one", "")
	epoch := mustState(t, o).Epoch
	a := mustOpen(t, o)
	code := mustInvite(t, o)
	for _, by := range []string{"", "two", "unknown"} {
		if _, err := enroll(a, code, "two", by); !errors.Is(err, ErrNotVouched) {
			t.Fatalf("confirmed by %q: %v", by, err)
		}
	}
	if _, err := enroll(a, code, "one", "one"); err == nil {
		t.Fatal("the same passkey twice")
	}
	if _, err := enroll(a, code, "two", "one"); err != nil {
		t.Fatal(err)
	}
	if s := mustState(t, o); active(s) != "one two" || s.Epoch != epoch {
		t.Fatalf("%+v", s)
	}
	if err := a.Suspend([]byte("one"), "counter"); err != nil {
		t.Fatal(err)
	}
	if _, err := enroll(a, mustInvite(t, o), "three", "one"); !errors.Is(err, ErrNotVouched) {
		t.Fatalf("confirmed by a suspended one: %v", err)
	}
	for i := len(recordOf(t, o).Passkeys); i < maxPasskeys; i++ {
		mustEnroll(t, o, strings.Repeat("x", i+1), "two")
	}
	if _, err := Invite(o, "alice", ""); !errors.Is(err, errTooMany) {
		t.Fatalf("one too many: %v", err)
	}
}

func TestUsed(t *testing.T) {
	o := options(t)
	mustEnroll(t, o, "one", "")
	a := mustOpen(t, o)
	with := func(n uint32) passkey.Key { k := testKey("one"); k.Counter = n; return k }
	if err := a.Used(with(1)); !errors.Is(err, ErrPasskeyUsed) {
		t.Fatalf("the same counter: %v", err)
	}
	var good atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := a.Used(with(2)); err == nil {
				good.Add(1)
			} else if !errors.Is(err, ErrPasskeyUsed) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if good.Load() != 1 {
		t.Fatalf("one counter was stored %d times", good.Load())
	}
	other := with(9)
	other.PublicKey = []byte("another")
	if err := a.Used(other); !errors.Is(err, ErrUnknownPasskey) {
		t.Fatalf("another key: %v", err)
	}
	if err := a.Suspend([]byte("one"), "counter"); err != nil {
		t.Fatal(err)
	}
	if err := a.Used(with(9)); !errors.Is(err, ErrUnknownPasskey) {
		t.Fatalf("suspended: %v", err)
	}
	if s, _ := a.State(); active(s) != "" || len(s.Passkeys) != 1 {
		t.Fatalf("%+v", s)
	}

	zero := options(t)
	b := mustOpen(t, zero)
	inv, err := b.Redeem(mustInvite(t, zero), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Activate(inv.ID, nil, with(0), "one"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := b.Used(with(0)); err != nil {
			t.Fatalf("a device that does not count: %v", err)
		}
	}
}

// TestLastPasskeyEndsInvitations: with none left to confirm a new one, only
// Recover goes on, and not a code from before.
func TestLastPasskeyEndsInvitations(t *testing.T) {
	t.Parallel()
	o := Options{TLSDir: t.TempDir()}
	one := mustEnroll(t, o, "one", "")
	two := mustEnroll(t, o, "two", "one")
	mustInvite(t, o)
	if err := Revoke(o, one.Name()); err != nil {
		t.Fatal(err)
	}
	if n := len(recordOf(t, o).Invitations); n != 1 {
		t.Fatalf("%d invitations with a passkey left, want 1", n)
	}
	a, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Suspend(two.ID, "copied"); err != nil {
		t.Fatal(err)
	}
	if n := len(recordOf(t, o).Invitations); n != 0 {
		t.Errorf("%d invitations after the last was suspended", n)
	}

	o = Options{TLSDir: t.TempDir()}
	one = mustEnroll(t, o, "one", "")
	mustInvite(t, o)
	if err := Revoke(o, one.Name()); err != nil {
		t.Fatal(err)
	}
	if n := len(recordOf(t, o).Invitations); n != 0 {
		t.Errorf("%d invitations after the last was revoked", n)
	}
}

func TestRecover(t *testing.T) {
	now := time.Date(2027, 1, 4, 9, 0, 0, 0, time.UTC)
	o := options(t)
	o.Now = func() time.Time { return now }
	if _, err := Recover(o, "alice", ""); !errors.Is(err, ErrNotPasskeyMode) {
		t.Fatalf("on a new machine: %v", err)
	}
	mustApply(t, o, testRules)
	if _, err := Recover(o, "alice", ""); !errors.Is(err, ErrNotPasskeyMode) {
		t.Fatalf("in administrator mode: %v", err)
	}
	if err := Revoke(o, "x"); !errors.Is(err, ErrUnknownPasskey) {
		t.Fatalf("Revoke: %v", err)
	}
	mustEnroll(t, o, "one", "")
	mustEnroll(t, o, "two", "one")
	seen := map[string]bool{mustState(t, o).Epoch: true}
	for range 2 {
		if _, err := Recover(o, "bob", ""); err != nil {
			t.Fatal(err)
		}
		s := mustState(t, o)
		if !s.PasskeyMode || len(s.Passkeys) != 0 || ids(s.Rules) != "databases" || seen[s.Epoch] || recordOf(t, o).Epoch < now.Unix() {
			t.Fatalf("%+v", s)
		}
		seen[s.Epoch] = true
	}
}

// Every other change keeps the passkeys.
func TestPasskeysAreKept(t *testing.T) {
	o := options(t)
	mustApply(t, o, testRules)
	mustEnroll(t, o, "one", "")
	want := recordOf(t, o)
	mustInvite(t, o)
	mustApply(t, o, otherRules)
	if err := mustOpen(t, o).Drain(func(Entry) error { return nil }); err != nil {
		t.Fatal(err)
	}
	got := recordOf(t, o)
	a, _ := json.Marshal(want.Passkeys)
	b, _ := json.Marshal(got.Passkeys)
	if !bytes.Equal(a, b) || !bytes.Equal(got.UserHandle, want.UserHandle) || len(got.Invitations) != 1 || len(got.Journal) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestDamagedPasskeys(t *testing.T) {
	o := options(t)
	mustEnroll(t, o, "one", "")
	mustEnroll(t, o, "two", "one")
	mustInvite(t, o)
	b, err := os.ReadFile(o.inside(recordName))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string][2]string{
		"administrator":     {`"passkey","epoch"`, `"administrator","epoch"`},
		"no user handle":    {`"user_handle":"`, `"user_handle":"","x":"`},
		"handle is null":    {`"user_handle":"` + between(string(b), `"user_handle":"`, `"`) + `"`, `"user_handle":null`},
		"handle too short":  {between(string(b), `"user_handle":"`, `"`), "AAAA"},
		"unknown status":    {`"status":"active"`, `"status":"on"`},
		"another case":      {`"status":"active"`, `"Status":"active"`},
		"a field more":      {`"status":"active"`, `"status":"active","x":1`},
		"a field twice":     {`"status":"active"`, `"status":"active","status":"active"`},
		"no public key":     {between(string(b), `"public_key":"`, `"`), ""},
		"label":             {`"label":"key one"`, `"label":"a\nb"`},
		"two the same":      {`"id":"dHdv"`, `"id":"b25l"`},
		"code":              {`"code_sha256":"`, `"code_sha256":"0`},
		"counter too large": {`"counter":1`, `"counter":4294967296`},
	} {
		s := strings.Replace(string(b), c[0], c[1], 1)
		if s == string(b) {
			t.Fatalf("%s: nothing changed in %s", name, b)
		}
		if _, err := parseRecord([]byte(s)); !errors.Is(err, errDamaged) {
			t.Errorf("%s: %v", name, err)
		}
	}
	r := recordOf(t, o)
	r.Format = formatRules
	r.Mode = modeAdministrator
	if _, err := r.marshal(); err == nil {
		t.Error("format 1 would drop the passkeys")
	}
}

func between(s, from, to string) string {
	_, s, _ = strings.Cut(s, from)
	s, _, _ = strings.Cut(s, to)
	return s
}

// TestPasskeyFixtures: what the version before passkeys wrote goes on to
// passkeys, with the same rules.
func TestPasskeyFixtures(t *testing.T) {
	for _, name := range []string{"rules", "no-rules", "journal"} {
		t.Run(name, func(t *testing.T) {
			o := options(t)
			if err := os.CopyFS(o.TLSDir, os.DirFS(filepath.Join(fixtureRoot, name))); err != nil {
				t.Fatal(err)
			}
			if err := filepath.WalkDir(o.TLSDir, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				return os.Chmod(p, map[bool]fs.FileMode{true: dirMode, false: fileMode}[d.IsDir()])
			}); err != nil {
				t.Fatal(err)
			}
			old, _ := os.ReadFile(o.inside(rulesName))
			before := mustState(t, o)
			mustEnroll(t, o, "one", "")
			s := mustState(t, o)
			now, _ := os.ReadFile(o.inside(rulesName))
			if !s.PasskeyMode || active(s) != "one" || ids(s.Rules) != ids(before.Rules) || !bytes.Equal(old, now) || s.Epoch == before.Epoch {
				t.Fatalf("%+v", s)
			}
		})
	}
}

// A running server sees the second witness come, although nothing else
// changed.
func TestSecondWitnessWhileRunning(t *testing.T) {
	o := options(t)
	mustApply(t, o, testRules)
	time.Sleep(fileClockTick + 50*time.Millisecond) // see TestCurrentReadsOnlyWhatChanged
	a := mustOpen(t, o)
	if s, err := a.State(); err != nil || s.PasskeyMode {
		t.Fatalf("before: %+v, %v", s, err)
	}
	mustWrite(t, o.path(PasskeyWitnessName), witness, fileMode)
	if s, err := a.State(); err != nil || !s.PasskeyMode || ids(s.Rules) != "databases" {
		t.Fatalf("after: %+v, %v", s, err)
	}
}

// TestSite: the page's name stays while its passkeys do, and Recover makes
// a new one.
func TestSite(t *testing.T) {
	t.Parallel()
	o := Options{TLSDir: t.TempDir()}
	site := func() string {
		t.Helper()
		a, err := Open(o)
		if err != nil {
			t.Fatal(err)
		}
		s, err := a.State()
		if err != nil {
			t.Fatal(err)
		}
		return s.Site()
	}
	invite := func(f func(Options, string, string) (string, error)) string {
		t.Helper()
		if _, err := f(o, "victor", ""); err != nil {
			t.Fatal(err)
		}
		return site()
	}
	if s := site(); s != "localhost" {
		t.Errorf("before anything: %s", s)
	}
	first := invite(Invite)
	if !regexp.MustCompile(`^weistack-[a-z2-7]{16}\.localhost$`).MatchString(first) {
		t.Errorf("the name is %s", first)
	}
	if s := invite(Invite); s != first {
		t.Errorf("another invitation changed %s to %s", first, s)
	}
	if err := amend(o, existing, func(r *record) (bool, error) { *r = *r.inPasskeyMode(); return true, nil }); err != nil {
		t.Fatal(err)
	}
	if s := invite(Recover); s == first || s == "localhost" {
		t.Errorf("after recover: %s", s)
	}
	o.TLSDir = t.TempDir()
	if invite(Invite) == first {
		t.Error("two machines have the same name")
	}
}

// TestCodeIsForOnePage: a code that somebody typed while the server was down
// went to another program, and counts no more on the page of the next start.
func TestCodeIsForOnePage(t *testing.T) {
	t.Parallel()
	o := Options{TLSDir: t.TempDir()}
	code, err := Invite(o, "victor", "first")
	if err != nil {
		t.Fatal(err)
	}
	a, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	for _, page := range []string{"second", "", "firs"} {
		if _, err := a.Redeem(code, page); !errors.Is(err, ErrCode) {
			t.Errorf("at %q: %v", page, err)
		}
	}
	if _, err := a.Redeem(code, "first"); err != nil {
		t.Error(err)
	}
}

func TestNamesAreDifferent(t *testing.T) {
	t.Parallel()
	o := Options{TLSDir: t.TempDir()}
	a := mustOpen(t, o)
	add := func(id, by, label string) error {
		inv, err := a.Redeem(mustInvite(t, o), "")
		if err != nil {
			t.Fatal(err)
		}
		k := testKey(id)
		k.Model, k.Attachment = "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4", passkey.AttachedOther
		_, err = a.Activate(inv.ID, []byte(by), k, label)
		return err
	}
	if err := add("one", "", "Phone"); err != nil {
		t.Fatal(err)
	}
	if err := add("two", "one", "pHONE"); !errors.Is(err, ErrLabelTaken) {
		t.Errorf("a name that is taken: %v", err)
	}
	if err := add("two", "one", "Phone 2"); err != nil {
		t.Errorf("another name: %v", err)
	}
	k := recordOf(t, o).Passkeys[1].Key()
	if k.Model == "" || k.Attachment != passkey.AttachedOther {
		t.Errorf("stored: %+v", k)
	}
	k.Counter++
	k.Attachment = passkey.AttachedHere
	if err := a.Used(k); err != nil || recordOf(t, o).Passkeys[1].Attachment != passkey.AttachedHere {
		t.Errorf("after use: %v", err)
	}
	for _, bad := range []Passkey{{Model: "x"}, {Attachment: "phone"}} {
		r := recordOf(t, o)
		r.Passkeys[0].Model, r.Passkeys[0].Attachment = bad.Model, bad.Attachment
		if r.passkeysFit() {
			t.Errorf("a record with %+v is taken", bad)
		}
	}
}

// TestFullDiskChangesNothing: when a passkey change cannot be written, it
// reports that, and what was in force before stays in force.
func TestFullDiskChangesNothing(t *testing.T) {
	full := errors.New("no space left on device")
	for name, change := range map[string]func(o Options, a *Authority, inv Invitation) error{
		"invite":  func(o Options, _ *Authority, _ Invitation) error { return second(Invite(o, "alice", "")) },
		"recover": func(o Options, _ *Authority, _ Invitation) error { return second(Recover(o, "alice", "")) },
		"revoke":  func(o Options, _ *Authority, _ Invitation) error { return Revoke(o, Passkey{ID: []byte("one")}.Name()) },
		"suspend": func(_ Options, a *Authority, _ Invitation) error { return a.Suspend([]byte("one"), "counter") },
		"used": func(_ Options, a *Authority, _ Invitation) error {
			k := testKey("one")
			k.Counter = 9
			return a.Used(k)
		},
		"activate": func(_ Options, a *Authority, inv Invitation) error {
			return second(a.Activate(inv.ID, []byte("one"), testKey("two"), "two"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			o := options(t)
			mustApply(t, o, testRules)
			mustEnroll(t, o, "one", "")
			a := mustOpen(t, o)
			inv, err := a.Redeem(mustInvite(t, o), "")
			if err != nil {
				t.Fatal(err)
			}
			before, files := mustState(t, o), tree(t, o.TLSDir)
			old := write
			defer func() { write = old }()
			write = func(f *os.File, b []byte) (int, error) {
				n, _ := f.Write(b[:len(b)/2])
				return n, full
			}
			if err := change(o, a, inv); !errors.Is(err, full) {
				t.Fatalf("it reports %v", err)
			}
			write = old
			if now := tree(t, o.TLSDir); !maps.Equal(files, now) {
				t.Errorf("files changed: %v, before %v", now, files)
			}
			now, err := a.State()
			if err != nil || !now.PasskeyMode || now.Epoch != before.Epoch || active(now) != "one" || now.Passkeys[0].Counter != 1 {
				t.Errorf("in force: %+v, %v", now, err)
			}
			if err := change(o, a, inv); err != nil {
				t.Errorf("again, with room: %v", err)
			}
		})
	}
}
