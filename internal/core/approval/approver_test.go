package approval

import (
	"errors"
	"strings"
	"testing"
)

// TestWhoApprovedMustStillCount: an approval is used only while the one who
// gave it could still give it.
func TestWhoApprovedMustStillCount(t *testing.T) {
	t.Parallel()
	key := func(names ...string) Approvers { return Approvers{Passkeys: true, Active: names} }
	one := Approver{How: HowPasskey, Passkey: "one", PasskeyLabel: "laptop"}
	for name, tt := range map[string]struct {
		from Approver
		who  Approvers
		used bool
	}{
		"the administrator":               {Administrator, Approvers{}, true},
		"the administrator, now passkeys": {Administrator, key("one"), false},
		"a passkey":                       {one, key("two", "one"), true},
		"a passkey that is gone":          {one, key("two"), false},
		"a passkey, and none is left":     {one, key(), false},
		"a passkey, now administrator":    {one, Approvers{Active: []string{"one"}}, false},
	} {
		s, _ := testStore(DefaultLimits, nil)
		a, _ := s.Ask(t.Context(), want("/one", "1"))
		if _, err := s.Decide(t.Context(), a.ID, a.Set, true, tt.from, Asker{}); err != nil {
			t.Fatal(err)
		}
		if got := s.mustGet(t, a.ID); got.Approver != tt.from {
			t.Errorf("%s: approved by %+v", name, got.Approver)
		}
		again := want("/one", "1")
		again.Who = tt.who
		next, out := s.Ask(t.Context(), again)
		if tt.used != (out == OutcomeUsed) || !tt.used && (out != OutcomeNew || next.ID == a.ID || s.mustGet(t, a.ID).State != Invalidated) {
			t.Errorf("%s: outcome %d", name, out)
		}
	}
}

// TestHighTierNeedsPasskey: the administrator cannot approve, and can deny.
func TestHighTierNeedsPasskey(t *testing.T) {
	t.Parallel()
	s, _ := testStore(DefaultLimits, nil)
	w := want("/one", "1")
	w.High = true
	a, _ := s.Ask(t.Context(), w)
	if _, err := s.Decide(t.Context(), a.ID, a.Set, true, Administrator, Asker{}); !errors.Is(err, ErrHighTier) {
		t.Errorf("approving: %v", err)
	}
	if got := s.mustGet(t, a.ID); got.State != Pending {
		t.Errorf("it is %s", got.State)
	}
	if _, err := s.Decide(t.Context(), a.ID, a.Set, false, Administrator, Asker{}); err != nil {
		t.Errorf("denying: %v", err)
	}
}

func TestRefusalNamesThePage(t *testing.T) {
	t.Parallel()
	how := Command{Service: "/usr/local/bin/weistack", Page: "http://q4m7t2xz5a.weistack-k3v7q2m5x4za6wbn.localhost:8782"}
	for _, err := range []error{errNeeded("ap-1", how), errWaiting("ap-1", how)} {
		if s := err.Error(); !strings.Contains(s, "at http://q4m7t2xz5a.weistack-k3v7q2m5x4za6wbn.localhost:8782/a/ap-1,") || strings.Contains(s, "sudo") {
			t.Error(s)
		}
	}
}

func TestPageIn(t *testing.T) {
	t.Parallel()
	const id = "ap-abcdefgh23456789"
	msg := errNeeded(id, Command{Page: "http://q4m7t2xz5a.weistack-k3v7q2m5x4za6wbn.localhost:8782"}).Error()
	if got := PageIn(msg, id); got != "http://q4m7t2xz5a.weistack-k3v7q2m5x4za6wbn.localhost:8782/a/"+id {
		t.Errorf("%q in %q", got, msg)
	}
	for _, bad := range []string{
		strings.ReplaceAll(msg, "localhost", "evil.example"), strings.Replace(msg, "/a/", "/b/", 1), strings.Replace(msg, "http:", "https:", 1),
		strings.Replace(msg, "localhost:8782", "localhost:8782@evil.example", 1),
		strings.Replace(msg, ".localhost:", ".localhost.evil.example:", 1), strings.Replace(msg, "weistack-k3v7", "evil-k3v7", 1),
		strings.Replace(msg, "weistack-k3v7", "evil.example/weistack-k3v7", 1),
		strings.Replace(msg, "q4m7t2xz5a.", "", 1), strings.Replace(msg, "q4m7t2xz5a.weistack-k3v7q2m5x4za6wbn.", "", 1), strings.Replace(msg, "q4m7t2xz5a.weistack-k3v7q2m5x4za6wbn", "evil", 1), strings.Replace(msg, "6wbn.", "6wbnx.", 1), errNeeded(id, Command{}).Error(), "",
	} {
		if got := PageIn(bad, id); got != "" {
			t.Errorf("%q in %q", got, bad)
		}
	}
	if got := PageIn(msg, "ap-22222222222222ab"); got != "" {
		t.Errorf("another approval's page: %q", got)
	}
}

// TestHighTierWithoutPasskeys: nothing waits that nobody could approve.
func TestHighTierWithoutPasskeys(t *testing.T) {
	t.Parallel()
	high, err := ParseRules([]byte(`{"version":1,"rules":[{"id":"databases","tier":"high","actions":["rds:instance:deleteInstance"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, passkeys := range []bool{false, true} {
		s, _ := testStore(DefaultLimits, nil)
		c := testCall(t, s, "/1")
		c.o.Rules, c.o.Who = high, func() Approvers { return Approvers{Passkeys: passkeys, Active: []string{"one"}} }
		_, err := c.Allow(t.Context(), del("1"))
		list := s.List()
		if passkeys && (len(list) != 1 || !list[0].High) {
			t.Errorf("with passkeys: %+v, %v", list, err)
		}
		if !passkeys && (len(list) != 0 || err == nil || !strings.Contains(err.Error(), ReasonHigh)) {
			t.Errorf("without passkeys: %+v, %v", list, err)
		}
	}
}
