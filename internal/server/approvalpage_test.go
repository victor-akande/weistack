package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authority"
	"github.com/victor-akande/weistack/internal/passkey"
	"github.com/victor-akande/weistack/internal/testutil/softkey"
)

// site is the passkeys' relying party, host the page's host, and origin its
// address.
func (e *pageEnv) site() string {
	if e.auth == nil {
		return "localhost"
	}
	state, _ := e.auth.State()
	return state.Site()
}

func (e *pageEnv) host() string {
	if e.site() == "localhost" {
		return "localhost:8782"
	}
	return e.srv.page.name + "." + e.site() + ":8782"
}

func (e *pageEnv) origin() string { return "http://" + e.host() }

// others are origins where a browser may sign for the same relying party, or
// could be told to: the page of an earlier start, and other names and ports.
func (e *pageEnv) others() []string {
	return []string{
		"http://aaaaaaaaaa." + e.site() + ":8782", "http://" + e.site() + ":8782", "http://x." + e.host(), "https://" + e.host(),
		"http://localhost:8782", "http://localhost:3000", strings.TrimSuffix(e.origin(), "2") + "3",
	}
}

// pageEnv is a server in passkey mode, with one passkey, and its page.
type pageEnv struct {
	*hookEnv
	o    authority.Options
	auth *authority.Authority
	page http.Handler
	dev  *softkey.Device
	name string // of the passkey
}

func newPageEnv(t *testing.T, tier string) *pageEnv {
	t.Helper()
	e := newAdminEnv(t, tier)
	e.dev, e.name = e.enroll(t, "laptop", nil)
	return e
}

// newAdminEnv has a page and no passkey: the administrator approves.
func newAdminEnv(t *testing.T, tier string) *pageEnv {
	t.Helper()
	e := &pageEnv{o: authority.Options{TLSDir: filepath.Join(t.TempDir(), "tls")}}
	e.o.Now = func() time.Time { // the server's clock, once there is one
		if e.hookEnv == nil {
			return enforceNow
		}
		return enforceNow.Add(time.Duration(e.clock.Load()) * time.Second)
	}
	if err := os.MkdirAll(e.o.TLSDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := authority.Apply(e.o, []byte(`{"version":1,"rules":[{"id":"databases","tier":"`+tier+`","actions":["rds:*"]}]}`)); err != nil {
		t.Fatal(err)
	}
	var err error
	if e.auth, err = authority.Open(e.o); err != nil {
		t.Fatal(err)
	}
	e.hookEnv = newHookEnv(t, `{"id":"databases","actions":["rds:*"]}`, func(o *Options) { o.Approvals = e.auth })
	e.page = e.srv.OpenApprovalPage(8782, testProof)
	return e
}

func (e *pageEnv) enroll(t *testing.T, label string, by []byte) (*softkey.Device, string) {
	t.Helper()
	code, err := authority.Invite(e.o, "victor", e.srv.page.name)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := e.auth.Redeem(code, e.srv.page.name)
	if err != nil {
		t.Fatal(err)
	}
	dev, challenge := softkey.New(softkey.ES256, 0), bytes.Repeat([]byte("c"), 32)
	reg, err := passkey.ParseRegistration(dev.Create(e.site(), e.origin(), challenge).Body())
	if err != nil {
		t.Fatal(err)
	}
	key, err := reg.Verify(e.site(), e.origin(), challenge, func([]byte) bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	p, err := e.auth.Activate(inv.ID, by, key, label)
	if err != nil {
		t.Fatal(err)
	}
	return dev, p.Name()
}

func (e *pageEnv) send(method, path, body string, change ...func(*http.Request)) (int, http.Header, string) {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host, r.RemoteAddr = e.host(), "127.0.0.1:5000"
	if method == http.MethodPost {
		r.Header.Set("Origin", e.origin())
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	for _, c := range change {
		c(r)
	}
	w := httptest.NewRecorder()
	e.page.ServeHTTP(w, r)
	return w.Code, w.Header(), w.Body.String()
}

var shownRE = regexp.MustCompile(`data-shown="([0-9a-f]{64})"`)

// shown opens the page of id, as a browser does, and returns its hash.
func (e *pageEnv) shown(t *testing.T, id string) string {
	t.Helper()
	code, _, body := e.send(http.MethodGet, "/a/"+id, "")
	m := shownRE.FindStringSubmatch(body)
	if code != http.StatusOK || m == nil {
		t.Fatalf("the page: %d %s", code, body)
	}
	return m[1]
}

func question(approve bool, shown, typed string) string {
	b, _ := json.Marshal(map[string]any{"approve": approve, "shown": shown, "typed": typed})
	return string(b)
}

// challenge asks what to sign.
func (e *pageEnv) challenge(t *testing.T, id string, approve bool, typed string) []byte {
	t.Helper()
	code, _, body := e.send(http.MethodPost, "/a/"+id+"/challenge", question(approve, e.shown(t, id), typed))
	var out struct {
		Challenge string   `json:"challenge"`
		RPID      string   `json:"rp_id"`
		Keys      []string `json:"keys"`
	}
	_ = json.Unmarshal([]byte(body), &out)
	c, err := base64.RawURLEncoding.DecodeString(out.Challenge)
	if code != http.StatusOK || err != nil || len(c) != 32 || out.RPID != e.site() || len(out.Keys) == 0 {
		t.Fatalf("the challenge: %d %s", code, body)
	}
	return c
}

func (e *pageEnv) sign(t *testing.T, id string, a *softkey.Answer) (int, string) {
	t.Helper()
	code, _, body := e.send(http.MethodPost, "/a/"+id+"/answer", string(a.Body()))
	return code, body
}

// decide is the whole of a person's answer.
func (e *pageEnv) decide(t *testing.T, id string, approve bool, typed string) (int, string) {
	t.Helper()
	return e.sign(t, id, e.dev.Get(e.site(), e.origin(), e.challenge(t, id, approve, typed)))
}

func (e *pageEnv) want(t *testing.T, id string, want approval.State) {
	t.Helper()
	if got := e.state(t, id); got != want {
		t.Fatalf("the approval is %s, want %s", got, want)
	}
}

func TestPasskeyApprovesOneCall(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "standard")
	code, msg := e.del(alice, "db1")
	if code != http.StatusForbidden || !strings.Contains(msg, "passkey at "+e.origin()+"/a/ap-") {
		t.Fatalf("held: %d %s", code, msg)
	}
	id := e.srv.approvals.List()[0].ID
	if code, body := e.decide(t, id, true, ""); code != http.StatusOK {
		t.Fatalf("approving: %d %s", code, body)
	}
	e.want(t, id, approval.Approved)
	if code, body := e.del(alice, "db1"); code != http.StatusAccepted || e.db.count() != 1 {
		t.Fatalf("the approved call: %d %s", code, body)
	}
	e.want(t, id, approval.Used)
	if _, _, body := e.send(http.MethodGet, "/a/"+id, ""); strings.Contains(body, `id="approve"`) {
		t.Error("the page of a used approval still has its buttons")
	}
	for _, op := range []string{approval.EventApproved, approval.EventUsed} {
		got := e.sink.named(op)
		if len(got) != 1 || got[0].Approval.How != "passkey" || got[0].Approval.Passkey != e.name || got[0].Approval.PasskeyLabel != "laptop" || got[0].Approval.PasskeyUser != "victor" {
			t.Errorf("%s: %+v", op, got)
		}
	}
	if s, err := e.auth.State(); err != nil || s.Passkeys[0].LastUsed.IsZero() {
		t.Errorf("the use is not stored: %+v, %v", s, err)
	}

	id = e.ask2(t, "db2")
	if code, body := e.decide(t, id, false, ""); code != http.StatusOK {
		t.Fatalf("denying: %d %s", code, body)
	}
	e.want(t, id, approval.Denied)
	if code, body := e.del(alice, "db2"); code != http.StatusForbidden || !strings.Contains(body, approval.CodeDenied) || e.db.count() != 1 {
		t.Fatalf("the denied call: %d %s", code, body)
	}
}

// ask2 is ask where the message names the page.
func (e *pageEnv) ask2(t *testing.T, db string) string {
	t.Helper()
	return waitsAs(t, func() (int, string) { return e.del(alice, db) })
}

// TestPageAnswerIsForOneThing: a signature decides what was asked and
// nothing else, once.
func TestPageAnswerIsForOneThing(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		do     func(t *testing.T, e *pageEnv, id string) (int, string)
		status int
		says   string
	}{
		"for another approval": {func(t *testing.T, e *pageEnv, id string) (int, string) {
			return e.sign(t, id, e.dev.Get(e.site(), e.origin(), e.challenge(t, e.ask2(t, "db2"), true, "")))
		}, http.StatusGone, "Try again"},
		"a challenge that nobody gave": {func(t *testing.T, e *pageEnv, id string) (int, string) {
			return e.sign(t, id, e.dev.Get(e.site(), e.origin(), make([]byte, 32)))
		}, http.StatusGone, "Try again"},
		"too late": {func(t *testing.T, e *pageEnv, id string) (int, string) {
			c := e.challenge(t, id, true, "")
			e.clock.Add(121)
			return e.sign(t, id, e.dev.Get(e.site(), e.origin(), c))
		}, http.StatusGone, "2 minutes"},
		"a second use after a failure": {func(t *testing.T, e *pageEnv, id string) (int, string) {
			c := e.challenge(t, id, true, "")
			if code, _ := e.sign(t, id, softkey.New(softkey.ES256, 0).Get(e.site(), e.origin(), c)); code != http.StatusForbidden {
				t.Errorf("a stranger's passkey: %d", code)
			}
			return e.sign(t, id, e.dev.Get(e.site(), e.origin(), c))
		}, http.StatusGone, "Try again"},
		"another passkey": {func(t *testing.T, e *pageEnv, id string) (int, string) {
			return e.sign(t, id, softkey.New(softkey.ES256, 0).Get(e.site(), e.origin(), e.challenge(t, id, true, "")))
		}, http.StatusForbidden, "not accepted"},
		"a wrong signature": {func(t *testing.T, e *pageEnv, id string) (int, string) {
			other := softkey.New(softkey.ES256, 0)
			other.ID = e.dev.ID
			defer func() {
				if s, err := e.auth.State(); err != nil || !s.Passkeys[0].Active() {
					t.Errorf("anyone could suspend a passkey: %+v, %v", s, err)
				}
			}()
			return e.sign(t, id, other.Get(e.site(), e.origin(), e.challenge(t, id, true, "")))
		}, http.StatusForbidden, "not accepted"},
		"used elsewhere at the same time": {func(t *testing.T, e *pageEnv, id string) (int, string) {
			c := e.challenge(t, id, true, "")
			e.srv.approvalSource = usedElsewhere{e.auth}
			return e.sign(t, id, e.dev.Get(e.site(), e.origin(), c))
		}, http.StatusConflict, "at the same time"},
		"another origin": {func(t *testing.T, e *pageEnv, id string) (code int, body string) {
			for _, origin := range e.others() {
				if code, body = e.sign(t, id, e.dev.Get(e.site(), origin, e.challenge(t, id, true, ""))); code != http.StatusForbidden {
					t.Errorf("%s: %d %s", origin, code, body)
				}
			}
			return code, body
		}, http.StatusForbidden, "not accepted"},
		"no check of the person": {func(t *testing.T, e *pageEnv, id string) (int, string) {
			a := e.dev.Get(e.site(), e.origin(), e.challenge(t, id, true, ""))
			a.Flags = softkey.UserPresent
			return e.sign(t, id, a)
		}, http.StatusForbidden, "not accepted"},
		"revoked meanwhile": {func(t *testing.T, e *pageEnv, id string) (int, string) {
			e.enroll(t, "second", e.dev.ID)
			c := e.challenge(t, id, true, "")
			if err := authority.Revoke(e.o, e.name); err != nil {
				t.Fatal(err)
			}
			return e.sign(t, id, e.dev.Get(e.site(), e.origin(), c))
		}, http.StatusForbidden, "not accepted"},
		"not JSON": {func(_ *testing.T, e *pageEnv, id string) (int, string) {
			code, _, body := e.send(http.MethodPost, "/a/"+id+"/answer", "no")
			return code, body
		}, http.StatusForbidden, "not accepted"},
		"too long": {func(_ *testing.T, e *pageEnv, id string) (int, string) {
			code, _, body := e.send(http.MethodPost, "/a/"+id+"/answer", strings.Repeat(" ", passkey.MaxBody+1))
			return code, body
		}, http.StatusBadRequest, "cannot read"},
		"the audit log is broken": {func(t *testing.T, e *pageEnv, id string) (int, string) {
			c := e.challenge(t, id, true, "")
			e.sink.broken.Store(true)
			return e.sign(t, id, e.dev.Get(e.site(), e.origin(), c))
		}, http.StatusInternalServerError, "could not store"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newPageEnv(t, "standard")
			id := e.ask2(t, "db1")
			code, body := tt.do(t, e, id)
			if code != tt.status || !strings.Contains(body, tt.says) || !strings.Contains(body, "Nothing was decided") {
				t.Errorf("%d %s, want %d %q", code, body, tt.status, tt.says)
			}
			for _, step := range []string{"origin", "user_verified", "signature", "known_key", "challenge"} {
				if strings.Contains(body, step) {
					t.Errorf("the answer names the step %q: %s", step, body)
				}
			}
			e.want(t, id, approval.Pending)
		})
	}
}

// usedElsewhere finds that another answer used the passkey just before.
type usedElsewhere struct{ *authority.Authority }

func (usedElsewhere) Used(passkey.Key) error { return authority.ErrPasskeyUsed }

// TestPageDecisionIsBound: what was asked to be denied cannot be turned
// into an approval, and an ended approval cannot be decided.
func TestPageDecisionIsBound(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "standard")
	id := e.ask2(t, "db1")
	yes, no := e.challenge(t, id, true, ""), e.challenge(t, id, false, "")
	if code, body := e.sign(t, id, e.dev.Get(e.site(), e.origin(), no)); code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
	e.want(t, id, approval.Denied)
	if code, body := e.sign(t, id, e.dev.Get(e.site(), e.origin(), yes)); code != http.StatusConflict {
		t.Errorf("approving what is denied: %d %s", code, body)
	}
	e.want(t, id, approval.Denied)

	id = e.ask2(t, "db2")
	c := e.challenge(t, id, true, "")
	shown := e.shown(t, id)
	e.clock.Add(31 * 60)
	e.srv.approvals.Sweep(t.Context())
	if code, body := e.sign(t, id, e.dev.Get(e.site(), e.origin(), c)); code != http.StatusGone {
		t.Errorf("an expired one: %d %s", code, body)
	}
	if code, _, body := e.send(http.MethodPost, "/a/"+id+"/challenge", question(true, shown, "")); code != http.StatusGone || !strings.Contains(body, "expired") {
		t.Errorf("asking for an expired one: %d %s", code, body)
	}
}

// TestCopiedPasskeyIsSuspended: a counter that does not grow stops it.
func TestCopiedPasskeyIsSuspended(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "standard")
	e.dev.Counter = 5
	if code, body := e.decide(t, e.ask2(t, "db1"), true, ""); code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
	id := e.ask2(t, "db2")
	if code, body := e.decide(t, id, true, ""); code != http.StatusForbidden {
		t.Fatalf("the same counter: %d %s", code, body)
	}
	if s, _ := e.auth.State(); s.Passkeys[0].Active() {
		t.Error("the passkey is still active")
	}
	if code, body := e.del(alice, "db1"); code != http.StatusForbidden || !strings.Contains(body, approval.CodeUnavailable) {
		t.Errorf("an approval by a suspended passkey was used: %d %s", code, body)
	}
	if e.db.count() != 0 {
		t.Error("something was deleted")
	}
}

// TestAnswersInTheOtherOrder: two tabs are no copy of a passkey. The same
// answer to a newer question is.
func TestAnswersInTheOtherOrder(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "standard")
	one, two := e.ask2(t, "db1"), e.ask2(t, "db2")
	get := func(id string, counter uint32) *softkey.Answer {
		e.dev.Counter = counter
		return e.dev.Get(e.site(), e.origin(), e.challenge(t, id, true, ""))
	}
	first, second := get(one, 5), get(two, 6)
	if code, body := e.sign(t, two, second); code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
	if code, body := e.sign(t, one, first); code != http.StatusConflict {
		t.Errorf("the older answer: %d %s", code, body)
	}
	e.want(t, one, approval.Pending)
	if s, _ := e.auth.State(); !s.Passkeys[0].Active() {
		t.Fatal("two tabs suspended the passkey")
	}
	if code, body := e.sign(t, one, get(one, 5)); code != http.StatusForbidden {
		t.Errorf("an old counter for a new question: %d %s", code, body)
	}
	if s, _ := e.auth.State(); s.Passkeys[0].Active() {
		t.Error("a copy is still active")
	}
}

// TestPasskeyThatBecameSyncedIsSuspended: a higher counter does not excuse an
// answer that says something else of the passkey than its registration.
func TestPasskeyThatBecameSyncedIsSuspended(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "standard")
	id := e.ask2(t, "db1")
	e.dev.Counter = 5
	a := e.dev.Get(e.site(), e.origin(), e.challenge(t, id, true, ""))
	a.Flags |= softkey.Synced
	if code, body := e.sign(t, id, a); code != http.StatusForbidden {
		t.Errorf("%d %s", code, body)
	}
	if s, _ := e.auth.State(); s.Passkeys[0].Active() {
		t.Error("the passkey is still active")
	}
}

// TestNobodyCountsWhileTheRecordIsDamaged: the passkeys of before the damage
// do not make an approval usable, also in a call that began before it.
func TestNobodyCountsWhileTheRecordIsDamaged(t *testing.T) {
	t.Parallel()
	for name, e := range map[string]*pageEnv{"passkey": newPageEnv(t, "standard"), "administrator": newAdminEnv(t, "standard")} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			given := approval.Approval{Approver: approval.Approver{How: approval.HowAdministrator}}
			if e.name != "" {
				given = approval.Approval{Approver: approval.Approver{How: approval.HowPasskey, Passkey: e.name}}
			}
			if !e.srv.approversNow().Count(given) {
				t.Fatal("it does not count before the damage")
			}
			if err := os.WriteFile(filepath.Join(e.o.TLSDir, authority.DirName, "authority.json"), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
			if e.srv.approversNow().Count(given) {
				t.Error("it counts while the record cannot be read")
			}
		})
	}
}

// TestRevokedPasskeyApprovalEnds: what a passkey approved is not used once
// it is revoked, though the other one can still approve.
func TestRevokedPasskeyApprovalEnds(t *testing.T) {
	t.Parallel()
	for name, tick := range map[string]bool{"at the use": false, "at the tick": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newPageEnv(t, "standard")
			second, _ := e.enroll(t, "second", e.dev.ID)
			id := e.ask2(t, "db1")
			if code, body := e.decide(t, id, true, ""); code != http.StatusOK {
				t.Fatalf("%d %s", code, body)
			}
			if err := authority.Revoke(e.o, e.name); err != nil {
				t.Fatal(err)
			}
			if tick {
				e.srv.dropApprovers(t.Context())
				e.want(t, id, approval.Invalidated)
			}
			next := e.ask2(t, "db1") // it waits again, and nothing ran
			e.want(t, id, approval.Invalidated)
			e.dev = second
			if code, body := e.decide(t, next, true, ""); code != http.StatusOK {
				t.Fatalf("the second passkey: %d %s", code, body)
			}
			e.srv.dropApprovers(t.Context()) // it still counts
			if code, body := e.del(alice, "db1"); code != http.StatusAccepted {
				t.Errorf("%d %s", code, body)
			}
		})
	}
}

func TestHighTierNeedsTheName(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "high")
	id := e.ask2(t, "db1")
	_, _, page := e.send(http.MethodGet, "/a/"+id, "")
	if !strings.Contains(page, "High risk") || !strings.Contains(page, `id="typed"`) {
		t.Errorf("the page does not ask for the name: %s", page)
	}
	shown := e.shown(t, id)
	for _, typed := range []string{"", "name-db2", "NAME-DB1", "name-db1 "} {
		if code, _, body := e.send(http.MethodPost, "/a/"+id+"/challenge", question(true, shown, typed)); code != http.StatusBadRequest || !strings.Contains(body, "typed") {
			t.Errorf("%q: %d %s", typed, code, body)
		}
	}
	e.challenge(t, id, false, "") // to deny takes no name
	if code, body := e.decide(t, id, true, "name-db1"); code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
	if got := e.sink.named(approval.EventApproved); len(got) != 1 || got[0].Approval.Tier != "high" {
		t.Errorf("the audit event: %+v", got)
	}

	admin := newHookEnv(t, `{"id":"databases","tier":"high","actions":["rds:*"]}`)
	if code, body := admin.del(alice, "db1"); code != http.StatusForbidden || !strings.Contains(body, approval.CodeUnavailable) || !strings.Contains(body, "only a passkey") {
		t.Errorf("without passkeys: %d %s", code, body)
	}
}

func TestToType(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		in   []approval.Target
		want string
	}{
		"a name":               {[]approval.Target{{Action: "a", Name: "orders", ID: "0123456789"}}, "orders"},
		"no name":              {[]approval.Target{{Action: "a", ID: "0123456789"}}, "23456789"},
		"a blank name":         {[]approval.Target{{Action: "a", Name: "  ", ID: "0123456789"}}, "23456789"},
		"a short ID":           {[]approval.Target{{Action: "a", ID: "0123"}}, "0123"},
		"nothing yet":          {[]approval.Target{{Action: "rds:instance:createInstance"}}, "rds:instance:createInstance"},
		"several":              {[]approval.Target{{Action: "a", Name: "x"}, {Action: "a", Name: "y"}}, "2 x"},
		"with what goes along": {[]approval.Target{{Action: "a", Name: "x"}, {Action: "b", Name: "y", For: "a"}}, "x"},
		"a refused one first":  {[]approval.Target{{Action: "a", Name: "no", Refused: true}, {Action: "a", Name: "x"}}, "x"},
		"a hidden character":   {[]approval.Target{{Action: "a", Name: "or\u202eders"}}, `or\u202eders`},
		"spaces at the ends":   {[]approval.Target{{Action: "a", Name: " my db "}}, `\u0020my db\u0020`},
		"none":                 {nil, "approve"},
	} {
		if got := toType(tt.in).Text; got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}

// TestPageAnswersOnlyItself: no other host, origin or type is served.
func TestPageAnswersOnlyItself(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "standard")
	id := e.ask2(t, "db1")
	ask := question(true, e.shown(t, id), "")
	header := func(k string, v ...string) func(*http.Request) {
		return func(r *http.Request) { r.Header[k] = v }
	}
	host := func(h string) func(*http.Request) { return func(r *http.Request) { r.Host = h } }
	for name, c := range map[string]func(*http.Request){
		"127.0.0.1": host("127.0.0.1:8782"), "another port": host("localhost:8783"), "no port": host("localhost"), "upper case": host("LOCALHOST:8782"),
		"a subdomain": host("a.localhost:8782"), "localhost, where another program may have left a page": host("localhost:8782"), "another name": host("aaaaaaaaaa." + e.site() + ":8782"), "the name without its first part": host(e.site() + ":8782"), "another machine": func(r *http.Request) { r.RemoteAddr = "192.0.2.1:5000" },
	} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			path := "/a/" + id
			if method == http.MethodPost {
				path += "/challenge"
			}
			code, h, body := e.send(method, path, ask, c)
			if code != http.StatusForbidden || strings.Contains(body, "name-db1") || strings.Contains(body, e.origin()) || h.Get("Content-Security-Policy") == "" {
				t.Errorf("%s %s: %d %s", method, name, code, body)
			}
		}
	}
	for name, c := range map[string]func(*http.Request){
		"no origin": header("Origin"), "another origin": header("Origin", "http://localhost:3000"), "null": header("Origin", "null"),
		"two origins": header("Origin", e.origin(), e.origin()), "same site": header("Sec-Fetch-Site", "same-site"),
		"cross site": header("Sec-Fetch-Site", "cross-site"), "a form": header("Content-Type", "text/plain"), "no type": header("Content-Type"),
	} {
		if code, _, body := e.send(http.MethodPost, "/a/"+id+"/challenge", ask, c); code != http.StatusForbidden || strings.Contains(body, "rp_id") {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	if code, _, body := e.send(http.MethodPost, "/a/"+id+"/challenge", ask, header("Sec-Fetch-Site")); code != http.StatusOK {
		t.Errorf("a browser without Sec-Fetch-Site: %d %s", code, body)
	}
	for _, bad := range []string{"", "[]", `{"shown":"00"}`, `{"approve":true,"shown":"00"}`, strings.Replace(ask, "{", `{"more":1,`, 1)} {
		if code, _, body := e.send(http.MethodPost, "/a/"+id+"/challenge", bad); code != http.StatusBadRequest {
			t.Errorf("%q: %d %s", bad, code, body)
		}
	}
	if code, _, body := e.send(http.MethodPost, "/a/"+id+"/challenge", question(true, strings.Repeat("0", 64), "")); code != http.StatusConflict || !strings.Contains(body, "read it again") {
		t.Errorf("another request shown: %d %s", code, body)
	}
	for _, path := range []string{"/", "/a/ap-none", "/_weistack/health", "/page.html", "/v3/p/instances"} {
		if code, h, _ := e.send(http.MethodGet, path, ""); code != http.StatusNotFound || h.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: %d", path, code)
		}
	}
	e.want(t, id, approval.Pending)
}

func TestPageHeadersAndFiles(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "standard")
	id := e.ask2(t, "db1")
	for _, path := range []string{"/a/" + id, "/page.css", "/page.js", "/none"} {
		_, h, _ := e.send(http.MethodGet, path, "")
		for k, want := range map[string]string{
			"Content-Security-Policy": pagePolicy, "X-Frame-Options": "DENY", "Cross-Origin-Opener-Policy": "same-origin",
			"Cross-Origin-Resource-Policy": "same-origin", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
		} {
			if h.Get(k) != want {
				t.Errorf("%s: %s is %q", path, k, h.Get(k))
			}
		}
		if h.Get("Set-Cookie") != "" || h.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: %v", path, h)
		}
	}
	js, _ := pageFiles.ReadFile("page/page.js")
	html, _ := pageFiles.ReadFile("page/page.html")
	for _, bad := range []string{"innerHTML", "eval(", "document.write", "localStorage", "sessionStorage", "cookie"} {
		if strings.Contains(string(js), bad) {
			t.Errorf("page.js uses %s", bad)
		}
	}
	for _, bad := range []string{"<style", "onclick", "style=", "http://", "https://", "autofocus"} {
		if strings.Contains(string(html), bad) {
			t.Errorf("page.html has %s", bad)
		}
	}
}

// TestPageShowsHostileText: what an agent writes stays text, and every
// value that is bound is on the page.
func TestPageShowsHostileText(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "standard")
	e.srv.approvalRules(t.Context()) // it sees the passkey, which ends what waited before
	const evil = "<script>alert(1)</script>\u202e\u200b\"'"
	req := approval.Request{
		Identity: approval.Identity{AccountID: "acct-7", AgencyID: "agency-7", UserID: "user-7", Lineage: []string{"l1/l2/l3"}, RootKey: "ROOTKEY7", RootUserID: "root-7"},
		Service:  "rds", Region: "region-7", Method: "POST", Path: "/v3/" + evil, Bucket: "bucket-7", RawQuery: "q=" + evil,
		Header: http.Header{"Content-Type": {"application/json"}, "X-Obs-Acl": {"acl-7"}}, Body: []byte(`{"name":"` + "<b>bold" + `","password":"hunter2"}`),
	}
	a, out := e.srv.approvals.Ask(t.Context(), approval.Approval{
		Request: req, Digest: req.Digest(), Rules: []string{"databases"}, Who: approval.Approvers{Passkeys: true},
		Targets: []approval.Target{{Action: "rds:instance:deleteInstance", Name: "db " + evil, ID: "id-7", Found: true, Rules: []string{"databases"}}},
		Asked:   approval.Asker{Name: "agent " + evil, SessionName: "session-7", AccessKeyID: "AK7", RootUser: "rootname-7"},
	})
	if out != approval.OutcomeNew {
		t.Fatal(out)
	}
	code, _, body := e.send(http.MethodGet, "/a/"+a.ID, "")
	if code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
	for _, bad := range []string{"<script>alert", "<b>bold", "\u202e", "\u200b", "hunter2"} {
		if strings.Contains(body, bad) {
			t.Errorf("the page has %q", bad)
		}
	}
	for _, want := range []string{
		"&lt;script&gt;alert(1)", `\u202e`, "acct-7", "agency-7", "user-7", "l1/l2/l3", "ROOTKEY7", "root-7", "rootname-7", "region-7", "bucket-7",
		"session-7", "AK7", "id-7", "acl-7", "databases", "Secret values in the request are hidden", "&lt;b&gt;bold", "POST",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page does not have %q", want)
		}
	}
	if !strings.Contains(body, "yes, with hash 0000000000000000") {
		t.Error("the page does not say that session policies limit the call")
	}
	if _, _, plain := e.send(http.MethodGet, "/a/"+e.ask2(t, "db1"), ""); !strings.Contains(plain, "<dt>Session policies</dt><dd>none</dd>") {
		t.Error("the page does not say that there are no session policies")
	}
	d := detailsOf(a)
	if d.Body.SHA256 != "" || !strings.Contains(body, d.Body.Hash[:16]) {
		t.Error("a body with a secret must show its keyed hash, and not its SHA-256")
	}
	raw, _ := detailsJSON(a)
	if sum := sha256.Sum256(raw); !strings.Contains(body, hex.EncodeToString(sum[:])) {
		t.Error("the page has another hash than what it shows")
	}
}

// TestPageWhenNothingCanBeApproved: outside passkey mode, with no passkey,
// or without the page, no answer is taken, and the caller is told no more
// than that approvals are not available.
func TestPageWhenNothingCanBeApproved(t *testing.T) {
	t.Parallel()
	admin := newHookEnv(t, `{"id":"databases","actions":["rds:*"]}`)
	page := admin.srv.OpenApprovalPage(8782, testProof)
	id := admin.ask(t, alice, "db1")
	p := &pageEnv{hookEnv: admin, page: page}
	if code, _, body := p.send(http.MethodGet, "/a/"+id, ""); code != http.StatusConflict || strings.Contains(body, "name-db1") || !strings.Contains(body, "weistack approve") {
		t.Errorf("without passkeys: %d %s", code, body)
	}
	if code, _, _ := p.send(http.MethodPost, "/a/"+id+"/challenge", question(true, strings.Repeat("0", 64), "")); code != http.StatusConflict {
		t.Errorf("a challenge without passkeys: %d", code)
	}

	for name, tt := range map[string]struct {
		with func(*pageEnv) error
		why  string
	}{
		"no passkey": {func(e *pageEnv) error { return authority.Revoke(e.o, e.name) }, errNoPasskey.Error()},
		"no page":    {func(e *pageEnv) error { e.srv.page = nil; return nil }, errNoPage.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newPageEnv(t, "standard")
			id := e.ask2(t, "db1")
			if err := tt.with(e); err != nil {
				t.Fatal(err)
			}
			code, body := e.del(alice, "db1")
			if code != http.StatusForbidden || !strings.Contains(body, approval.ReasonUnavailable) || strings.Contains(body, "passkey") {
				t.Errorf("the caller: %d %s", code, body)
			}
			e.want(t, id, approval.Invalidated)
			got := e.sink.named(approval.EventInvalidated)
			if len(got) != 1 || got[0].Approval.Reason != "approvals became unavailable" {
				t.Errorf("the reason: %+v", got)
			}
			if got := e.sink.named(approval.EventUnavailable); len(got) != 1 || !strings.Contains(mustJSONText(t, got), tt.why[:20]) {
				t.Errorf("the audit log: %s", mustJSONText(t, got))
			}
			if _, list := e.do(rootCaller, http.MethodGet, "/_weistack/approvals", ""); !strings.Contains(list, `"mode":"passkey"`) || !strings.Contains(list, `"available":false`) || !strings.Contains(list, tt.why[:20]) {
				t.Errorf("the administrator: %s", list)
			}
		})
	}
}

func mustJSONText(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestAdministratorInPasskeyMode: the command can deny and shows where the
// page is, and approves nothing.
func TestAdministratorInPasskeyMode(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "standard")
	id := e.ask2(t, "db1")
	code, details := e.do(rootCaller, http.MethodGet, "/_weistack/approvals/"+id+"/details", "")
	if code != http.StatusOK || !strings.Contains(details, `"page":"`+e.origin()+"/a/"+id+`"`) {
		t.Fatalf("%d %s", code, details)
	}
	answer := answerTo([]byte(strings.TrimSpace(details)))
	if code, body := e.do(rootCaller, http.MethodPost, "/_weistack/approvals/"+id+"/approve", answer); code != http.StatusConflict || !strings.Contains(body, e.origin()+"/a/"+id) {
		t.Errorf("approving: %d %s", code, body)
	}
	e.want(t, id, approval.Pending)
	// Without rules and without a page there is no address to give.
	none := newPageEnv(t, "standard")
	none.srv.page = nil
	if _, err := authority.Reset(none.o); err != nil {
		t.Fatal(err)
	}
	if code, body := none.do(rootCaller, http.MethodPost, "/_weistack/approvals/ap-aaaaaaaaaaaaaaaa/approve", answer); code != http.StatusConflict || !strings.Contains(body, "not open") {
		t.Errorf("without a page: %d %s", code, body)
	}
	if code, body := e.do(rootCaller, http.MethodPost, "/_weistack/approvals/"+id+"/deny", answer); code != http.StatusOK {
		t.Errorf("denying: %d %s", code, body)
	}
	if got := e.sink.named(approval.EventDenied); len(got) != 1 || got[0].Approval.How != approval.HowAdministrator || got[0].Approval.Passkey != "" {
		t.Errorf("the audit event: %+v", got)
	}
}

// TestFirstPasskeyWhileServing: a running server goes over to passkeys, and
// what waited for the administrator ends with words that say so.
func TestFirstPasskeyWhileServing(t *testing.T) {
	t.Parallel()
	e := newAdminEnv(t, "standard")
	id := e.ask(t, alice, "db1")
	e.approve(t, id)
	e.dev, e.name = e.enroll(t, "laptop", nil)
	next := e.ask2(t, "db1") // what the administrator approved is not used
	e.want(t, id, approval.Invalidated)
	if got := e.sink.named(approval.EventInvalidated); len(got) != 1 || got[0].Approval.Reason != "who approves changed" {
		t.Errorf("the reason: %s", mustJSONText(t, got))
	}
	if got := e.sink.named(approval.EventUnavailable); len(got) != 0 {
		t.Errorf("nothing is unavailable: %s", mustJSONText(t, got))
	}
	if code, body := e.decide(t, next, true, ""); code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
	if got := e.sink.named(authority.OpModeChanged); len(got) != 1 {
		t.Errorf("the change is not in the audit log before the approval: %s", mustJSONText(t, got))
	}
}

// TestDetailsAreOpenWhenTheyMatter: the technical details are folded away
// only when the names above them say all that will happen.
func TestDetailsAreOpenWhenTheyMatter(t *testing.T) {
	t.Parallel()
	const del = "rds:instance:deleteInstance"
	for name, tt := range map[string]struct {
		action, query, body string
		open                bool
	}{
		"a deletion":               {del, "", "", false},
		"a deletion with a body":   {del, "", `{"force":true}`, true},
		"a deletion with a query":  {del, "force=true", "", true},
		"something else":           {"vpc:securityGroupRules:create", "", "", true},
		"a deletion of only a tag": {"rds:instance:deleteTag", "", "", true},
	} {
		e := newPageEnv(t, "standard")
		e.srv.approvalRules(t.Context())
		req := approval.Request{Identity: approval.Identity{AccountID: "acct", UserID: "u", RootKey: "KEY"}, Service: "rds", Method: "DELETE", Path: "/x", RawQuery: tt.query, Body: []byte(tt.body)}
		a, out := e.srv.approvals.Ask(t.Context(), approval.Approval{
			Request: req, Digest: req.Digest(), Rules: []string{"databases"}, Who: approval.Approvers{Passkeys: true},
			Targets: []approval.Target{{Action: tt.action, Name: "db", ID: "1", Found: true}},
		})
		if out != approval.OutcomeNew {
			t.Fatal(out)
		}
		_, _, body := e.send(http.MethodGet, "/a/"+a.ID, "")
		if !strings.Contains(body, "<details") || strings.Contains(body, "<details open>") != tt.open {
			t.Errorf("%s: open is not %v: %.300s", name, tt.open, body)
		}
	}
}

// testProof stands in for the key of the proxy CA.
func testProof(claim string) (string, error) { return "proof of " + claim, nil }

// TestPageProof: the page proves itself for the address that was asked, and
// for no other, so that nobody can pass the question on.
func TestPageProof(t *testing.T) {
	t.Parallel()
	e := newAdminEnv(t, "standard")
	ask := func(addr net.Addr, question string) (int, string) {
		r := httptest.NewRequest(http.MethodGet, "http://localhost:8782/proof?question="+question, nil)
		r.RemoteAddr = "127.0.0.1:50000"
		if addr != nil {
			r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, addr))
		}
		w := httptest.NewRecorder()
		e.page.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	for _, addr := range []string{"127.0.0.1:8782", "[::1]:8782"} {
		a := net.TCPAddrFromAddrPort(netip.MustParseAddrPort(addr))
		if code, body := ask(a, "q1"); code != http.StatusOK || body != e.srv.page.name+" proof of "+PageClaim(addr, "q1", e.srv.page.name) {
			t.Errorf("%s: %d %q", addr, code, body)
		}
		for _, q := range []string{"", strings.Repeat("q", maxPageQuestion+1)} {
			if code, _ := ask(a, q); code != http.StatusBadRequest {
				t.Errorf("a question of %d bytes: %d", len(q), code)
			}
		}
	}
	if code, _ := ask(nil, "q1"); code != http.StatusBadRequest {
		t.Errorf("no address: %d", code)
	}
}

// TestPageAtLocalhost: a program may have left a page at the plain name, so
// after an invitation it only says what this is. No other name does.
func TestPageAtLocalhost(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "standard")
	get := func(host, path string) int {
		r := httptest.NewRequest(http.MethodGet, "http://"+host+path, nil)
		r.RemoteAddr = "127.0.0.1:50000"
		r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, net.Addr(&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8782})))
		w := httptest.NewRecorder()
		e.page.ServeHTTP(w, r)
		return w.Code
	}
	for _, path := range []string{"/nonce", "/proof?question=q"} {
		if code := get("localhost:8782", path); code != http.StatusOK {
			t.Errorf("localhost%s: %d", path, code)
		}
		for _, host := range []string{"x.localhost:8782", "xlocalhost:8782", "localhost:8783", e.site() + ":8782"} {
			if code := get(host, path); code != http.StatusForbidden {
				t.Errorf("%s%s: %d", host, path, code)
			}
		}
	}
	for _, path := range []string{"/", "/enroll", "/enroll/start", "/a/ap-2222222222222222", "/page.js", "/enroll.js", "/page.css", "/nonce/", "//proof"} {
		if code := get("localhost:8782", path); code != http.StatusForbidden {
			t.Errorf("localhost%s: %d", path, code)
		}
	}
}

// TestPageNameIsNew: a browser may keep what the page's address served while
// WeiStack was down, so each start has another.
func TestPageNameIsNew(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "standard")
	before := e.origin()
	e.page = e.srv.OpenApprovalPage(8782, testProof)
	if e.origin() == before {
		t.Errorf("still at %s", before)
	}
	r := httptest.NewRequest(http.MethodGet, before+"/enroll", nil)
	r.RemoteAddr = "127.0.0.1:50000"
	w := httptest.NewRecorder()
	if e.page.ServeHTTP(w, r); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), e.origin()) || !strings.Contains(w.Body.String(), "a new one each time WeiStack starts") {
		t.Errorf("the name of before: %d %s", w.Code, w.Body)
	}
	seen := map[string]bool{}
	for range 1000 {
		name := newPageName()
		seen[name] = true
		for i := range name { // every place is random, not only one
			seen[strings.Repeat("-", i)+name[i:i+1]] = true
		}
	}
	if want := 1000 + 10*32; len(seen) != want {
		t.Errorf("%d different names, and letters in a place, want %d", len(seen), want)
	}
}
