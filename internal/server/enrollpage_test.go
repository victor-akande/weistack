package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authority"
	"github.com/victor-akande/weistack/internal/passkey"
	"github.com/victor-akande/weistack/internal/testutil/softkey"
)

type askAnswer struct {
	Step, Challenge, Label, Message string
	RPID                            string `json:"rp_id"`
	User                            string
	UserName                        string `json:"user_name"`
	Keys                            []string
	Algorithms                      []int64
	TimeoutMS                       int64 `json:"timeout_ms"`
	LeftMS                          int64 `json:"left_ms"`
	First, Only, Synced             bool
	KeptIn                          string `json:"kept_in"`
}

func (a askAnswer) challenge() []byte {
	b, _ := base64.RawURLEncoding.DecodeString(a.Challenge)
	return b
}

func (e *pageEnv) invite(t *testing.T) string {
	t.Helper()
	code, err := authority.Invite(e.o, "victor", e.srv.page.name)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// step sends one step of the enrolment.
func (e *pageEnv) step(t *testing.T, step, body string) (int, askAnswer) {
	t.Helper()
	code, _, got := e.send(http.MethodPost, "/enroll/"+step, body)
	var out askAnswer
	if err := json.Unmarshal([]byte(got), &out); err != nil {
		t.Fatalf("%s: %d %s", step, code, got)
	}
	return code, out
}

// next is a step that has to go well, and lead to want.
func (e *pageEnv) next(t *testing.T, step, body, want string) askAnswer {
	t.Helper()
	code, out := e.step(t, step, body)
	if code != http.StatusOK || out.Step != want {
		t.Fatalf("%s: %d %+v, want the step %s", step, code, out, want)
	}
	return out
}

func startBody(code, label string) string {
	b, _ := json.Marshal(map[string]string{"code": code, "label": label})
	return string(b)
}

func (e *pageEnv) passkeys(t *testing.T) []authority.Passkey {
	t.Helper()
	s, err := e.auth.State()
	if err != nil {
		t.Fatal(err)
	}
	return s.Passkeys
}

func (e *pageEnv) created(d *softkey.Device, a askAnswer) string {
	return string(d.Create(a.RPID, e.origin(), a.challenge()).Body())
}

func (e *pageEnv) signed(d *softkey.Device, a askAnswer) string {
	return string(d.Get(a.RPID, e.origin(), a.challenge()).Body())
}

func TestEnrollFirstPasskey(t *testing.T) {
	t.Parallel()
	e := newAdminEnv(t, "standard")
	if code, h, body := e.send(http.MethodGet, "/enroll", ""); code != http.StatusOK || !strings.Contains(body, `id="code"`) || h.Get("Content-Security-Policy") != pagePolicy {
		t.Fatalf("the page: %d %s", code, body)
	}
	id := e.ask(t, alice, "db1") // it waits for the administrator
	dev := softkey.New(softkey.ES256, 0)
	dev.Flags |= softkey.Synced | softkey.BackedUp
	code := e.invite(t)
	ask := e.next(t, "start", startBody(strings.ToLower(code), " My laptop "), "create")
	if user, _ := base64.RawURLEncoding.DecodeString(ask.User); len(user) != 32 || ask.UserName != "victor" || ask.RPID != e.site() || len(ask.Keys) != 0 || len(ask.Algorithms) == 0 {
		t.Errorf("what to create: %+v", ask)
	}
	ask = e.next(t, "create", e.created(dev, ask), "check")
	if len(ask.Keys) != 1 || ask.Keys[0] != base64.RawURLEncoding.EncodeToString(dev.ID) {
		t.Errorf("what to sign with: %+v", ask)
	}
	if s, _ := e.auth.State(); s.PasskeyMode || len(s.Passkeys) != 0 {
		t.Fatal("it is registered before it signed")
	}
	done := e.next(t, "check", e.signed(dev, ask), "done")
	if done.Label != "My laptop" || !done.First || !done.Only || !done.Synced {
		t.Errorf("done: %+v", done)
	}
	keys := e.passkeys(t)
	if len(keys) != 1 || keys[0].Label != "My laptop" || keys[0].Approver != "victor" || !keys[0].Synced || !e.srv.PasskeysApprove() {
		t.Errorf("passkeys: %+v", keys)
	}
	e.want(t, id, approval.Invalidated)
	if _, out := e.step(t, "start", startBody(code, "again")); !strings.Contains(out.Message, "no code to use now") {
		t.Errorf("the code a second time: %+v", out)
	}

	// The new passkey approves.
	e.dev = dev
	id = e.ask2(t, "db1")
	if code, body := e.decide(t, id, true, ""); code != http.StatusOK {
		t.Fatalf("approving: %d %s", code, body)
	}
}

func TestEnrollSecondPasskeyNeedsTheFirst(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "standard")
	second := softkey.New(softkey.EdDSA, 0)
	ask := e.next(t, "start", startBody(e.invite(t), "phone"), "confirm")
	if len(ask.Keys) != 1 || ask.User != "" {
		t.Errorf("what to confirm with: %+v", ask)
	}
	// A challenge to confirm with is not one to create with.
	if code, out := e.step(t, "create", e.created(second, ask)); code != http.StatusGone || !strings.Contains(out.Message, "No passkey was added") {
		t.Errorf("without the first one: %d %+v", code, out)
	}
	ask = e.next(t, "start", startBody(e.invite(t), "phone"), "confirm")
	if code, _ := e.step(t, "confirm", e.signed(second, ask)); code != http.StatusForbidden {
		t.Errorf("confirming with a stranger: %d", code)
	}
	ask = e.next(t, "start", startBody(e.invite(t), "phone"), "confirm")
	ask = e.next(t, "confirm", e.signed(e.dev, ask), "create")
	if len(ask.Keys) != 1 {
		t.Errorf("the passkeys that exist: %+v", ask)
	}
	ask = e.next(t, "create", e.created(second, ask), "check")
	done := e.next(t, "check", e.signed(second, ask), "done")
	if done.First || done.Only || done.Synced || len(e.passkeys(t)) != 2 {
		t.Errorf("done: %+v, %+v", done, e.passkeys(t))
	}
}

// TestEnrollRefuses: nothing is registered, and the message says so.
func TestEnrollRefuses(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		do     func(t *testing.T, e *pageEnv) (int, askAnswer)
		status int
		says   string
	}{
		"no invitation": {func(t *testing.T, e *pageEnv) (int, askAnswer) {
			return e.step(t, "start", startBody("AAAA-BBBB-CCCC-DDDD", "x"))
		}, http.StatusGone, "Run the command again"},
		"a wrong code": {func(t *testing.T, e *pageEnv) (int, askAnswer) {
			e.invite(t)
			return e.step(t, "start", startBody("AAAA-BBBB-CCCC-DDDD", "x"))
		}, http.StatusForbidden, "not the code"},
		"the right code after many wrong ones, without a name": {func(t *testing.T, e *pageEnv) (int, askAnswer) {
			code := e.invite(t)
			for range 20 {
				e.step(t, "start", startBody("AAAA-BBBB-CCCC-DDDD", "x"))
			}
			if status, _ := e.step(t, "start", startBody(code, "x")); status != http.StatusOK {
				t.Errorf("the right code: %d", status)
			}
			return e.step(t, "start", startBody(code, " "))
		}, http.StatusBadRequest, "name"},
		"no name": {func(t *testing.T, e *pageEnv) (int, askAnswer) {
			return e.step(t, "start", startBody(e.invite(t), " "))
		}, http.StatusBadRequest, "The name cannot be used"},
		"an unknown step": {func(t *testing.T, e *pageEnv) (int, askAnswer) {
			return e.step(t, "finish", startBody(e.invite(t), "x"))
		}, http.StatusBadRequest, "cannot read"},
		"an unknown field": {func(t *testing.T, e *pageEnv) (int, askAnswer) {
			return e.step(t, "start", `{"code":"`+e.invite(t)+`","label":"x","approver":"root"}`)
		}, http.StatusBadRequest, "cannot read"},
		"another origin": {func(t *testing.T, e *pageEnv) (int, askAnswer) {
			ask := e.next(t, "start", startBody(e.invite(t), "x"), "create")
			return e.step(t, "create", string(softkey.New(softkey.ES256, 0).Create(e.site(), "http://localhost:3000", ask.challenge()).Body()))
		}, http.StatusForbidden, "cannot be used here"},
		"a first signature of another passkey": {func(t *testing.T, e *pageEnv) (int, askAnswer) {
			ask := e.next(t, "start", startBody(e.invite(t), "x"), "create")
			ask = e.next(t, "create", e.created(softkey.New(softkey.ES256, 0), ask), "check")
			return e.step(t, "check", e.signed(softkey.New(softkey.ES256, 0), ask))
		}, http.StatusForbidden, "cannot be used here"},
		"no check of the person": {func(t *testing.T, e *pageEnv) (int, askAnswer) {
			dev := softkey.New(softkey.ES256, 0)
			ask := e.next(t, "start", startBody(e.invite(t), "x"), "create")
			ask = e.next(t, "create", e.created(dev, ask), "check")
			a := dev.Get(e.site(), e.origin(), ask.challenge())
			a.Flags = softkey.UserPresent
			return e.step(t, "check", string(a.Body()))
		}, http.StatusForbidden, "cannot be used here"},
		"too late": {func(t *testing.T, e *pageEnv) (int, askAnswer) {
			ask := e.next(t, "start", startBody(e.invite(t), "x"), "create")
			e.clock.Add(601)
			return e.step(t, "create", e.created(softkey.New(softkey.ES256, 0), ask))
		}, http.StatusGone, "10 minutes"},
		"a challenge twice": {func(t *testing.T, e *pageEnv) (int, askAnswer) {
			ask := e.next(t, "start", startBody(e.invite(t), "x"), "create")
			e.next(t, "create", e.created(softkey.New(softkey.ES256, 0), ask), "check")
			return e.step(t, "create", e.created(softkey.New(softkey.ES256, 0), ask))
		}, http.StatusGone, "10 minutes"},
		"a newer invitation": {func(t *testing.T, e *pageEnv) (int, askAnswer) {
			dev := softkey.New(softkey.ES256, 0)
			ask := e.next(t, "start", startBody(e.invite(t), "x"), "create")
			ask = e.next(t, "create", e.created(dev, ask), "check")
			e.invite(t)
			return e.step(t, "check", e.signed(dev, ask))
		}, http.StatusGone, "Run the command again"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newAdminEnv(t, "standard")
			code, out := tt.do(t, e)
			if code != tt.status || !strings.Contains(out.Message, tt.says) || !strings.Contains(out.Message, "No passkey was added") {
				t.Errorf("%d %q, want %d %q", code, out.Message, tt.status, tt.says)
			}
			if s, err := e.auth.State(); err != nil || s.PasskeyMode || len(s.Passkeys) != 0 {
				t.Errorf("something was registered: %+v, %v", s, err)
			}
		})
	}
}

// TestEnrollConfirmMayEnd: the passkey that confirmed is revoked before the
// new one signs.
func TestEnrollConfirmMayEnd(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "standard")
	e.enroll(t, "phone", e.dev.ID)
	third := softkey.New(softkey.ES256, 0)
	ask := e.next(t, "start", startBody(e.invite(t), "tablet"), "confirm")
	ask = e.next(t, "confirm", e.signed(e.dev, ask), "create")
	if len(ask.Keys) != 2 {
		t.Errorf("the passkeys that exist: %+v", ask)
	}
	ask = e.next(t, "create", e.created(third, ask), "check")
	if err := authority.Revoke(e.o, e.name); err != nil {
		t.Fatal(err)
	}
	if code, out := e.step(t, "check", e.signed(third, ask)); code != http.StatusConflict || len(e.passkeys(t)) != 1 {
		t.Errorf("%d %+v, %d passkeys", code, out, len(e.passkeys(t)))
	}
}

// TestEnrollAfterRecover: nothing can be approved, and a passkey can be made.
func TestEnrollAfterRecover(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "standard")
	code, err := authority.Recover(e.o, "victor", e.srv.page.name)
	if err != nil {
		t.Fatal(err)
	}
	dev := softkey.New(softkey.RS256, 2048)
	ask := e.next(t, "start", startBody(code, "new"), "create")
	ask = e.next(t, "create", e.created(dev, ask), "check")
	if done := e.next(t, "check", e.signed(dev, ask), "done"); done.First || !done.Only || len(e.passkeys(t)) != 1 {
		t.Errorf("done: %+v", done)
	}
}

// TestEnrollNamesTheRightPasskeys: only active ones confirm, a suspended one
// is still known, and a confirmation is stored as a use.
func TestEnrollNamesTheRightPasskeys(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "standard")
	phone, _ := e.enroll(t, "phone", e.dev.ID)
	if err := e.auth.Suspend(phone.ID, "copied"); err != nil {
		t.Fatal(err)
	}
	ask := e.next(t, "start", startBody(e.invite(t), "x"), "confirm")
	if len(ask.Keys) != 1 {
		t.Errorf("to confirm with: %v", ask.Keys)
	}
	e.dev.Counter = 7
	ask = e.next(t, "confirm", e.signed(e.dev, ask), "create")
	if len(ask.Keys) != 2 {
		t.Errorf("the passkeys that exist: %v", ask.Keys)
	}
	if e.passkeys(t)[0].Counter < 7 {
		t.Error("the use is not stored")
	}
	if code, _ := e.step(t, "create", e.created(phone, ask)); code != http.StatusForbidden {
		t.Errorf("a passkey that is known: %d", code)
	}
}

func TestEnrollWithoutRules(t *testing.T) {
	t.Parallel()
	e := newAdminEnv(t, "standard")
	e.o = authority.Options{TLSDir: t.TempDir()}
	code := e.invite(t)
	var err error
	if e.auth, err = authority.Open(e.o); err != nil {
		t.Fatal(err)
	}
	e.srv.approvalSource = e.auth
	if status, _, body := e.send(http.MethodGet, "/enroll", ""); status != http.StatusOK || !strings.Contains(body, `id="code"`) {
		t.Errorf("the page: %d %s", status, body)
	}
	e.next(t, "start", startBody(code, "x"), "create")
}

func TestEnrollDamagedRecord(t *testing.T) {
	t.Parallel()
	e := newAdminEnv(t, "standard")
	e.srv.approvalSource = &fakeAuthority{}
	if code, _, body := e.send(http.MethodGet, "/enroll", ""); code != http.StatusConflict || strings.Contains(body, `id="code"`) {
		t.Errorf("the page: %d %s", code, body)
	}
	if code, out := e.step(t, "start", startBody("x", "x")); code != http.StatusConflict {
		t.Errorf("start: %d %+v", code, out)
	}
}

// TestEnrollAnswersInTheOtherOrder: a passkey that signed something else
// while the page asked it to confirm a new one is no copy.
func TestEnrollAnswersInTheOtherOrder(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "standard")
	ask := e.next(t, "start", startBody(e.invite(t), "phone"), "confirm")
	e.dev.Counter = 5
	older := e.signed(e.dev, ask)
	id := e.ask2(t, "db1")
	e.dev.Counter = 6
	if code, body := e.sign(t, id, e.dev.Get(e.site(), e.origin(), e.challenge(t, id, true, ""))); code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
	if code, out := e.step(t, "confirm", older); code != http.StatusConflict {
		t.Errorf("the older answer: %d %+v", code, out)
	}
	if !e.passkeys(t)[0].Active() {
		t.Error("it is suspended")
	}
}

// TestEnrollOnlyAtThePage: no step takes an answer that was signed at another
// address, and no code counts after a new start.
func TestEnrollOnlyAtThePage(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "standard")
	begin := func() askAnswer { return e.next(t, "start", startBody(e.invite(t), "x"), "confirm") }
	for _, origin := range e.others() {
		dev := softkey.New(softkey.ES256, 0)
		ask := begin()
		if code, _ := e.step(t, "confirm", string(e.dev.Get(ask.RPID, origin, ask.challenge()).Body())); code != http.StatusForbidden {
			t.Errorf("confirm at %s: %d", origin, code)
		}
		ask = e.next(t, "confirm", e.signed(e.dev, begin()), "create")
		if code, _ := e.step(t, "create", string(dev.Create(ask.RPID, origin, ask.challenge()).Body())); code != http.StatusForbidden {
			t.Errorf("create at %s: %d", origin, code)
		}
		ask = e.next(t, "confirm", e.signed(e.dev, begin()), "create")
		ask = e.next(t, "create", e.created(dev, ask), "check")
		if code, _ := e.step(t, "check", string(dev.Get(ask.RPID, origin, ask.challenge()).Body())); code != http.StatusForbidden {
			t.Errorf("check at %s: %d", origin, code)
		}
	}
	if n := len(e.passkeys(t)); n != 1 {
		t.Errorf("%d passkeys", n)
	}
	code := e.invite(t)
	e.page = e.srv.OpenApprovalPage(8782, testProof)
	if status, out := e.step(t, "start", startBody(code, "x")); status != http.StatusForbidden || !strings.Contains(out.Message, "started again") {
		t.Errorf("a code of before: %d %s", status, out.Message)
	}
}

// TestEnrollRefusesATakenName: two passkeys with one name could not be told
// apart. Only somebody with a code learns that a name is taken.
func TestEnrollRefusesATakenName(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "standard") // it has "laptop"
	for _, name := range []string{"laptop", " LapTop "} {
		if code, out := e.step(t, "start", startBody(e.invite(t), name)); code != http.StatusConflict || !strings.Contains(out.Message, "Choose another name") {
			t.Errorf("%q: %d %s", name, code, out.Message)
		}
	}
	if code, out := e.step(t, "start", startBody("AAAA-BBBB-CCCC-DDDD", "laptop")); code != http.StatusForbidden || strings.Contains(out.Message, "name") {
		t.Errorf("without the code: %d %s", code, out.Message)
	}
	// The code still works with another name.
	code := e.invite(t)
	e.step(t, "start", startBody(code, "laptop"))
	e.next(t, "start", startBody(code, "laptop 2"), "confirm")
}

// TestWhichPasskey: the page, the record and the audit log say where the
// passkey is kept and where it was used.
func TestWhichPasskey(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "standard")
	phone := softkey.New(softkey.ES256, 0)
	phone.Model = [16]byte{0xea, 0x9b, 0x8d, 0x66, 0x4d, 0x01, 0x1d, 0x21, 0x3c, 0xe4, 0xb6, 0xb4, 0x8c, 0xb5, 0x75, 0xd4}
	ask := e.next(t, "start", startBody(e.invite(t), "phone"), "confirm")
	ask = e.next(t, "confirm", e.signed(e.dev, ask), "create")
	ask = e.next(t, "create", e.created(phone, ask), "check")
	if done := e.next(t, "check", e.signed(phone, ask), "done"); done.KeptIn != "Google Password Manager" {
		t.Errorf("done: %+v", done)
	}
	id := e.ask2(t, "db1")
	a := phone.Get(e.site(), e.origin(), e.challenge(t, id, true, ""))
	a.Outer = map[string]any{"authenticatorAttachment": "cross-platform"}
	if code, body := e.sign(t, id, a); code != http.StatusOK || !strings.Contains(body, `"with":"phone, kept in Google Password Manager, on another device"`) {
		t.Errorf("approving: %d %s", code, body)
	}
	if got := e.sink.named(approval.EventApproved); len(got) != 1 || got[0].Approval.PasskeyLabel != "phone" || got[0].Approval.PasskeyAttachment != "cross-platform" {
		t.Errorf("audit: %+v", got)
	}
	if k := e.passkeys(t)[1]; k.Attachment != "cross-platform" || k.Model != "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4" {
		t.Errorf("stored: %+v", k)
	}
}

// TestEnrollGoesOnAfterASlowTry: scanning a code with a phone can take
// longer than an approval may, and a slow answer still counts.
func TestEnrollGoesOnAfterASlowTry(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "standard")
	phone := softkey.New(softkey.ES256, 0)
	ask := e.next(t, "start", startBody(e.invite(t), "phone"), "confirm")
	if ask.TimeoutMS != enrollTry.Milliseconds() || enrollTry <= passkey.ChallengeLife {
		t.Errorf("the browser waits %d ms", ask.TimeoutMS)
	}
	e.clock.Add(170)
	ask = e.next(t, "confirm", e.signed(e.dev, ask), "create")
	e.clock.Add(170)
	ask = e.next(t, "create", e.created(phone, ask), "check")
	// The code has less than 5 minutes left: so has this try.
	if left := (authority.InvitationLife - 340*time.Second).Milliseconds(); ask.TimeoutMS > left || ask.TimeoutMS < left-1000 {
		t.Errorf("the browser waits %d ms, the code has %d", ask.TimeoutMS, left)
	}
	e.clock.Add(170)
	e.next(t, "check", e.signed(phone, ask), "done")
}

// TestEnrollEndsWithItsCode: once the code cannot add a passkey, no step
// leads to another, so that nobody makes a passkey in vain.
func TestEnrollEndsWithItsCode(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(*testing.T, *pageEnv){
		"over":     func(_ *testing.T, e *pageEnv) { e.clock.Add(599) },
		"replaced": func(t *testing.T, e *pageEnv) { e.invite(t) },
	} {
		for _, last := range []string{"confirm", "create", "check"} {
			t.Run(name+"/"+last, func(t *testing.T) {
				t.Parallel()
				e := newPageEnv(t, "standard")
				dev := softkey.New(softkey.ES256, 0)
				ask := e.next(t, "start", startBody(e.invite(t), "tablet"), "confirm")
				// The challenge of this step is newer than the code.
				e.clock.Add(1)
				if last != "confirm" {
					ask = e.next(t, "confirm", e.signed(e.dev, ask), "create")
				}
				if last == "check" {
					ask = e.next(t, "create", e.created(dev, ask), "check")
				}
				end(t, e)
				var body string
				switch last {
				case "confirm":
					body = e.signed(e.dev, ask)
				case "create":
					body = e.created(dev, ask)
				default:
					body = e.signed(dev, ask)
				}
				code, _, got := e.send(http.MethodPost, "/enroll/"+last, body)
				want := errEnrollOver.text
				if name == "over" && last == "confirm" {
					want = errEnrollLate.text // as old as the code
				}
				if code != http.StatusGone || !strings.Contains(got, want) || len(e.passkeys(t)) != 1 {
					t.Errorf("%d %s, %d passkeys", code, got, len(e.passkeys(t)))
				}
			})
		}
	}
}

// TestEnrollNeedsTime: a step is not given out when nobody could do it
// before the code ends.
func TestEnrollNeedsTime(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		after time.Duration
		want  int
	}{
		"enough": {authority.InvitationLife - enrollLeast - 5*time.Second, http.StatusOK},
		"less":   {authority.InvitationLife - enrollLeast, http.StatusGone},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newPageEnv(t, "standard")
			ask := e.next(t, "start", startBody(e.invite(t), "tablet"), "confirm")
			if left := (authority.InvitationLife - enrollLeast).Milliseconds(); ask.LeftMS > left || ask.LeftMS < left-5000 {
				t.Errorf("%d ms left", ask.LeftMS)
			}
			e.clock.Add(int64(c.after / time.Second))
			code, out := e.step(t, "confirm", e.signed(e.dev, ask))
			if code != c.want || out.TimeoutMS != out.LeftMS {
				t.Errorf("%d %+v", code, out)
			}
		})
	}
}

// TestEnrollChecksToTheEnd: once the device has the new passkey, the time
// that create left free is there to check it.
func TestEnrollChecksToTheEnd(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "standard")
	ask := e.next(t, "start", startBody(e.invite(t), "tablet"), "confirm")
	ask = e.next(t, "confirm", e.signed(e.dev, ask), "create")
	e.clock.Add(int64((authority.InvitationLife - enrollLeast) / time.Second))
	dev := softkey.New(softkey.ES256, 0)
	ask = e.next(t, "create", e.created(dev, ask), "check")
	if most := enrollLeast.Milliseconds(); ask.LeftMS > most || ask.LeftMS < 1000 {
		t.Errorf("%d ms left", ask.LeftMS)
	}
	if code, out := e.step(t, "check", e.signed(dev, ask)); code != http.StatusOK || len(e.passkeys(t)) != 2 {
		t.Errorf("%d %+v", code, out)
	}
}

// TestEnrollConfirmedByRevoked: a passkey that was revoked since does not
// lead to a new one, also while another is active.
func TestEnrollConfirmedByRevoked(t *testing.T) {
	t.Parallel()
	e := newPageEnv(t, "standard")
	first := e.passkeys(t)[0]
	e.enroll(t, "second", first.ID)
	ask := e.next(t, "start", startBody(e.invite(t), "tablet"), "confirm")
	ask = e.next(t, "confirm", e.signed(e.dev, ask), "create")
	if err := authority.Revoke(e.o, first.Name()); err != nil {
		t.Fatal(err)
	}
	code, out := e.step(t, "create", e.created(softkey.New(softkey.ES256, 0), ask))
	if code != http.StatusConflict || out.Message != errEnrollMoved.text || len(e.passkeys(t)) != 1 {
		t.Errorf("%d %+v", code, out)
	}
}
