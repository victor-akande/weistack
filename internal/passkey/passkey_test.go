package passkey

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/testutil/softkey"
)

const (
	rpID   = "localhost"
	origin = "http://localhost:8782"
)

var user = []byte("user-handle-of-this-server")

func newChallenge(t *testing.T) []byte {
	t.Helper()
	return NewChallenges[int](clock, ChallengeLife).New("", 0)
}

func none([]byte) bool { return false }

func register(t *testing.T, d *softkey.Device) Key {
	t.Helper()
	ch := newChallenge(t)
	r, err := ParseRegistration(d.Create(rpID, origin, ch).Body())
	if err != nil {
		t.Fatal(err)
	}
	k, err := r.Verify(rpID, origin, ch, none)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func stepOf(err error) Step {
	var e *Error
	if errors.As(err, &e) {
		return e.Step
	}
	return ""
}

func TestRegisterAndApprove(t *testing.T) {
	for name, alg := range map[string]int{"ES256": softkey.ES256, "EdDSA": softkey.EdDSA, "RS256": softkey.RS256} {
		t.Run(name, func(t *testing.T) {
			d := softkey.New(alg, 0)
			d.Flags |= softkey.Synced
			k := register(t, d)
			if !bytes.Equal(k.ID, d.ID) || k.Algorithm != int64(alg) || !k.Synced || k.BackedUp {
				t.Fatalf("registered %+v", k)
			}
			d.Counter, d.Flags = 7, d.Flags|softkey.BackedUp
			ch := newChallenge(t)
			a := d.Get(rpID, origin, ch)
			a.UserHandle = user
			p, err := ParseAssertion(a.Body())
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(p.Challenge(), ch) || !bytes.Equal(p.KeyID(), d.ID) {
				t.Fatal("the answer does not name its challenge and passkey")
			}
			got, err := p.Verify(rpID, origin, ch, user, k)
			if err != nil {
				t.Fatal(err)
			}
			if got.Counter != 7 || !got.BackedUp || !got.Synced || !bytes.Equal(got.PublicKey, k.PublicKey) {
				t.Fatalf("after use: %+v", got)
			}
		})
	}
}

// Each case changes one thing in a good answer and names the check that
// must see it.
func TestRegistrationRefused(t *testing.T) {
	other := softkey.New(softkey.ES256, 0)
	weak := softkey.New(softkey.RS256, 1024)
	d := softkey.New(softkey.ES256, 0)
	client := func(name string, v any) func(*softkey.Answer) {
		return func(a *softkey.Answer) { a.Client[name] = v }
	}
	cose := func(from, to []byte) func(*softkey.Answer) {
		return func(a *softkey.Answer) {
			if !bytes.Contains(a.COSE, from) {
				panic("the key does not hold what the case changes")
			}
			a.COSE = bytes.Replace(a.COSE, from, to, 1)
		}
	}
	for name, c := range map[string]struct {
		change func(*softkey.Answer)
		want   Step
	}{
		"an answer to get":        {client("type", "webauthn.get"), StepType},
		"another challenge":       {client("challenge", base64.RawURLEncoding.EncodeToString(make([]byte, 32))), StepChallenge},
		"padded challenge":        {client("challenge", base64.URLEncoding.EncodeToString(make([]byte, 32))), StepBody},
		"another port":            {client("origin", "http://localhost:3000"), StepOrigin},
		"127.0.0.1":               {client("origin", "http://127.0.0.1:8782"), StepOrigin},
		"https":                   {client("origin", "https://localhost:8782"), StepOrigin},
		"origin in capitals":      {client("origin", "http://LOCALHOST:8782"), StepOrigin},
		"origin with a slash":     {client("origin", origin+"/"), StepOrigin},
		"in a frame":              {client("crossOrigin", true), StepFramed},
		"crossOrigin is null":     {client("crossOrigin", nil), StepFramed},
		"with a top origin":       {client("topOrigin", origin), StepFramed},
		"with an empty one":       {client("topOrigin", ""), StepFramed},
		"another RP ID":           {func(a *softkey.Answer) { a.RPID = "weistack.localhost" }, StepRPID},
		"nobody there":            {func(a *softkey.Answer) { a.Flags &^= softkey.UserPresent }, StepPresent},
		"touched only":            {func(a *softkey.Answer) { a.Flags &^= softkey.UserVerified }, StepVerified},
		"backed up, not synced":   {func(a *softkey.Answer) { a.Flags |= softkey.BackedUp }, StepSynced},
		"attested, packed":        {func(a *softkey.Answer) { a.Format = "packed" }, StepAttestation},
		"attested, tpm":           {func(a *softkey.Answer) { a.Format = "tpm" }, StepAttestation},
		"attested, unknown":       {func(a *softkey.Answer) { a.Format = "x" }, StepAttestation},
		"none with a statement":   {func(a *softkey.Answer) { a.Statement = []byte{0xa1, 0x61, 'x', 1} }, StepAttestation},
		"weak RSA key":            {func(a *softkey.Answer) { a.COSE = coseOf(weak) }, StepAlgorithm},
		"ES384":                   {cose([]byte{3, 0x26}, []byte{3, 0x38, 34}), StepAlgorithm},
		"RSA algorithm on EC":     {cose([]byte{3, 0x26}, []byte{3, 0x39, 1, 0}), StepAlgorithm},
		"another curve":           {cose([]byte{0x20, 1}, []byte{0x20, 2}), StepAlgorithm},
		"already registered":      {func(a *softkey.Answer) { a.ID = other.ID }, StepKnown},
		"raw ID of another":       {func(a *softkey.Answer) { a.Outer = map[string]any{"id": b64(other.ID), "rawId": b64(other.ID)} }, StepKey},
		"client data twice":       {func(a *softkey.Answer) { a.RawClient = twice(a.Client, "origin", "http://evil.example") }, StepBody},
		"client data other case":  {func(a *softkey.Answer) { a.RawClient = twice(a.Client, "ORIGIN", "http://evil.example") }, StepBody},
		"client data not JSON":    {func(a *softkey.Answer) { a.RawClient = []byte("{") }, StepBody},
		"client data, no origin":  {func(a *softkey.Answer) { delete(a.Client, "origin") }, StepBody},
		"client data, null field": {client("challenge", nil), StepChallenge},
	} {
		t.Run(name, func(t *testing.T) {
			ch := newChallenge(t)
			a := d.Create(rpID, origin, ch)
			c.change(a)
			r, err := ParseRegistration(a.Body())
			if err == nil {
				_, err = r.Verify(rpID, origin, ch, func(id []byte) bool { return bytes.Equal(id, other.ID) })
			}
			if got := stepOf(err); got != c.want {
				t.Fatalf("refused at %q (%v), want %q", got, err, c.want)
			}
		})
	}
}

func TestAssertionRefused(t *testing.T) {
	d := softkey.New(softkey.ES256, 0)
	d.Counter = 5
	k := register(t, d)
	d.Counter = 6
	thief := softkey.New(softkey.ES256, 0)
	flip := func(b []byte) []byte { b = bytes.Clone(b); b[len(b)-1] ^= 1; return b }
	client := func(name string, v any) func(*softkey.Answer, *Key) {
		return func(a *softkey.Answer, _ *Key) { a.Client[name] = v }
	}
	for name, c := range map[string]struct {
		change  func(*softkey.Answer, *Key)
		want    Step
		suspend bool
	}{
		"an answer to create": {client("type", "webauthn.create"), StepType, false},
		"another challenge":   {client("challenge", base64.RawURLEncoding.EncodeToString(make([]byte, 32))), StepChallenge, false},
		"another port":        {client("origin", "http://localhost:3000"), StepOrigin, false},
		"weistack.localhost":  {client("origin", "http://weistack.localhost:8782"), StepOrigin, false},
		"in a frame":          {client("crossOrigin", true), StepFramed, false},
		"with a top origin":   {client("topOrigin", origin), StepFramed, false},
		"another RP ID":       {func(a *softkey.Answer, _ *Key) { a.RPID = "example.org" }, StepRPID, false},
		"nobody there":        {func(a *softkey.Answer, _ *Key) { a.Flags &^= softkey.UserPresent }, StepPresent, false},
		"touched only":        {func(a *softkey.Answer, _ *Key) { a.Flags &^= softkey.UserVerified }, StepVerified, false},
		"unknown passkey":     {func(a *softkey.Answer, _ *Key) { a.ID = thief.ID }, StepKnown, false},
		"another user":        {func(a *softkey.Answer, _ *Key) { a.UserHandle = []byte("somebody else") }, StepUser, false},
		"no passkey stored":   {func(_ *softkey.Answer, k *Key) { *k = Key{} }, StepKnown, false},
		"another key":         {func(_ *softkey.Answer, k *Key) { k.PublicKey = coseOf(thief) }, StepSignature, false},
		"other algorithm":     {func(_ *softkey.Answer, k *Key) { k.Algorithm = softkey.RS256 }, StepAlgorithm, false},
		"signature changed": {func(a *softkey.Answer, _ *Key) {
			a.AfterSign = func(x, y, s []byte) ([]byte, []byte, []byte) { return x, y, flip(s) }
		}, StepSignature, false},
		"counter changed after": {func(a *softkey.Answer, _ *Key) {
			a.AfterSign = func(x, y, s []byte) ([]byte, []byte, []byte) { return flip(x), y, s }
		}, StepSignature, false},
		"client data changed after": {func(a *softkey.Answer, _ *Key) {
			a.AfterSign = func(x, y, s []byte) ([]byte, []byte, []byte) { return x, append(y, ' '), s }
		}, StepSignature, false},
		"counter the same":    {func(a *softkey.Answer, _ *Key) { a.Counter = 5 }, StepCounter, true},
		"counter lower":       {func(a *softkey.Answer, _ *Key) { a.Counter = 4 }, StepCounter, true},
		"counter gone":        {func(a *softkey.Answer, _ *Key) { a.Counter = 0 }, StepCounter, true},
		"became synced":       {func(a *softkey.Answer, _ *Key) { a.Flags |= softkey.Synced }, StepSynced, true},
		"no longer synced":    {func(_ *softkey.Answer, k *Key) { k.Synced = true }, StepSynced, true},
		"client data doubled": {func(a *softkey.Answer, _ *Key) { a.RawClient = twice(a.Client, "challenge", "AAAA") }, StepBody, false},
	} {
		t.Run(name, func(t *testing.T) {
			ch, key := newChallenge(t), k
			a := d.Get(rpID, origin, ch)
			c.change(a, &key)
			p, err := ParseAssertion(a.Body())
			if err == nil {
				_, err = p.Verify(rpID, origin, ch, user, key)
			}
			if got := stepOf(err); got != c.want {
				t.Fatalf("refused at %q (%v), want %q", got, err, c.want)
			}
			if c.want != StepBody && Suspend(err) != c.suspend {
				t.Fatalf("Suspend = %v", !c.suspend)
			}
		})
	}
}

// Somebody who does not have the passkey must not be able to have it
// suspended by sending a low counter.
func TestOnlyTheHolderCanCauseASuspension(t *testing.T) {
	d := softkey.New(softkey.ES256, 0)
	d.Counter = 5
	k := register(t, d)
	thief := softkey.New(softkey.ES256, 0)
	thief.ID, thief.Counter = d.ID, 1
	ch := newChallenge(t)
	p, err := ParseAssertion(thief.Get(rpID, origin, ch).Body())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Verify(rpID, origin, ch, user, k); stepOf(err) != StepSignature || Suspend(err) {
		t.Fatalf("got %v", err)
	}
}

func TestCounterThatStaysZeroIsIgnored(t *testing.T) {
	d := softkey.New(softkey.ES256, 0)
	k := register(t, d)
	for range 2 {
		ch := newChallenge(t)
		p, err := ParseAssertion(d.Get(rpID, origin, ch).Body())
		if err != nil {
			t.Fatal(err)
		}
		if k, err = p.Verify(rpID, origin, ch, user, k); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBodies(t *testing.T) {
	d := softkey.New(softkey.ES256, 0)
	good := d.Get(rpID, origin, newChallenge(t)).Body()
	for name, b := range map[string][]byte{
		"empty": nil, "not JSON": []byte("x"), "null": []byte("null"), "two": append(bytes.Clone(good), good...),
		"doubled name": append([]byte(`{"rawId":"AAAA",`), good[1:]...),
		"too large":    append(bytes.Clone(good), bytes.Repeat([]byte(" "), MaxBody)...),
	} {
		if _, err := ParseAssertion(b); stepOf(err) != StepBody {
			t.Errorf("%s: assertion: %v", name, err)
		}
		if _, err := ParseRegistration(b); stepOf(err) != StepBody {
			t.Errorf("%s: registration: %v", name, err)
		}
	}
}

// An error must not hold the challenge, which the library's own do.
func TestErrorsHoldNoChallenge(t *testing.T) {
	d, ch := softkey.New(softkey.ES256, 0), newChallenge(t)
	k := register(t, d)
	a := d.Get(rpID, origin, ch)
	a.AfterSign = func(x, y, s []byte) ([]byte, []byte, []byte) { return x, y, s[:len(s)-1] }
	p, err := ParseAssertion(a.Body())
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.Verify(rpID, origin, ch, user, k)
	if err == nil || strings.Contains(err.Error(), b64(ch)) || errors.Unwrap(err) != nil {
		t.Fatalf("got %v", err)
	}
}

func FuzzParse(f *testing.F) {
	d, ch := softkey.New(softkey.ES256, 0), make([]byte, challengeSize)
	f.Add(d.Get(rpID, origin, ch).Body())
	f.Add(d.Create(rpID, origin, ch).Body())
	thief := softkey.New(softkey.ES256, 0)
	k := Key{ID: d.ID, PublicKey: coseOf(thief), Algorithm: softkey.ES256}
	f.Fuzz(func(t *testing.T, b []byte) {
		if p, err := ParseAssertion(b); err == nil {
			if _, err := p.Verify(rpID, origin, ch, user, k); err == nil {
				t.Fatal("accepted without the key")
			}
		}
		if p, err := ParseRegistration(b); err == nil {
			_, _ = p.Verify(rpID, origin, ch, none)
		}
	})
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func coseOf(d *softkey.Device) []byte { return d.Create("", "", nil).COSE }

func twice(client map[string]any, name string, v any) []byte {
	b, _ := json.Marshal(client)
	more, _ := json.Marshal(map[string]any{name: v})
	return append(append(more[:len(more)-1:len(more)-1], ','), b[1:]...)
}

// TestModelAndAttachment: what a device and a browser say of themselves is
// kept, a value that is unknown is not, and none of it decides anything.
func TestModelAndAttachment(t *testing.T) {
	google := [16]byte{0xea, 0x9b, 0x8d, 0x66, 0x4d, 0x01, 0x1d, 0x21, 0x3c, 0xe4, 0xb6, 0xb4, 0x8c, 0xb5, 0x75, 0xd4}
	for name, tt := range map[string]struct {
		model             [16]byte
		says              any
		want, kept, where string
	}{
		"a phone":           {google, "cross-platform", "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4", "Google Password Manager", "another device"},
		"this device":       {[16]byte{15: 1}, "platform", "00000000-0000-0000-0000-000000000001", "", "the browser's device"},
		"nothing":           {[16]byte{}, nil, "", "", ""},
		"an unknown answer": {[16]byte{}, "<b>phone</b>", "", "", ""},
	} {
		d := softkey.New(softkey.ES256, 0)
		d.Model = tt.model
		outer := map[string]any{}
		if tt.says != nil {
			outer["authenticatorAttachment"] = tt.says
		}
		ch := newChallenge(t)
		a := d.Create(rpID, origin, ch)
		a.Outer = outer
		r, err := ParseRegistration(a.Body())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		k, err := r.Verify(rpID, origin, ch, none)
		if err != nil || k.Model != tt.want || Provider(k.Model) != tt.kept || From(k.Attachment) != tt.where {
			t.Errorf("%s: registered %+v, %v", name, k, err)
		}
		k.Attachment = AttachedOther // from an earlier use
		a = d.Get(rpID, origin, ch)
		a.Outer = outer
		p, err := ParseAssertion(a.Body())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if k, err = p.Verify(rpID, origin, ch, user, k); err != nil || k.Model != tt.want || From(k.Attachment) != tt.where {
			t.Errorf("%s: used %+v, %v", name, k, err)
		}
	}
	for model, name := range providers {
		if b, err := hex.DecodeString(strings.ReplaceAll(model, "-", "")); err != nil || modelOf(b) != model || name == "" {
			t.Errorf("%s is not written as modelOf writes it", model)
		}
	}
}
