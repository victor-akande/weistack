// Package softkey is a passkey device in software, for tests only. Every
// part of its answers can be changed, to see that the change is refused.
package softkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"maps"
	"slices"
)

// The COSE algorithms a Device can have.
const (
	ES256 = -7
	EdDSA = -8
	RS256 = -257
)

// The flags of authenticator data.
const (
	UserPresent  = 0x01
	UserVerified = 0x04
	Synced       = 0x08
	BackedUp     = 0x10
	hasKey       = 0x40
)

// Device is one passkey.
type Device struct {
	ID      []byte
	Counter uint32
	Flags   byte
	Model   [16]byte // the AAGUID
	signer  crypto.Signer
	cose    []byte
}

// New returns a device with a new key, which verifies its user. bits is
// the size of an RSA key, 2048 when 0.
func New(alg, bits int) *Device {
	d := &Device{ID: make([]byte, 32), Flags: UserPresent | UserVerified}
	_, _ = rand.Read(d.ID)
	var err error
	switch alg {
	case ES256:
		var k *ecdsa.PrivateKey
		if k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err == nil {
			point, perr := k.PublicKey.Bytes() // 4, x, y
			if perr != nil {
				panic(perr)
			}
			d.signer, d.cose = k, coseMap(pair{1, 2}, pair{3, alg}, pair{-1, 1}, pair{-2, point[1:33]}, pair{-3, point[33:]})
		}
	case EdDSA:
		var pub ed25519.PublicKey
		var k ed25519.PrivateKey
		if pub, k, err = ed25519.GenerateKey(rand.Reader); err == nil {
			d.signer, d.cose = k, coseMap(pair{1, 1}, pair{3, alg}, pair{-1, 6}, pair{-2, []byte(pub)})
		}
	case RS256:
		if bits == 0 {
			bits = 2048
		}
		var k *rsa.PrivateKey
		if k, err = rsa.GenerateKey(rand.Reader, bits); err == nil {
			d.signer, d.cose = k, coseMap(pair{1, 3}, pair{3, alg}, pair{-1, k.N.Bytes()}, pair{-2, []byte{1, 0, 1}})
		}
	default:
		panic("softkey: unknown algorithm")
	}
	if err != nil {
		panic(err)
	}
	return d
}

// Answer is what goes into a browser's answer. Create and Get fill it;
// change it before Body.
type Answer struct {
	Client      map[string]any // clientDataJSON
	RawClient   []byte         // instead of Client
	RPID        string
	Flags       byte
	Counter     uint32
	ID          []byte
	Format      string
	Statement   []byte // CBOR
	COSE        []byte
	UserHandle  []byte
	AfterSign   func(authData, clientData, sig []byte) (a, c, s []byte)
	Outer       map[string]any // more fields beside id and response
	device      *Device
	registering bool
}

func (d *Device) answer(kind, rpID, origin string, challenge []byte) *Answer {
	return &Answer{
		Client: map[string]any{"type": kind, "challenge": b64(challenge), "origin": origin, "crossOrigin": false},
		RPID:   rpID, Flags: d.Flags, Counter: d.Counter, ID: d.ID, Format: "none", Statement: []byte{0xa0}, COSE: d.cose, device: d,
	}
}

// Create is an answer to navigator.credentials.create.
func (d *Device) Create(rpID, origin string, challenge []byte) *Answer {
	a := d.answer("webauthn.create", rpID, origin, challenge)
	a.registering = true
	return a
}

// Get is an answer to navigator.credentials.get.
func (d *Device) Get(rpID, origin string, challenge []byte) *Answer {
	return d.answer("webauthn.get", rpID, origin, challenge)
}

// Body is the answer as the page sends it.
func (a *Answer) Body() []byte {
	client := a.RawClient
	if client == nil {
		client = mustJSON(a.Client)
	}
	h := sha256.Sum256([]byte(a.RPID))
	auth := append(slices.Clone(h[:]), a.Flags)
	response := map[string]any{}
	if a.registering {
		auth[32] |= hasKey
		auth = binary.BigEndian.AppendUint32(auth, a.Counter)
		auth = append(auth, a.device.Model[:]...)
		auth = binary.BigEndian.AppendUint16(auth, uint16(len(a.ID))) //nolint:gosec // a test's ID is short
		auth = append(append(auth, a.ID...), a.COSE...)
		o := []byte{0xa3}
		o = append(append(o, text("fmt")...), text(a.Format)...)
		o = append(append(o, text("attStmt")...), a.Statement...)
		o = append(append(o, text("authData")...), blob(auth)...)
		response["attestationObject"] = b64(o)
	} else {
		auth = binary.BigEndian.AppendUint32(auth, a.Counter)
		sig := a.device.sign(auth, client)
		if a.AfterSign != nil {
			auth, client, sig = a.AfterSign(auth, client, sig)
		}
		response["authenticatorData"], response["signature"] = b64(auth), b64(sig)
		if a.UserHandle != nil {
			response["userHandle"] = b64(a.UserHandle)
		}
	}
	response["clientDataJSON"] = b64(client)
	out := map[string]any{"id": b64(a.ID), "rawId": b64(a.ID), "type": "public-key", "response": response}
	maps.Copy(out, a.Outer)
	return mustJSON(out)
}

func (d *Device) sign(auth, client []byte) []byte {
	h := sha256.Sum256(client)
	msg := append(slices.Clone(auth), h[:]...)
	var opts crypto.SignerOpts = crypto.Hash(0)
	if _, ok := d.signer.(ed25519.PrivateKey); !ok {
		sum := sha256.Sum256(msg)
		msg, opts = sum[:], crypto.SHA256
	}
	sig, err := d.signer.Sign(rand.Reader, msg, opts)
	if err != nil {
		panic(err)
	}
	return sig
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

type pair struct {
	key   int
	value any // int or []byte
}

func coseMap(pairs ...pair) []byte {
	out := []byte{0xa0 | byte(len(pairs))} //nolint:gosec // a key has at most five
	for _, p := range pairs {
		out = append(out, number(p.key)...)
		switch v := p.value.(type) {
		case int:
			out = append(out, number(v)...)
		case []byte:
			out = append(out, blob(v)...)
		}
	}
	return out
}

func number(n int) []byte {
	if n < 0 {
		return head(1, -1-n)
	}
	return head(0, n)
}
func text(s string) []byte { return append(head(3, len(s)), s...) }
func blob(b []byte) []byte { return append(head(2, len(b)), b...) }

func head(major byte, n int) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)} //nolint:gosec // below 24
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	default:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)} //nolint:gosec // a test's values are short
	}
}
