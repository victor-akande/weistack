// Package passkey checks what a browser returns when a person registers
// or uses a passkey (WebAuthn Level 3). It makes the checks that approvals
// rest on itself, and leaves the signature and the encodings to a library,
// no type of which leaves this package.
package passkey

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"

	"github.com/victor-akande/weistack/internal/core/approval"
)

// MaxBody is the most bytes of a browser's answer that are read.
const MaxBody = 32 << 10

const (
	maxKeyID   = 1023 // WebAuthn's own limit
	minRSABits = 2048
)

// Algorithms are the COSE algorithms accepted, the preferred one first:
// ES256, EdDSA with Ed25519, and RS256.
func Algorithms() []int64 {
	return []int64{int64(webauthncose.AlgES256), int64(webauthncose.AlgEdDSA), int64(webauthncose.AlgRS256)}
}

// Key is a registered passkey. It holds no secret.
type Key struct {
	ID        []byte
	PublicKey []byte // a COSE key
	Algorithm int64
	Counter   uint32
	// Synced is true for a passkey that its provider may copy to other
	// devices. It never changes. BackedUp says whether it has been.
	Synced   bool
	BackedUp bool
	// Model is the AAGUID, the same for every passkey of one kind of device
	// or password manager, and Attachment where the passkey was when it was
	// last used. Both only help a person to tell passkeys apart: no signature
	// proves them. They are "" when the device or the browser did not say.
	Model      string
	Attachment string
}

// Step names the check that failed. It is for the log: a person or a
// client is told only that the passkey was not accepted.
type Step string

// The steps.
const (
	StepBody        Step = "body"
	StepType        Step = "type"
	StepChallenge   Step = "challenge"
	StepOrigin      Step = "origin"
	StepFramed      Step = "framed"
	StepRPID        Step = "rp_id"
	StepPresent     Step = "user_present"
	StepVerified    Step = "user_verified"
	StepAttestation Step = "attestation"
	StepAlgorithm   Step = "algorithm"
	StepKey         Step = "key"
	StepKnown       Step = "known_key"
	StepUser        Step = "user"
	StepSignature   Step = "signature"
	StepCounter     Step = "counter"
	StepSynced      Step = "synced"
)

// Error is a refusal. It never wraps the library's error, whose text can
// hold the challenge.
type Error struct{ Step Step }

func (e *Error) Error() string { return "the passkey was not accepted: " + string(e.Step) }

// Suspend reports whether err says that the passkey may have been copied.
// The caller must stop accepting it. Only an answer with a good signature
// gives such an error, so nobody else can have a passkey suspended.
func Suspend(err error) bool {
	var e *Error
	return errors.As(err, &e) && (e.Step == StepCounter || e.Step == StepSynced)
}

// OldCounter reports whether the counter is the only thing wrong: it is not
// higher than that of an answer from before.
func OldCounter(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Step == StepCounter
}

func refuse(s Step) error { return &Error{Step: s} }

// clientData is what the browser says it signed for.
type clientData struct {
	kind      string
	challenge []byte
	origin    string
	framed    bool
}

// parseClientData is strict, because encoding/json takes the last of two
// equal names and does not mind their case.
func parseClientData(b []byte) (clientData, error) {
	var c clientData
	if dup, ok := approval.DuplicateKeys(b); dup || !ok {
		return c, refuse(StepBody)
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &fields) != nil {
		return c, refuse(StepBody)
	}
	var challenge string
	for name, to := range map[string]*string{"type": &c.kind, "challenge": &challenge, "origin": &c.origin} {
		if v, ok := fields[name]; !ok || json.Unmarshal(v, to) != nil {
			return c, refuse(StepBody)
		}
	}
	var err error
	if c.challenge, err = base64.RawURLEncoding.Strict().DecodeString(challenge); err != nil {
		return c, refuse(StepBody)
	}
	if v, ok := fields["crossOrigin"]; ok && string(v) != "false" {
		c.framed = true
	}
	if _, ok := fields["topOrigin"]; ok {
		c.framed = true
	}
	return c, nil
}

func (c clientData) check(kind protocol.CeremonyType, origin string, challenge []byte) error {
	switch {
	case c.kind != string(kind):
		return refuse(StepType)
	case len(challenge) != challengeSize || subtle.ConstantTimeCompare(c.challenge, challenge) != 1:
		return refuse(StepChallenge)
	case origin == "" || c.origin != origin:
		return refuse(StepOrigin)
	case c.framed:
		return refuse(StepFramed)
	}
	return nil
}

// checkBody refuses what the library would read in its own way.
func checkBody(body []byte) error {
	if len(body) > MaxBody {
		return refuse(StepBody)
	}
	if dup, ok := approval.DuplicateKeys(body); dup || !ok {
		return refuse(StepBody)
	}
	return nil
}

func checkFlags(rpID string, d *protocol.AuthenticatorData) error {
	switch {
	case !bytes.Equal(d.RPIDHash, hash(rpID)):
		return refuse(StepRPID)
	case !d.Flags.HasUserPresent():
		return refuse(StepPresent)
	case !d.Flags.HasUserVerified():
		return refuse(StepVerified)
	case d.Flags.HasBackupState() && !d.Flags.HasBackupEligible():
		return refuse(StepSynced)
	}
	return nil
}

// Registration is a browser's answer to navigator.credentials.create.
type Registration struct {
	client clientData
	parsed *protocol.ParsedCredentialCreationData
}

// ParseRegistration reads an answer. Nothing in it is checked yet.
func ParseRegistration(body []byte) (*Registration, error) {
	if err := checkBody(body); err != nil {
		return nil, err
	}
	p, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		return nil, refuse(StepBody)
	}
	c, err := parseClientData(p.Raw.AttestationResponse.ClientDataJSON)
	if err != nil {
		return nil, err
	}
	return &Registration{client: c, parsed: p}, nil
}

// Challenge is the challenge that the answer claims to be for.
func (r *Registration) Challenge() []byte { return bytes.Clone(r.client.challenge) }

// Verify checks the answer and returns the new passkey. challenge is the
// one the server gave out, and known reports the passkeys it has.
func (r *Registration) Verify(rpID, origin string, challenge []byte, known func(id []byte) bool) (Key, error) {
	return r.verify(rpID, origin, challenge, known)
}

func (r *Registration) verify(rpID, origin string, challenge []byte, known func(id []byte) bool) (Key, error) {
	if err := r.client.check(protocol.CreateCeremony, origin, challenge); err != nil {
		return Key{}, err
	}
	att := &r.parsed.Response.AttestationObject
	if err := checkFlags(rpID, &att.AuthData); err != nil {
		return Key{}, err
	}
	// Before the library's Verify, so that input from outside never
	// reaches its code for the other formats.
	if att.Format != string(protocol.AttestationFormatNone) || len(att.AttStatement) != 0 || len(att.SubStatements) != 0 {
		return Key{}, refuse(StepAttestation)
	}
	id := att.AuthData.AttData.CredentialID
	if len(id) == 0 || len(id) > maxKeyID || !bytes.Equal(id, r.parsed.RawID) {
		return Key{}, refuse(StepKey)
	}
	alg, err := checkKey(att.AuthData.AttData.CredentialPublicKey)
	if err != nil {
		return Key{}, err
	}
	if known(id) {
		return Key{}, refuse(StepKnown)
	}
	if err := r.library(rpID, origin, challenge, true); err != nil {
		return Key{}, err
	}
	return Key{
		ID:        bytes.Clone(id),
		PublicKey: bytes.Clone(att.AuthData.AttData.CredentialPublicKey),
		Algorithm: alg,
		Counter:   att.AuthData.Counter,
		Synced:    att.AuthData.Flags.HasBackupEligible(),
		BackedUp:  att.AuthData.Flags.HasBackupState(),

		Model:      modelOf(att.AuthData.AttData.AAGUID),
		Attachment: string(r.parsed.AuthenticatorAttachment), // one of the two, or ""
	}, nil
}

func (r *Registration) library(rpID, origin string, challenge []byte, verified bool) error {
	params := make([]protocol.CredentialParameter, 0, len(Algorithms()))
	for _, a := range Algorithms() {
		params = append(params, protocol.CredentialParameter{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.COSEAlgorithmIdentifier(a)})
	}
	_, err := r.parsed.Verify(base64.RawURLEncoding.EncodeToString(challenge), rpID, []string{origin}, nil, nil,
		protocol.TopOriginExplicitVerificationMode, false, verified, true, nil, params, protocol.AttestationPolicy{}, protocol.SignaturePolicy{})
	if err != nil {
		return refuse(StepAttestation)
	}
	return nil
}

// checkKey accepts the three algorithms, each with the key it is for.
func checkKey(cose []byte) (alg int64, err error) {
	k, err := webauthncose.ParsePublicKey(cose)
	if err != nil {
		return 0, refuse(StepAlgorithm)
	}
	ok := false
	switch k := k.(type) {
	case webauthncose.EC2PublicKeyData:
		alg = k.Algorithm
		ok = alg == int64(webauthncose.AlgES256) && k.Curve == int64(webauthncose.P256)
	case webauthncose.OKPPublicKeyData:
		alg = k.Algorithm
		ok = alg == int64(webauthncose.AlgEdDSA) && k.Curve == int64(webauthncose.Ed25519)
	case webauthncose.RSAPublicKeyData:
		alg = k.Algorithm
		ok = alg == int64(webauthncose.AlgRS256) && bitLen(k.Modulus) >= minRSABits
	}
	if !ok || !slices.Contains(Algorithms(), alg) {
		return 0, refuse(StepAlgorithm)
	}
	return alg, nil
}

// Assertion is a browser's answer to navigator.credentials.get.
type Assertion struct {
	client clientData
	parsed *protocol.ParsedCredentialAssertionData
}

// ParseAssertion reads an answer. Nothing in it is checked yet.
func ParseAssertion(body []byte) (*Assertion, error) {
	if err := checkBody(body); err != nil {
		return nil, err
	}
	p, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return nil, refuse(StepBody)
	}
	c, err := parseClientData(p.Raw.AssertionResponse.ClientDataJSON)
	if err != nil {
		return nil, err
	}
	return &Assertion{client: c, parsed: p}, nil
}

// Challenge is the challenge that the answer claims to be for.
func (a *Assertion) Challenge() []byte { return bytes.Clone(a.client.challenge) }

// KeyID is the passkey that the answer claims to be from.
func (a *Assertion) KeyID() []byte { return bytes.Clone(a.parsed.RawID) }

// Verify checks the answer against the passkey k, and returns k with its
// new counter, backup state and attachment, which the caller must store. challenge is
// the one the server gave out for exactly this decision, and user is the
// server's random user handle. When Suspend(err), k must not be used again.
func (a *Assertion) Verify(rpID, origin string, challenge, user []byte, k Key) (Key, error) {
	return a.verify(rpID, origin, challenge, user, k)
}

func (a *Assertion) verify(rpID, origin string, challenge, user []byte, k Key) (Key, error) {
	if err := a.client.check(protocol.AssertCeremony, origin, challenge); err != nil {
		return Key{}, err
	}
	if len(k.ID) == 0 || !bytes.Equal(a.parsed.RawID, k.ID) {
		return Key{}, refuse(StepKnown)
	}
	// A browser may leave the handle out when it was given a list of
	// passkeys, as here.
	if h := a.parsed.Response.UserHandle; len(h) > 0 && !bytes.Equal(h, user) {
		return Key{}, refuse(StepUser)
	}
	d := &a.parsed.Response.AuthenticatorData
	if err := checkFlags(rpID, d); err != nil {
		return Key{}, err
	}
	if alg, err := checkKey(k.PublicKey); err != nil || alg != k.Algorithm {
		return Key{}, refuse(StepAlgorithm)
	}
	if err := a.library(rpID, origin, challenge, k, true); err != nil {
		return Key{}, err
	}
	// Only now, with a good signature, does the answer say anything about
	// the passkey itself.
	if d.Flags.HasBackupEligible() != k.Synced {
		return Key{}, refuse(StepSynced)
	}
	if (d.Counter != 0 || k.Counter != 0) && d.Counter <= k.Counter {
		return Key{}, refuse(StepCounter)
	}
	k.Counter, k.BackedUp, k.Attachment = d.Counter, d.Flags.HasBackupState(), string(a.parsed.AuthenticatorAttachment)
	return k, nil
}

// Counter is the signature counter of the answer. It says nothing before
// Verify has found the signature good.
func (a *Assertion) Counter() uint32 { return a.parsed.Response.AuthenticatorData.Counter }

func (a *Assertion) library(rpID, origin string, challenge []byte, k Key, verified bool) error {
	err := a.parsed.Verify(base64.RawURLEncoding.EncodeToString(challenge), rpID, "", []string{origin}, nil, nil,
		protocol.TopOriginExplicitVerificationMode, false, verified, true, k.PublicKey, protocol.SignaturePolicy{})
	if err != nil {
		return refuse(StepSignature)
	}
	return nil
}
