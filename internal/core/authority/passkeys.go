package authority

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/passkey"
)

// Limits of passkeys and invitations.
const (
	InvitationLife = 10 * time.Minute
	maxPasskeys    = 16 // suspended ones too
	maxLabel       = 64 // bytes
	maxApprover    = 256
	codeSize       = 10 // bytes, so 80 bits
	userHandleSize = 32
)

// Errors of the changes to passkeys.
var (
	// ErrPasskeyMode is why who does not check passkeys cannot approve.
	ErrPasskeyMode = errors.New("this machine approves with passkeys, on the approval page only")
	// ErrNoPasskey: in passkey mode, and none is active.
	ErrNoPasskey = errors.New("no passkey is left that can approve: run weistack approvals recover, and make one with its code")
	// ErrNotPasskeyMode: there is nothing to recover or revoke.
	ErrNotPasskeyMode = errors.New("this machine never had a passkey: run weistack approvals enroll")
	// ErrLabelTaken: another passkey has this name.
	ErrLabelTaken = errors.New("another passkey has this name")
	// ErrInvitation: there is none, or it is over.
	ErrInvitation = errors.New("there is no invitation, or it is over: ask for a new code")
	// ErrCode: the code is wrong.
	ErrCode = errors.New("the code is wrong")
	// ErrUnknownPasskey: it is not registered, or not active.
	ErrUnknownPasskey = errors.New("this passkey is not registered here, or is not active")
	// ErrPasskeyUsed: another use of the passkey was stored first.
	ErrPasskeyUsed = errors.New("this passkey was used again meanwhile: try once more")
	// ErrNotVouched: a new passkey needs the signature of an active one.
	ErrNotVouched = errors.New("a passkey that is active already has to confirm the new one")
	errTooMany    = fmt.Errorf("there are %d passkeys already: revoke one first", maxPasskeys)
)

type passkeyStatus string

const (
	statusActive    passkeyStatus = "active"
	statusSuspended passkeyStatus = "suspended"
)

// Passkey is one registered passkey. Nothing in it is secret.
type Passkey struct {
	ID        []byte        `json:"id"`
	PublicKey []byte        `json:"public_key"` // COSE
	Algorithm int64         `json:"algorithm"`
	Counter   uint32        `json:"counter"`
	Synced    bool          `json:"synced"`
	BackedUp  bool          `json:"backed_up"`
	Label     string        `json:"label"`
	Status    passkeyStatus `json:"status"`
	// Approver is the user of this machine who approves with it.
	Approver string    `json:"approver"`
	Created  time.Time `json:"created"`
	LastUsed time.Time `json:"last_used"`
	// What the device and the browser said: see passkey.Key.
	Model      string `json:"model"`
	Attachment string `json:"attachment"` // when it was last used
}

// Active reports whether the passkey can approve.
func (p Passkey) Active() bool { return p.Status == statusActive }

// Name is a short name of the passkey, for commands and the audit log.
func (p Passkey) Name() string { return hashOf(p.ID)[:16] }

// Key is what a signature is checked with.
func (p Passkey) Key() passkey.Key {
	return passkey.Key{ID: p.ID, PublicKey: p.PublicKey, Algorithm: p.Algorithm, Counter: p.Counter, Synced: p.Synced, BackedUp: p.BackedUp, Model: p.Model, Attachment: p.Attachment}
}

// Invitation lets a person register one passkey. The code itself is only
// ever shown to them.
type Invitation struct {
	ID         string    `json:"id"`
	CodeSHA256 string    `json:"code_sha256"`
	Expires    time.Time `json:"expires"`
	Approver   string    `json:"approver"`
}

// live reports whether it can be used. One that is over in more than its
// whole life was made before the clock was set back.
func (i Invitation) live(now time.Time) bool {
	left := i.Expires.Sub(now)
	return left > 0 && left <= InvitationLife
}

// State is what is in force. The caller must not change it.
type State struct {
	// Exists: approvals were used here before. Without rules and without
	// Exists, this machine never did.
	Exists bool
	Rules  *approval.Rules // nil without rules
	Epoch  string
	// PasskeyMode: only a passkey approves. With none active, nothing does.
	PasskeyMode bool
	UserHandle  []byte
	Passkeys    []Passkey
	Invitations []Invitation
}

// Invited returns how long the invitation can still be used: 0 when it is
// over, was used, or was replaced.
func (s State) Invited(id string, now time.Time) time.Duration {
	for _, i := range s.Invitations {
		if i.ID == id && i.live(now) {
			return i.Expires.Sub(now)
		}
	}
	return 0
}

// localSite is the page's host while nobody was ever invited: there is no
// passkey and no code that it could take.
const localSite = "localhost"

// Site is the relying party ID of the passkeys, and the end of the host of the
// approval page. Its random name belongs to the user handle, and Recover makes
// a new one, so that a passkey of before is not asked for again.
func (s State) Site() string {
	if len(s.UserHandle) == 0 {
		return localSite
	}
	sum := sha256.Sum256(append([]byte("weistack site\x00"), s.UserHandle...))
	return "weistack-" + strings.ToLower(base32.StdEncoding.EncodeToString(sum[:10])) + "." + localSite
}

// Approvers are whose approvals count in this state.
func (s State) Approvers() approval.Approvers {
	w := approval.Approvers{Passkeys: s.PasskeyMode}
	for _, p := range s.Passkeys {
		if p.Active() {
			w.Active = append(w.Active, p.Name())
		}
	}
	return w
}

// Mode is the name of who approves, for commands and the health answer.
func (s State) Mode() string {
	if s.PasskeyMode {
		return modePasskey
	}
	return modeAdministrator
}

func (v verdict) state() State {
	s := State{Rules: v.rules, Epoch: v.epoch()}
	if v.rec != nil {
		s.Exists = true
		s.PasskeyMode, s.UserHandle = v.rec.Mode == modePasskey, v.rec.UserHandle
		s.Passkeys, s.Invitations = v.rec.Passkeys, v.rec.Invitations
	}
	return s
}

// passkeysFit reports whether the mode, the passkeys and the invitations
// are ones that this package writes.
func (r *record) passkeysFit() bool {
	switch r.Mode {
	case modeAdministrator:
		if len(r.Passkeys) != 0 {
			return false
		}
	case modePasskey:
		if r.Format != formatPasskeys {
			return false
		}
	default:
		return false
	}
	if len(r.UserHandle) != userHandleSize && (len(r.UserHandle) != 0 || len(r.Passkeys)+len(r.Invitations) != 0) {
		return false
	}
	if len(r.Passkeys) > maxPasskeys {
		return false
	}
	for i, p := range r.Passkeys {
		if len(p.ID) == 0 || len(p.PublicKey) == 0 || p.Algorithm == 0 || p.Created.IsZero() ||
			!plain(p.Label, maxLabel) || !plain(p.Approver, maxApprover) ||
			p.Status != statusActive && p.Status != statusSuspended ||
			p.Model != "" && !modelRE.MatchString(p.Model) ||
			p.Attachment != "" && p.Attachment != passkey.AttachedHere && p.Attachment != passkey.AttachedOther ||
			slices.ContainsFunc(r.Passkeys[:i], func(o Passkey) bool { return bytes.Equal(o.ID, p.ID) }) {
			return false
		}
	}
	for _, i := range r.Invitations {
		if !entryIDRE.MatchString(i.ID) || !sha256RE.MatchString(i.CodeSHA256) || i.Expires.IsZero() || !plain(i.Approver, maxApprover) {
			return false
		}
	}
	return true
}

var modelRE = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// HasLabel reports whether a passkey has this name already, in any case of
// the letters. A suspended one counts, because it is still in the list.
func (s State) HasLabel(label string) bool { return hasLabel(s.Passkeys, label) }

func hasLabel(ps []Passkey, label string) bool {
	return slices.ContainsFunc(ps, func(p Passkey) bool { return strings.EqualFold(p.Label, label) })
}

// plain reports whether s is a name that can be shown on one line.
func plain(s string, most int) bool {
	return s != "" && len(s) <= most && utf8.ValidString(s) && strings.TrimSpace(s) == s &&
		!strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

// inPasskeyMode is r in passkey mode with no passkey and no invitation.
func (r *record) inPasskeyMode() *record {
	out := *r
	out.Format, out.Mode = formatPasskeys, modePasskey
	out.Passkeys, out.Invitations = nil, nil
	return &out
}

func (r *record) active() int {
	n := 0
	for _, p := range r.Passkeys {
		if p.Active() {
			n++
		}
	}
	return n
}

// find returns the active passkey with this ID, or nil.
func (r *record) find(id []byte) *Passkey {
	for i := range r.Passkeys {
		if p := &r.Passkeys[i]; p.Active() && bytes.Equal(p.ID, id) {
			return p
		}
	}
	return nil
}

// dropUnvouched ends the invitations when no passkey is left to confirm a
// new one. Otherwise an invitation from before would add one without
// Recover, which ends every approval.
func (r *record) dropUnvouched() {
	if r.active() == 0 {
		r.Invitations = nil
	}
}

func (r *record) note(o Options, op, detail string) {
	r.Journal = append(r.Journal, newEntry(o.now(), op, detail))
}

// hashOfCode is what is kept of a code. The page has a new name at each start
// of the server. So a code that a person typed while the server was down, to
// a program that had its port, is worth nothing when it is up again.
func hashOfCode(code, page string) string { return hashOf([]byte(page + "\x00" + code)) }

// invite replaces every invitation with a new one.
func (r *record) invite(o Options, approver, page string) (code string) {
	r.Format = formatPasskeys
	if len(r.UserHandle) == 0 {
		r.UserHandle = random(userHandleSize)
	}
	code = base32.StdEncoding.EncodeToString(random(codeSize)) // 16 characters
	r.Invitations = []Invitation{{
		ID: fmt.Sprintf("%x", random(8)), CodeSHA256: hashOfCode(code, page),
		Expires: o.now().UTC().Add(InvitationLife).Truncate(time.Second), Approver: approver,
	}}
	return code[:4] + "-" + code[4:8] + "-" + code[8:12] + "-" + code[12:]
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails
	return b
}

// amend changes the record in one write, under the lock. When what returns
// an error, save says whether to write all the same.
func amend(o Options, start func(Options) (func(), verdict, error), what func(r *record) (save bool, err error)) error {
	unlock, v, err := start(o)
	if err != nil {
		return err
	}
	defer unlock()
	r := *v.rec
	r.Journal, r.Passkeys, r.Invitations = slices.Clone(r.Journal), slices.Clone(r.Passkeys), slices.Clone(r.Invitations)
	save, err := what(&r)
	if !save {
		return err
	}
	if werr := writeRecord(o, &r); werr != nil {
		return errors.Join(err, werr)
	}
	afterStep(stepPasskeyRecord)
	return err
}

// existing is lockGood for a change that makes no sense on a machine
// that never had an authority.
func existing(o Options) (func(), verdict, error) {
	if o.TLSDir == "" {
		return nil, verdict{}, errNoDir
	}
	if v, _ := look(o, false); v.none {
		return nil, verdict{}, ErrNotPasskeyMode
	}
	return lockGood(o)
}

func checkApprover(approver string) error {
	if !plain(approver, maxApprover) {
		return errors.New("the approver must be the name of a user of this machine")
	}
	return nil
}

// CheckLabel reports why label cannot be the name of a passkey.
func CheckLabel(label string) error {
	if !plain(label, maxLabel) {
		return fmt.Errorf("it must be 1 to %d letters, digits, spaces or signs, and fewer in some alphabets", maxLabel)
	}
	return nil
}

// Invite makes the invitation for a new passkey, in place of any other,
// and returns its code. It changes neither the mode nor the rules. The code
// counts only on the page of that name: see hashOfCode.
func Invite(o Options, approver, page string) (code string, err error) {
	if err := checkApprover(approver); err != nil {
		return "", err
	}
	err = amend(o, begin, func(r *record) (bool, error) {
		switch {
		case r.Mode == modePasskey && r.active() == 0:
			return false, ErrNoPasskey
		case len(r.Passkeys) >= maxPasskeys:
			return false, errTooMany
		}
		code = r.invite(o, approver, page)
		r.note(o, OpPasskeyInvited, fmt.Sprintf("approver=%q", approver))
		return true, nil
	})
	if err != nil {
		return "", err
	}
	return code, nil
}

// Recover removes every passkey and invitation, ends every approval, and
// returns the code of a new invitation. The mode and the rules stay.
func Recover(o Options, approver, page string) (code string, err error) {
	if err := checkApprover(approver); err != nil {
		return "", err
	}
	err = amend(o, existing, func(r *record) (bool, error) {
		if r.Mode != modePasskey {
			return false, ErrNotPasskeyMode
		}
		removed := len(r.Passkeys)
		// Not only one more: after an old copy of the record was put
		// back, that epoch may have been used before.
		r.Epoch = max(r.Epoch+1, o.now().Unix())
		r.Passkeys, r.UserHandle = nil, nil // a new handle, and with it a new Site
		code = r.invite(o, approver, page)
		r.note(o, OpPasskeyRecovered, fmt.Sprintf("epoch=%d passkeys_removed=%d approver=%q", r.Epoch, removed, approver))
		return true, nil
	})
	if err != nil {
		return "", err
	}
	return code, nil
}

// Revoke removes the passkey with this Name. It may be the last one.
// Approvals that it gave and that are not used yet end, because the
// server asks for the passkey again when they are used.
func Revoke(o Options, name string) error {
	return amend(o, existing, func(r *record) (bool, error) {
		i := slices.IndexFunc(r.Passkeys, func(p Passkey) bool { return p.Name() == name })
		if i < 0 {
			return false, ErrUnknownPasskey
		}
		p := r.Passkeys[i]
		r.Passkeys = slices.Delete(r.Passkeys, i, i+1)
		r.dropUnvouched()
		r.note(o, OpPasskeyRevoked, fmt.Sprintf("passkey=%s label=%q left=%d", p.Name(), p.Label, r.active()))
		return true, nil
	})
}

// Redeem checks a code that a person typed. The invitation stays until
// Activate, so that a failed registration can be tried again. Wrong codes
// do not end it: with 80 random bits nobody guesses one, and with a limit
// any program on the machine could end every code before the person types it.
func (a *Authority) Redeem(code, page string) (Invitation, error) {
	code = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(code))
	sum := []byte(hashOfCode(code, page))
	var found Invitation
	err := amend(a.o, existing, func(r *record) (bool, error) {
		now := a.o.now()
		r.Invitations = slices.DeleteFunc(r.Invitations, func(i Invitation) bool { return !i.live(now) })
		if len(r.Invitations) == 0 {
			return false, ErrInvitation
		}
		for i := range r.Invitations {
			if subtle.ConstantTimeCompare([]byte(r.Invitations[i].CodeSHA256), sum) == 1 {
				found = r.Invitations[i]
				return false, nil
			}
		}
		return false, ErrCode
	})
	if errors.Is(err, ErrNotPasskeyMode) {
		err = ErrInvitation
	}
	return found, err
}

// Activate registers key with a live invitation, and uses that up. The
// caller has checked the registration, and a first signature. by is the
// ID of the active passkey that confirmed the new one; while there is an
// active one, that is necessary. The first passkey puts the machine in
// passkey mode, for good, and ends every approval.
func (a *Authority) Activate(invitation string, by []byte, key passkey.Key, label string) (Passkey, error) {
	if err := CheckLabel(label); err != nil {
		return Passkey{}, err
	}
	var p Passkey
	err := amend(a.o, existing, func(r *record) (bool, error) {
		now := a.o.now()
		i := slices.IndexFunc(r.Invitations, func(i Invitation) bool { return i.ID == invitation && i.live(now) })
		switch {
		case i < 0:
			return false, ErrInvitation
		case r.active() > 0 && r.find(by) == nil:
			return false, ErrNotVouched
		case len(r.Passkeys) >= maxPasskeys:
			return false, errTooMany
		case slices.ContainsFunc(r.Passkeys, func(p Passkey) bool { return bytes.Equal(p.ID, key.ID) }):
			return false, errors.New("this passkey is registered already")
		case hasLabel(r.Passkeys, label):
			return false, ErrLabelTaken
		}
		at := now.UTC().Truncate(time.Second)
		p = Passkey{
			ID: key.ID, PublicKey: key.PublicKey, Algorithm: key.Algorithm, Counter: key.Counter, Synced: key.Synced, BackedUp: key.BackedUp,
			Label: label, Status: statusActive, Approver: r.Invitations[i].Approver, Created: at, LastUsed: at,
			Model: key.Model, Attachment: key.Attachment,
		}
		r.Passkeys = append(r.Passkeys, p)
		r.Invitations = nil
		r.note(a.o, OpPasskeyEnrolled, fmt.Sprintf("passkey=%s label=%q synced=%t model=%q attachment=%q approver=%q", p.Name(), p.Label, p.Synced, p.Model, p.Attachment, p.Approver))
		if r.Mode != modePasskey {
			r.Mode = modePasskey
			r.Epoch++
			r.note(a.o, OpModeChanged, fmt.Sprintf("mode=%s epoch=%d", modePasskey, r.Epoch))
		}
		return true, nil
	})
	if err != nil {
		return Passkey{}, err
	}
	return p, nil
}

// Used stores what a good signature changed, as passkey.Assertion.Verify
// returned it. The signature counts only once this has returned nil.
func (a *Authority) Used(key passkey.Key) error {
	return amend(a.o, existing, func(r *record) (bool, error) {
		p := r.find(key.ID)
		switch {
		case p == nil || !bytes.Equal(p.PublicKey, key.PublicKey):
			return false, ErrUnknownPasskey
		case key.Counter <= p.Counter && (key.Counter != 0 || p.Counter != 0):
			return false, ErrPasskeyUsed
		}
		p.Counter, p.BackedUp, p.Attachment, p.LastUsed = key.Counter, key.BackedUp, key.Attachment, a.o.now().UTC().Truncate(time.Second)
		return true, nil
	})
}

// Suspend stops an active passkey that may have been copied (see
// passkey.Suspend). Only Revoke or Recover go on from there.
func (a *Authority) Suspend(id []byte, why string) error {
	return amend(a.o, existing, func(r *record) (bool, error) {
		p := r.find(id)
		if p == nil {
			return false, ErrUnknownPasskey
		}
		p.Status = statusSuspended
		r.dropUnvouched()
		r.note(a.o, OpPasskeySuspended, fmt.Sprintf("passkey=%s label=%q reason=%q", p.Name(), p.Label, why))
		return true, nil
	})
}
