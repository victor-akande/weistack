package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/authority"
	"github.com/victor-akande/weistack/internal/passkey"
)

// The page where a person makes a passkey. Only a code from weistack
// approvals enroll, or recover, starts it: those change files that an
// administrator's key does not reach. The steps are:
//
//	start    the code and a name
//	confirm  a signature of a passkey that approves here already, if any
//	create   the new passkey
//	check    a first signature of it, which registers it
//
// Each answer but the last is what to do next, with a challenge that is
// only good for that step of that enrolment. It counts as long as a code
// does, so that a person who was slow, or whose phone did not connect, can
// try the step again. Every step ends with the code, so that a person does
// not go on to make a passkey that cannot be added any more.

var enrollTemplate = template.Must(template.New("enroll.html").ParseFS(pageFiles, "page/enroll.html"))

// passkeyEnroller is a passkeySource that can register passkeys.
type passkeyEnroller interface {
	passkeySource
	Redeem(code, page string) (authority.Invitation, error)
	Activate(invitation string, by []byte, key passkey.Key, label string) (authority.Passkey, error)
}

// Steps that a signature answers.
const (
	stepConfirm = "confirm"
	stepCreate  = "create"
	stepCheck   = "check"
)

// enrolling is how far one enrolment is.
type enrolling struct {
	step       string
	invitation string
	expires    time.Time // of the invitation
	approver   string
	label      string
	by         []byte      // the passkey that confirmed it
	counters   counters    // when it was asked for
	key        passkey.Key // the new one
}

// enrollTry is how long the browser waits for one try of a step: reading a
// code with a phone, and turning Bluetooth on, takes longer than a touch.
// It is less when the invitation ends before.
const enrollTry = 5 * time.Minute

// enrollLeast is what confirm and create leave of the code's time for the
// steps after them. Without it, a device could keep a passkey that WeiStack
// can no longer add.
const enrollLeast = 10 * time.Second

const nothingAdded = " No passkey was added."

var (
	errEnrollOver  = &pageError{http.StatusGone, "There is no code to use now: it was used or replaced, or its 10 minutes are over, or nearly." + nothingAdded + " Run the command again for a new one."}
	errEnrollLate  = &pageError{http.StatusGone, "This try is over, or was answered already." + nothingAdded + " Type the code again. If it is older than 10 minutes, run the command again for a new one."}
	errEnrollCode  = &pageError{http.StatusForbidden, "This is not the code that the terminal shows, or WeiStack has started again since." + nothingAdded + " Try again, or run the command again for a new code."}
	errEnrollLabel = &pageError{http.StatusConflict, "Another passkey has this name already." + nothingAdded + " Choose another name, so that you can tell them apart."}
	errEnrollKey   = &pageError{http.StatusForbidden, "This passkey cannot be used here." + nothingAdded + " Try again, with another device or browser if it goes on."}
	errEnrollOff   = &pageError{http.StatusConflict, "The approvals record of this server cannot be used now." + nothingAdded + " Its log says why."}
	errEnrollMoved = &pageError{http.StatusConflict, "The passkeys of this server changed meanwhile." + nothingAdded + " Try again."}
)

// enroller returns the source and its state, if a passkey can be added.
// That needs neither rules nor a passkey that approves.
func (p *approvalPage) enroller() (passkeyEnroller, authority.State, error) {
	src, ok := p.s.approvalSource.(passkeyEnroller)
	if !ok {
		return nil, authority.State{}, errEnrollOff
	}
	state, err := src.State()
	if err != nil { // the record is damaged
		return nil, state, errEnrollOff
	}
	return src, state, nil
}

func (p *approvalPage) showEnroll(w http.ResponseWriter, _ *http.Request) {
	if _, _, err := p.enroller(); err != nil {
		p.say(w, http.StatusConflict, "No passkey can be added now", errEnrollOff.text)
		return
	}
	p.render(w, http.StatusOK, enrollTemplate, nil)
}

// enroll serves every step.
func (p *approvalPage) enroll(ctx context.Context, step string, body []byte) (any, error) {
	src, state, err := p.enroller()
	if err != nil {
		return nil, err
	}
	switch step {
	case "start":
		return p.enrollStart(src, state, body)
	case stepConfirm:
		return p.enrollConfirm(ctx, state, body)
	case stepCreate:
		return p.enrollCreate(ctx, state, body)
	case stepCheck:
		return p.enrollCheck(ctx, src, state, body)
	}
	return nil, errPageRequest
}

func (p *approvalPage) enrollStart(src passkeyEnroller, state authority.State, body []byte) (any, error) {
	var b struct {
		Code  string `json:"code"`
		Label string `json:"label"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return nil, errPageRequest
	}
	b.Label = strings.TrimSpace(b.Label)
	if err := authority.CheckLabel(b.Label); err != nil {
		return nil, &pageError{http.StatusBadRequest, "The name cannot be used: " + err.Error() + "." + nothingAdded}
	}
	inv, err := src.Redeem(b.Code, p.name)
	switch {
	case errors.Is(err, authority.ErrInvitation):
		return nil, errEnrollOver
	case errors.Is(err, authority.ErrCode):
		return nil, errEnrollCode
	case err != nil:
		return nil, fmt.Errorf("checking the code for a passkey: %w", err)
	}
	if state.HasLabel(b.Label) {
		return nil, errEnrollLabel
	}
	e := enrolling{step: stepCreate, invitation: inv.ID, expires: inv.Expires, approver: inv.Approver, label: b.Label, counters: countersOf(state)}
	if len(state.Approvers().Active) > 0 {
		e.step = stepConfirm
	}
	return p.enrollNext(state, e)
}

// enrollAsk is what the page has to do next.
type enrollAsk struct {
	Step      string   `json:"step"`
	Challenge string   `json:"challenge"`
	RPID      string   `json:"rp_id"`
	TimeoutMS int64    `json:"timeout_ms"` // of one try
	LeftMS    int64    `json:"left_ms"`    // for all tries of this step
	Keys      []string `json:"keys"`       // to sign with, or in create the ones that exist
	// For create.
	User       string  `json:"user,omitempty"`
	UserName   string  `json:"user_name,omitempty"`
	Algorithms []int64 `json:"algorithms,omitempty"`
}

func (p *approvalPage) enrollNext(state authority.State, e enrolling) (any, error) {
	left := e.expires.Sub(p.s.now())
	if e.step != stepCheck {
		left -= enrollLeast
	}
	if left < time.Second {
		return nil, errEnrollOver
	}
	encode := base64.RawURLEncoding.EncodeToString
	ask := enrollAsk{
		Step: e.step, Challenge: encode(p.enrolments.New(e.invitation, e)), RPID: state.Site(),
		TimeoutMS: min(enrollTry, left).Milliseconds(), LeftMS: left.Milliseconds(), Keys: []string{},
	}
	switch e.step {
	case stepCheck:
		ask.Keys = []string{encode(e.key.ID)}
		return ask, nil
	case stepCreate:
		ask.User, ask.UserName, ask.Algorithms = encode(state.UserHandle), e.approver, passkey.Algorithms()
	}
	for _, k := range state.Passkeys {
		if k.Active() || e.step == stepCreate {
			ask.Keys = append(ask.Keys, encode(k.ID))
		}
	}
	return ask, nil
}

// enrollTake returns the enrolment that a challenge was given out for, if
// its invitation can still be used.
func (p *approvalPage) enrollTake(state authority.State, step string, challenge []byte) (enrolling, error) {
	e, ok := p.enrolments.Take(challenge)
	if !ok || e.step != step {
		return e, errEnrollLate
	}
	if state.Invited(e.invitation, p.s.now()) <= 0 {
		return e, errEnrollOver
	}
	return e, nil
}

func (p *approvalPage) enrollConfirm(ctx context.Context, state authority.State, body []byte) (any, error) {
	signed, err := passkey.ParseAssertion(body)
	if err != nil {
		return nil, p.refused(ctx, "enroll", err)
	}
	e, err := p.enrollTake(state, stepConfirm, signed.Challenge())
	if err != nil {
		return nil, err
	}
	k, used, err := p.signedBy(ctx, "enroll", state, e.counters, signed)
	if err != nil {
		return nil, err
	}
	if err := p.use(ctx, "enroll", used); err != nil {
		return nil, err
	}
	e.step, e.by = stepCreate, k.ID
	return p.enrollNext(state, e)
}

func (p *approvalPage) enrollCreate(ctx context.Context, state authority.State, body []byte) (any, error) {
	made, err := passkey.ParseRegistration(body)
	if err != nil {
		return nil, p.refusedKey(ctx, err)
	}
	e, err := p.enrollTake(state, stepCreate, made.Challenge())
	if err != nil {
		return nil, err
	}
	// The one that confirmed may have been revoked since.
	if len(state.Approvers().Active) > 0 && !slices.ContainsFunc(state.Passkeys, func(k authority.Passkey) bool { return k.Active() && bytes.Equal(k.ID, e.by) }) {
		return nil, errEnrollMoved
	}
	e.key, err = made.Verify(state.Site(), p.origin(state), made.Challenge(), func(id []byte) bool {
		return slices.ContainsFunc(state.Passkeys, func(k authority.Passkey) bool { return bytes.Equal(k.ID, id) })
	})
	if err != nil {
		return nil, p.refusedKey(ctx, err)
	}
	e.step = stepCheck
	return p.enrollNext(state, e)
}

func (p *approvalPage) enrollCheck(ctx context.Context, src passkeyEnroller, state authority.State, body []byte) (any, error) {
	signed, err := passkey.ParseAssertion(body)
	if err != nil {
		return nil, p.refusedKey(ctx, err)
	}
	e, err := p.enrollTake(state, stepCheck, signed.Challenge())
	if err != nil {
		return nil, err
	}
	key, err := signed.Verify(state.Site(), p.origin(state), signed.Challenge(), state.UserHandle, e.key)
	if err != nil {
		return nil, p.refusedKey(ctx, err)
	}
	k, err := src.Activate(e.invitation, e.by, key, e.label)
	switch {
	case errors.Is(err, authority.ErrInvitation):
		return nil, errEnrollOver
	case errors.Is(err, authority.ErrNotVouched):
		return nil, errEnrollMoved
	case errors.Is(err, authority.ErrLabelTaken):
		return nil, errEnrollLabel
	case err != nil:
		return nil, fmt.Errorf("registering a passkey: %w", err)
	}
	// It counts from here on. This ends what the administrator approved
	// before, without waiting for the next call.
	after, _, _, _ := p.s.approvalsNow(ctx)
	return map[string]any{
		"step": "done", "label": k.Label, "synced": k.Synced, "kept_in": passkey.Provider(k.Model),
		"first": !state.PasskeyMode, "only": len(after.Approvers().Active) == 1,
	}, nil
}

// refusedKey logs why a new passkey was not accepted.
func (p *approvalPage) refusedKey(ctx context.Context, why error) error {
	_ = p.refused(ctx, "enroll", why)
	return errEnrollKey
}
