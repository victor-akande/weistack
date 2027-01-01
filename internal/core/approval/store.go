package approval

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"
)

// Approval is one request that waits for a person, or did.
type Approval struct {
	ID       string
	State    State
	Request  Request  // Header is nil: it can hold secrets, and is in the digest
	Headers  []Header // Request.ShownHeaders
	Secrets  []string // the paths in Request.Body that are not shown
	Digest   Digest
	Rules    []string
	Targets  []Target // dependents included
	Set      Digest   // SetHash(Targets)
	Asked    Asker
	Created  time.Time
	Expires  time.Time // of the state, while pending, approved or denied
	Ended    time.Time
	Reason   string    // why it was invalidated
	Approver           // who answered
	High     bool      // a rule of the high tier names it: only a passkey approves
	Who      Approvers // whose approvals count, when Ask is called
	deciding bool      // an answer is being written to the audit log
	until    time.Duration
	index    *targetIndex  // of Targets
	seq      uint64        // the order in which approvals ended
	endedAt  time.Duration // Ended, on the clock of time awake
}

// How an approval is answered.
const (
	HowAdministrator = "administrator" // with `weistack approve`
	HowPasskey       = "passkey"       // on the approval page
)

// Approver is who answers: How, and with HowPasskey the passkey's name, its
// label, and the user of this machine that it was registered for.
type Approver struct{ How, Passkey, PasskeyLabel, PasskeyUser, PasskeyAttachment string }

// Administrator is the approver of `weistack approve`.
var Administrator = Approver{How: HowAdministrator}

// Approvers are those whose approvals count now: the administrator, or
// with Passkeys only the passkeys in Active.
type Approvers struct {
	Passkeys bool
	Active   []string
}

// Count reports whether the approval that a has still counts.
func (w Approvers) Count(a Approval) bool {
	if w.Passkeys {
		return a.How == HowPasskey && slices.Contains(w.Active, a.Passkey)
	}
	return a.How == HowAdministrator
}

// Asker says which session sent a request, for people and the audit log.
type Asker struct {
	Name        string // the user or agency
	SessionName string
	AccessKeyID string
	RootUser    string // the name of the user the root access key belongs to
	RequestID   string
	TraceID     string
}

// The kinds of Event, and the names of their audit events.
const (
	EventRequested    = "approval.requested"
	EventApproved     = "approval.approved"
	EventDenied       = "approval.denied"
	EventExpired      = "approval.expired"
	EventInvalidated  = "approval.invalidated"
	EventUsed         = "approval.used"
	EventRulesChanged = "approval.rules_changed"
	EventReset        = "approval.authority_reset"
	EventUnavailable  = "approval.unavailable"
)

// Recorder writes an approval's change to the audit log. With flush it
// returns only once the event is on disk.
type Recorder func(ctx context.Context, event string, a Approval, by Asker, flush bool) error

// Errors of a person's answer.
var (
	ErrNotFound = errors.New("no such approval")
	ErrEnded    = errors.New("the approval is not waiting any more, and nothing was decided now: weistack approvals status shows what waits")
	ErrChanged  = errors.New("the request is not the one that was shown")
	ErrRecord   = errors.New("the audit log could not be written")
	ErrHighTier = errors.New("this is a high-risk request, which only a passkey can approve")
	// ErrUnclear and ErrMissing are Describe's: a target could be more
	// than one resource, now or later, or is none.
	ErrUnclear = errors.New("the resource is not clear")
	ErrMissing = errors.New("the resource does not exist")
)

// Outcome is what Ask answers.
type Outcome int

// The outcomes.
const (
	OutcomeUsed    Outcome = iota + 1 // approved, and now spent: go on
	OutcomeNew                        // waits, as a new approval
	OutcomeWaiting                    // still waits
	OutcomeDenied                     // a person said no
	OutcomeTooMany                    // the caller's limit of waiting requests
	OutcomeFull                       // everybody's limit of them
	OutcomeFailed                     // the audit log could not be written, or the caller's root is unknown
)

// Store holds the approvals. It is safe for concurrent use.
type Store struct {
	now    func() time.Time
	awake  func(now time.Time) time.Duration
	limits Limits
	record Recorder

	mu           sync.Mutex
	last         instant
	ends, pruned uint64 // how many have ended, now and at the last prune
	byID         map[string]*Approval
	live         map[Digest]*Approval // pending, approved, or denied and not over
}

// NewStore returns an empty store.
func NewStore(now func() time.Time, limits Limits, record Recorder) *Store {
	start := now()
	return &Store{
		now: now, awake: func(t time.Time) time.Duration { return t.Sub(start) },
		limits: limits, record: record, byID: map[string]*Approval{}, live: map[Digest]*Approval{},
	}
}

// instant is a moment on both clocks. A deadline is over when either says
// so: Go measures with a clock that can stand still while the machine
// sleeps, and the wall clock can be changed.
type instant struct {
	wall  time.Time
	awake time.Duration
}

func (s *Store) instant() instant {
	t := s.now()
	return instant{t.Round(0), s.awake(t)}
}

// clockSlack is how far the wall clock may fall behind before every
// unused approval ends. Corrections of a running clock are far smaller.
var clockSlack = 2 * time.Second

func (a *Approval) over(now instant) bool {
	return !now.wall.Before(a.Expires) || now.awake >= a.until
}

func (a *Approval) expire(now instant, after time.Duration) {
	a.Expires, a.until = now.wall.Add(after), now.awake+after
}

// Limits returns the store's limits.
func (s *Store) Limits() Limits { return s.limits }

var idEncoding = base32.NewEncoding("abcdefghijkmnpqrstuvwxyz23456789").WithPadding(base32.NoPadding)

// newID is "ap-" and 16 characters: 80 random bits.
func newID() string {
	b := make([]byte, 10)
	_, _ = rand.Read(b) // it never fails
	return "ap-" + idEncoding.EncodeToString(b)
}

type noted struct {
	event string
	a     Approval
}

// sweep moves on what time has ended, and returns the events to record.
// s.mu is held.
func (s *Store) sweep(now instant) []noted {
	var out []noted
	back := !s.last.wall.IsZero() && now.wall.Sub(s.last.wall) < now.awake-s.last.awake-clockSlack
	s.last = now
	for id, a := range s.byID {
		switch a.State {
		case Pending, Approved:
			switch {
			case back:
				out = append(out, noted{EventInvalidated, s.end(a, Invalidated, now, "the clock was set back")})
			case !a.deciding && a.over(now):
				out = append(out, noted{EventExpired, s.end(a, Expired, now, "")})
			}
		case Denied:
			if a.over(now) && s.live[a.Digest] == a {
				delete(s.live, a.Digest)
			}
		}
		if !a.Ended.IsZero() && (now.wall.Sub(a.Ended) >= s.limits.KeepFor || now.awake-a.endedAt >= s.limits.KeepFor) {
			delete(s.byID, id)
		}
	}
	s.prune()
	return out
}

// end puts a in a final state, and returns it as it was then, with its
// query and targets, for the audit log and the call that used it. The
// caller prunes. s.mu is held.
func (s *Store) end(a *Approval, st State, now instant, reason string) Approval {
	a.State, a.Reason = st, reason
	if s.live[a.Digest] == a {
		delete(s.live, a.Digest)
	}
	return s.empty(a, now)
}

// empty drops what a caller could pile up in ended approvals: nobody
// answers them any more, and the audit log has the targets. s.mu is held.
func (s *Store) empty(a *Approval, now instant) Approval {
	s.ends++
	a.Ended, a.endedAt, a.seq = now.wall, now.awake, s.ends
	a.Request.Body, a.Headers = nil, nil
	was := *a
	a.Request.RawQuery, a.Targets, a.index = "", nil, nil
	return was
}

// prune drops the ended approvals beyond the limits, the oldest first.
// One that waits, can be used, or still answers "denied" is never dropped
// for another. s.mu is held.
func (s *Store) prune() {
	if s.pruned == s.ends {
		return
	}
	s.pruned = s.ends
	var ended []*Approval
	for _, a := range s.byID {
		if !a.Ended.IsZero() && s.live[a.Digest] != a {
			ended = append(ended, a)
		}
	}
	slices.SortFunc(ended, func(a, b *Approval) int { return cmp.Compare(b.seq, a.seq) })
	own, total := map[string]int{}, 0
	for _, a := range ended {
		k := a.Request.Identity.LimitKey()
		if own[k] >= s.limits.Ended || total >= s.limits.EndedTotal {
			delete(s.byID, a.ID)
			continue
		}
		own[k]++
		total++
	}
}

func (s *Store) note(ctx context.Context, by Asker, events []noted) {
	for _, n := range events {
		_ = s.record(ctx, n.event, n.a, by, false) // the recorder logs its failures
	}
}

// Sweep ends what has expired. The server calls it every second.
func (s *Store) Sweep(ctx context.Context) {
	s.mu.Lock()
	events := s.sweep(s.instant())
	s.mu.Unlock()
	s.note(ctx, Asker{}, events)
}

// Ask uses up the approval of want.Digest if there is one for its
// targets, and otherwise makes want wait. want has Request, Digest,
// Rules, Targets and Asked; Ask fills in the rest.
func (s *Store) Ask(ctx context.Context, want Approval) (Approval, Outcome) {
	if !want.Request.Identity.rooted() {
		return Approval{}, OutcomeFailed
	}
	want.Set, want.Headers, want.index = SetHash(want.Targets), want.Request.ShownHeaders(), indexOf(want.Targets)
	want.Request.Header = nil
	s.mu.Lock()
	now := s.instant()
	events := s.sweep(now)
	cur := s.live[want.Digest]
	if cur != nil && cur.State != Denied && !cur.index.covers(want.index) && (cur.State == Approved || !cur.deciding) {
		events = append(events, noted{EventInvalidated, s.end(cur, Invalidated, now, "its targets changed")})
		cur = nil
	}
	// The server ends these as soon as it sees a change. This is what
	// counts: nothing is used that was approved by who may not any more.
	if cur != nil && cur.State == Approved && !want.Who.Count(*cur) {
		events = append(events, noted{EventInvalidated, s.end(cur, Invalidated, now, "who approved it cannot approve any more")})
		cur = nil
	}
	out, a := s.ask(&want, cur, now)
	s.prune()
	s.mu.Unlock()
	s.note(ctx, want.Asked, events)

	switch out {
	case OutcomeNew:
		_ = s.record(ctx, EventRequested, a, want.Asked, false)
	case OutcomeUsed:
		// It is spent whether or not this works, so two callers can
		// never both use it.
		if err := s.record(ctx, EventUsed, a, want.Asked, true); err != nil {
			return a, OutcomeFailed
		}
	}
	return a, out
}

func (s *Store) ask(want, cur *Approval, now instant) (Outcome, Approval) {
	if cur != nil {
		switch cur.State {
		case Denied:
			return OutcomeDenied, *cur
		case Approved:
			return OutcomeUsed, s.end(cur, Used, now, "")
		default:
			return OutcomeWaiting, *cur
		}
	}
	total, own := 0, 0
	for _, a := range s.byID {
		if a.State == Pending {
			total++
			if a.Request.Identity.LimitKey() == want.Request.Identity.LimitKey() {
				own++
			}
		}
	}
	switch {
	case own >= s.limits.PerIdentity:
		return OutcomeTooMany, Approval{}
	case total >= s.limits.Total:
		return OutcomeFull, Approval{}
	}
	a := *want
	a.ID, a.State, a.Created = newID(), Pending, now.wall
	a.expire(now, s.limits.PendingFor)
	s.byID[a.ID], s.live[a.Digest] = &a, &a
	return OutcomeNew, a
}

// targetIndex answers questions about a set of targets without comparing
// each with each. It is made before the store is locked, and not changed.
type targetIndex struct {
	keys map[string]bool      // Target.key of each
	main map[[2]string]bool   // action and URN of those that are no dependents
	deps map[string][2]string // of each dependent, by key: what it goes with
}

func indexOf(ts []Target) *targetIndex {
	x := &targetIndex{keys: make(map[string]bool, len(ts)), main: map[[2]string]bool{}, deps: map[string][2]string{}}
	for _, t := range ts {
		k := t.key()
		x.keys[k] = true
		if t.dependent() {
			x.deps[k] = [2]string{t.For, t.Of}
		} else {
			x.main[[2]string{t.Action, t.URN}] = true
		}
	}
	return x
}

// holds reports whether every one of ts is in x, as the inventory has it.
func (x *targetIndex) holds(ts []Target) bool {
	return !slices.ContainsFunc(ts, func(t Target) bool { return !x.keys[t.key()] })
}

// covers reports whether an approval for x allows want: each target is in
// it, with exactly the same dependents. x may hold more targets, which a
// later check of the same request asks for.
func (x *targetIndex) covers(want *targetIndex) bool {
	for k := range want.keys {
		if !x.keys[k] {
			return false
		}
	}
	for k, of := range x.deps {
		if want.main[of] && !want.keys[k] {
			return false
		}
	}
	return true
}

// Get returns an approval.
func (s *Store) Get(id string) (Approval, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.byID[id]
	if a == nil {
		return Approval{}, false
	}
	return *a, true
}

// List returns every approval still kept, oldest first.
func (s *Store) List() []Approval {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Approval, 0, len(s.byID))
	for _, a := range s.byID {
		out = append(out, *a)
	}
	slices.SortFunc(out, func(a, b Approval) int {
		if c := a.Created.Compare(b.Created); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// Decide is a person's answer to the pending approval id, which showed
// them set. The answer counts only once it is in the audit log.
func (s *Store) Decide(ctx context.Context, id string, set Digest, approve bool, from Approver, by Asker) (Approval, error) {
	s.mu.Lock()
	events := s.sweep(s.instant())
	a := s.byID[id]
	var err error
	switch {
	case a == nil:
		err = ErrNotFound
	case a.State != Pending || a.deciding:
		err = ErrEnded
	case a.Set != set:
		err = ErrChanged
	case approve && a.High && from.How != HowPasskey:
		err = ErrHighTier
	}
	if err != nil {
		s.mu.Unlock()
		s.note(ctx, by, events)
		return Approval{}, err
	}
	a.deciding = true
	next, event := *a, EventDenied
	next.State, next.Approver = Denied, from
	if approve {
		next.State, event = Approved, EventApproved
	}
	s.mu.Unlock()
	recorded := false
	defer func() {
		if !recorded { // the recorder panicked: the approval must not wait for ever
			s.mu.Lock()
			a.deciding = false
			s.mu.Unlock()
		}
	}()
	s.note(ctx, by, events)
	recErr := s.record(ctx, event, next, by, true)
	recorded = true

	// In one step with the state, or another answer could begin between.
	s.mu.Lock()
	defer s.mu.Unlock()
	a.deciding = false
	switch {
	case a.State != Pending: // invalidated meanwhile
		return *a, ErrEnded
	case recErr != nil:
		return *a, errors.Join(ErrRecord, recErr)
	}
	now := s.instant()
	a.Approver = from
	if approve {
		a.State = Approved
		a.expire(now, s.limits.ApprovedFor)
		return *a, nil
	}
	a.State = Denied
	a.expire(now, s.limits.DeniedFor)
	return s.empty(a, now), nil
}

// Invalidate ends the unused approvals that match (all when match is
// nil), and returns how many.
func (s *Store) Invalidate(ctx context.Context, reason string, match func(Approval) bool) int {
	s.mu.Lock()
	now := s.instant()
	events := s.sweep(now)
	n := 0
	for _, a := range s.byID {
		if (a.State == Pending || a.State == Approved) && (match == nil || match(*a)) {
			events = append(events, noted{EventInvalidated, s.end(a, Invalidated, now, reason)})
			n++
		}
	}
	s.prune()
	s.mu.Unlock()
	s.note(ctx, Asker{}, events)
	return n
}
