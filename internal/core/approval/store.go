package approval

import (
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
	Digest   Digest
	Rules    []string
	Targets  []Target // dependents included
	Set      Digest   // SetHash(Targets)
	Asked    Asker
	Created  time.Time
	Expires  time.Time // of the state, while pending, approved or denied
	Ended    time.Time
	Reason   string // why it was invalidated
	How      string // how it was approved: HowAdministrator
	deciding bool   // an answer is being written to the audit log
	until    time.Duration
}

// HowAdministrator is an approval by `weistack approve`.
const HowAdministrator = "administrator"

// Asker says which session sent a request, for people and the audit log.
type Asker struct {
	Name        string // the user or agency
	SessionName string
	AccessKeyID string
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
	ErrEnded    = errors.New("the approval is not waiting any more")
	ErrChanged  = errors.New("the request is not the one that was shown")
	ErrRecord   = errors.New("the audit log could not be written")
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
	OutcomeFailed                     // the audit log could not be written
)

// Store holds the approvals. It is safe for concurrent use.
type Store struct {
	now    func() time.Time
	awake  func(now time.Time) time.Duration
	limits Limits
	record Recorder

	mu   sync.Mutex
	last instant
	byID map[string]*Approval
	live map[Digest]*Approval // pending, approved, or denied and not over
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
				s.end(a, Invalidated, now, "the clock was set back")
				out = append(out, noted{EventInvalidated, *a})
			case !a.deciding && a.over(now):
				s.end(a, Expired, now, "")
				out = append(out, noted{EventExpired, *a})
			}
		case Denied:
			if a.over(now) && s.live[a.Digest] == a {
				delete(s.live, a.Digest)
			}
		}
		if !a.Ended.IsZero() && now.wall.Sub(a.Ended) >= s.limits.KeepFor {
			delete(s.byID, id)
		}
	}
	return out
}

// end puts a in a final state. s.mu is held.
func (s *Store) end(a *Approval, st State, now instant, reason string) {
	a.State, a.Ended, a.Reason = st, now.wall, reason
	a.Request.Body, a.Headers = nil, nil // nobody reads them again, and a caller could pile them up
	if s.live[a.Digest] == a {
		delete(s.live, a.Digest)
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
	want.Set, want.Headers = SetHash(want.Targets), want.Request.ShownHeaders()
	want.Request.Header = nil
	s.mu.Lock()
	now := s.instant()
	events := s.sweep(now)
	cur := s.live[want.Digest]
	if cur != nil && cur.State != Denied && !covers(cur.Targets, want.Targets) && !cur.deciding {
		s.end(cur, Invalidated, now, "its targets changed")
		events = append(events, noted{EventInvalidated, *cur})
		cur = nil
	}
	out, a := s.ask(&want, cur, now)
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
			s.end(cur, Used, now, "")
			return OutcomeUsed, *cur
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

// covers reports whether an approval for have allows want: each target is
// in it, with exactly the same dependents. have may hold more targets,
// which a later check of the same request asks for.
func covers(have, want []Target) bool {
	in := func(ts []Target, t Target) bool {
		return slices.ContainsFunc(ts, func(x Target) bool { return x.key() == t.key() })
	}
	for _, t := range want {
		if !in(have, t) {
			return false
		}
	}
	for _, t := range have {
		if t.dependent() && slices.ContainsFunc(want, func(x Target) bool { return !x.dependent() && x.Action == t.For && x.URN == t.Of }) && !in(want, t) {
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
func (s *Store) Decide(ctx context.Context, id string, set Digest, approve bool, how string, by Asker) (Approval, error) {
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
	}
	if err != nil {
		s.mu.Unlock()
		s.note(ctx, by, events)
		return Approval{}, err
	}
	a.deciding = true
	next, event := *a, EventDenied
	next.State, next.How = Denied, how
	if approve {
		next.State, event = Approved, EventApproved
	}
	s.mu.Unlock()
	s.note(ctx, by, events)

	recErr := s.record(ctx, event, next, by, true)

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
	a.How = how
	if approve {
		a.State = Approved
		a.expire(now, s.limits.ApprovedFor)
		return *a, nil
	}
	a.State, a.Ended = Denied, now.wall
	a.Request.Body, a.Headers = nil, nil
	a.expire(now, s.limits.DeniedFor)
	return *a, nil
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
			s.end(a, Invalidated, now, reason)
			events = append(events, noted{EventInvalidated, *a})
			n++
		}
	}
	s.mu.Unlock()
	s.note(ctx, Asker{}, events)
	return n
}
