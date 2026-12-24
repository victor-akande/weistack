package approval

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/identity"
)

// Call is one request on its way through its checks. The server makes
// one for each request while there are rules. A request uses at most one
// approval, however many checks it has and however often they run.
type Call struct {
	o CallOptions

	mu      sync.Mutex
	seen    []Target        // everything checked so far, and what goes with it
	known   map[string]bool // Target.named of each
	matched bool            // a rule names one of them
	used    *Approval       // the approval this request has spent
	fail    error           // the answer, once it is no
}

// CallOptions configure a Call.
type CallOptions struct {
	Store     *Store
	Rules     *Rules
	Principal identity.Principal
	Request   Request
	Asked     Asker
	// Blocked is the Reason why no matching call can be approved, or "".
	Blocked string
	// Describe adds the inventory's ID, name and creation time. It must
	// not take a service's lock: Confirm runs under one. It is asked again
	// for every check that follows an approval, for that check's targets.
	Describe func(context.Context, []Target) ([]Target, error)
	// Dependents lists what else a target's action destroys, releases,
	// attaches or reaches: Action, URN, Of, Effect and Hash of each. It
	// runs for every check while there are rules. Nil has none.
	Dependents func(context.Context, Request, Target) ([]Target, error)
}

// NewCall returns the call of one request.
func NewCall(o CallOptions) *Call { return &Call{o: o} }

type callKey struct{}

// With returns ctx carrying c, for Confirm.
func With(ctx context.Context, c *Call) context.Context { return context.WithValue(ctx, callKey{}, c) }

// Allow decides checks that policy has allowed. It returns the ID of the
// approval they used, "" when no rule matches, or the error to answer.
// Checks that a handler makes together must be given together, so that
// one approval lists them all.
//
// A rule matches a target, or anything that goes with it. If one does,
// the approval lists everything this request has checked so far, so that
// a person is never shown a part of it.
func (c *Call) Allow(ctx context.Context, checks ...Check) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail != nil {
		return "", c.fail
	}
	var targets []Target
	for _, ch := range checks {
		urns := ch.URNs
		if len(urns) == 0 {
			urns = []string{""}
		}
		for _, urn := range urns {
			t := Target{Action: ch.Action.Name, URN: urn, Refused: ch.Refused}
			if t.Refused { // shown with the others, and never acted on
				targets = append(targets, t)
				continue
			}
			t.Rules = c.o.Rules.Match(c.o.Principal, ch.Action, urn)
			targets = append(targets, t)
			if c.o.Dependents == nil {
				continue
			}
			more, err := c.o.Dependents(ctx, c.o.Request, t)
			if err == nil {
				more, err = c.withRules(t.Action, more)
			}
			if err != nil {
				return "", c.refuse(err)
			}
			targets = append(targets, more...)
		}
	}
	return c.decide(ctx, targets)
}

// withRules sets the rules that name each dependent of a target of action.
func (c *Call) withRules(action string, deps []Target) ([]Target, error) {
	deps = slices.Clone(deps)
	for i := range deps {
		deps[i].For = action
		if deps[i].Action == "" {
			continue
		}
		a, ok := actions.Lookup(deps[i].Action)
		if !ok {
			return nil, apierr.Internal(fmt.Errorf("approval: a dependent of %s has the unknown action %q", action, deps[i].Action))
		}
		deps[i].Rules = c.o.Rules.Match(c.o.Principal, a, deps[i].URN)
	}
	return deps, nil
}

// decide lets targets through, or asks for them and all before them.
func (c *Call) decide(ctx context.Context, targets []Target) (string, error) {
	for _, t := range targets {
		c.see(t)
	}
	if c.used == nil && !c.matched {
		return "", nil
	}
	switch {
	case c.o.Blocked != ReasonOff && !c.o.Request.Identity.rooted():
		return "", c.refuse(errUnavailable(ReasonUnavailable))
	case c.o.Blocked != "":
		return "", c.refuse(errUnavailable(c.o.Blocked))
	}
	if c.used != nil {
		// Only what is checked now: the handler may have deleted what it
		// checked before. What is not clear alone is described with it.
		described, err := c.o.Describe(ctx, slices.Clone(targets))
		if err == nil && c.used.index.holds(described) {
			return c.used.ID, nil
		}
	}
	described, err := c.o.Describe(ctx, slices.Clone(c.seen))
	switch {
	case errors.Is(err, ErrUnclear):
		return "", c.refuse(errUnavailable(ReasonUnclear))
	case errors.Is(err, ErrMissing):
		return "", c.refuse(errUnavailable(ReasonMissing))
	}
	if err != nil {
		return "", c.refuse(err)
	}
	if c.used != nil && c.used.index.holds(described) {
		return c.used.ID, nil
	}
	// An approval already spent on this request did not list all of it,
	// or something was replaced since. It stays spent.
	if limit := c.o.Store.Limits().Targets; len(c.seen) > limit {
		return "", c.refuse(errUnavailable(ReasonTargets(limit)))
	}
	var rules []string
	for _, t := range described {
		for _, id := range t.Rules {
			if !slices.Contains(rules, id) {
				rules = append(rules, id)
			}
		}
	}
	a, out := c.o.Store.Ask(ctx, Approval{
		Request: c.o.Request, Digest: c.o.Request.Digest(), Rules: rules, Targets: described, Asked: c.o.Asked,
	})
	switch out {
	case OutcomeUsed:
		c.used = &a
		return a.ID, nil
	case OutcomeNew:
		return a.ID, c.refuse(errNeeded(a.ID))
	case OutcomeWaiting:
		return a.ID, c.refuse(errWaiting(a.ID))
	case OutcomeDenied:
		return a.ID, c.refuse(errDenied(a.ID))
	case OutcomeTooMany:
		return "", c.refuse(errTooMany(c.o.Store.Limits().PerIdentity))
	case OutcomeFull:
		return "", c.refuse(errFull())
	default:
		return a.ID, c.refuse(errUnavailable(ReasonUnavailable))
	}
}

func (c *Call) refuse(err error) error {
	c.fail = err
	return err
}

// Refused returns the error that Allow or Confirm answered, or nil.
func (c *Call) Refused() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fail
}

// Confirm compares what a handler is about to act on, read under its own
// lock and before its first write, with what the gate saw for action. If
// they differ, and the call was approved or a rule names something new,
// it returns the error to answer: a new approval, for the set as it is
// now. Without rules it does nothing. dependents come from the same
// function that lists them for the gate.
func Confirm(ctx context.Context, action string, dependents []Target) error {
	c, _ := ctx.Value(callKey{}).(*Call)
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail != nil {
		return c.fail
	}
	now, err := c.withRules(action, dependents)
	if err != nil {
		return c.refuse(err)
	}
	if c.used == nil && !slices.ContainsFunc(now, func(t Target) bool { return !c.known[t.named()] }) {
		return nil // nothing more that a rule could name
	}
	// With the targets they go with, which can have been replaced too.
	var with []Target
	for _, t := range c.seen {
		if !t.dependent() && t.Action == action && slices.ContainsFunc(now, func(d Target) bool { return d.Of == t.URN }) {
			with = append(with, t)
		}
	}
	before := c.seen
	c.seen, c.known = nil, nil
	for _, t := range before {
		if t.For != action {
			c.see(t)
		}
	}
	_, err = c.decide(ctx, append(with, now...))
	return err
}

// see adds t to what the request has checked, once.
func (c *Call) see(t Target) {
	k := t.named()
	if c.known[k] {
		return
	}
	if c.known == nil {
		c.known = map[string]bool{}
	}
	c.known[k] = true
	c.seen = append(c.seen, t)
	c.matched = c.matched || len(t.Rules) > 0
}
