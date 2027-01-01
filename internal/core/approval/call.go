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
	"github.com/victor-akande/weistack/internal/core/policy"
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
	partial error           // why seen lacks what goes with one of them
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
	// Secrets are the paths in the request's body that nobody is shown.
	Secrets []string
	// Blocked is the Reason why no matching call can be approved, or "".
	Blocked string
	// Describe adds the inventory's ID, name and creation time. It must
	// not take a service's lock: Confirm runs under one. It is asked again
	// for every check that follows an approval, for that check's targets.
	Describe func(context.Context, []Target) ([]Target, error)
	// Dependents lists what else a target's action destroys, releases,
	// attaches or reaches: Action, URN, Of, Effect and Hash of each. It
	// runs for every check while there are rules. Nil has none. An error
	// refuses the call, but see UnlistedError.
	Dependents func(context.Context, Request, Target) ([]Target, error)
	// Who tells whose approvals count now. Nil is the administrator's.
	Who func() Approvers
	// Command is how the administrator approves the call.
	Command Command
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
			if un := (*UnlistedError)(nil); errors.As(err, &un) && !c.mayName(t, un.Actions) {
				// As without rules. But nothing that this request does
				// can be approved any more, as a person would not see all.
				c.partial = err
				continue
			}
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

// mayName reports whether a rule names t, or could name something that one
// of names is done to. What that is nobody knows, so a rule's resources do
// not matter. An unknown action could be anything.
func (c *Call) mayName(t Target, names []string) bool {
	return len(t.Rules) > 0 || slices.ContainsFunc(names, func(name string) bool {
		a, ok := actions.Lookup(name)
		return !ok || len(c.o.Rules.Match(c.o.Principal, a, "")) > 0
	})
}

// withRules sets the rules that name each dependent of a target of action.
func (c *Call) withRules(action string, deps []Target) ([]Target, error) {
	deps = slices.DeleteFunc(slices.Clone(deps), func(d Target) bool { return d.Effect == effectNothing })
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
	case c.partial != nil:
		return "", c.refuse(c.partial)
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
	var who Approvers
	if c.o.Who != nil {
		who = c.o.Who()
	}
	high := c.o.Rules.high(rules)
	if high && !who.Passkeys {
		return "", c.refuse(errUnavailable(ReasonHigh))
	}
	a, out := c.o.Store.Ask(ctx, Approval{
		Request: c.o.Request, Digest: c.o.Request.Digest(), Rules: rules, Targets: described, Asked: c.o.Asked,
		Secrets: c.o.Secrets, High: high, Who: who,
	})
	switch out {
	case OutcomeUsed:
		c.used = &a
		return a.ID, nil
	case OutcomeNew:
		return a.ID, c.refuse(errNeeded(a.ID, c.o.Command))
	case OutcomeWaiting:
		return a.ID, c.refuse(errWaiting(a.ID, c.o.Command))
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

// Asked reports whether there are rules that Confirm could hold ctx's
// request back for. Without, a handler need not read what only Confirm
// looks at.
func Asked(ctx context.Context) bool {
	c, _ := ctx.Value(callKey{}).(*Call)
	return c != nil
}

// Confirm compares what a handler is about to act on, read under its own
// lock and before its first write, with what the gate saw for action. If
// they differ, and the call was approved or a rule names something new,
// it returns the error to answer: a new approval, for the set as it is
// now. Without rules it does nothing.
//
// on are the URNs of the targets that the handler acts on now, as its
// checks named them; "" is the one of a check that named no resource. Each
// is looked at again, as it can have been replaced since the check. Targets
// that are not in on are left out: a handler that works through a batch may
// have deleted them. A target that no check named counts as new.
//
// dependents are all that goes with these targets, from the same function
// that lists them for the gate. Each is Of one of them.
func Confirm(ctx context.Context, action string, on []string, dependents []Target) error {
	c, _ := ctx.Value(callKey{}).(*Call)
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail != nil {
		return c.fail
	}
	if len(on) == 0 {
		return c.refuse(apierr.Internal(fmt.Errorf("approval: confirming %s without its target", action)))
	}
	now, err := c.withRules(action, dependents)
	if err != nil {
		return c.refuse(err)
	}
	mains, err := c.mainTargets(action, on)
	if err != nil {
		return c.refuse(err)
	}
	for i, d := range now {
		at := slices.Index(on, d.Of)
		if at < 0 {
			return c.refuse(apierr.Internal(fmt.Errorf("approval: %s takes along something of %q, which is not confirmed", action, d.Of)))
		}
		now[i].Of = mains[at].URN
	}
	targets := slices.Concat(mains, now)
	if c.used == nil && !slices.ContainsFunc(targets, func(t Target) bool { return !c.known[t.named()] }) {
		return nil // nothing more that a rule could name
	}
	before := c.seen
	c.seen, c.known = nil, nil
	for _, t := range before {
		if t.For != action || !slices.ContainsFunc(mains, func(m Target) bool { return m.URN == t.Of }) {
			c.see(t)
		}
	}
	_, err = c.decide(ctx, targets)
	return err
}

// mainTargets returns the target of action that each of urns names, as
// the gate saw it. One that it did not see is made now.
func (c *Call) mainTargets(action string, urns []string) ([]Target, error) {
	out := make([]Target, 0, len(urns))
	for _, urn := range urns {
		i := slices.IndexFunc(c.seen, func(t Target) bool {
			return !t.dependent() && !t.Refused && t.Action == action && (t.URN == urn || urn == "" && policy.NamesNone(t.URN))
		})
		if i >= 0 {
			out = append(out, c.seen[i])
			continue
		}
		a, ok := actions.Lookup(action)
		if !ok {
			return nil, apierr.Internal(fmt.Errorf("approval: confirming the unknown action %q", action))
		}
		out = append(out, Target{Action: action, URN: urn, Rules: c.o.Rules.Match(c.o.Principal, a, urn)})
	}
	return out, nil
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
