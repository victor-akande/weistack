package approval

import (
	"context"
	"encoding/hex"
	"fmt"
	"slices"

	"github.com/victor-akande/weistack/internal/core/apierr"
)

// Where is the place that a call acts in, as the gate has it. A URN has no
// project, and a service's store needs one.
type Where struct {
	AccountID, Region, ProjectID string
}

// Lister lists what a call on t also destroys, releases, attaches, makes
// or uses: everything that a person must see before the call is approved.
// It reads the call's path and body from r.
//
// An entry has the Action that would do the same by itself, or "" when
// there is none, and the URN that a check of that action names, from the
// service's own function for it. Of is copied from t.URN. A Hash stands
// for the content of something that its ID does not pin, and lets the
// call be approved, so a lister gives one only when it has found
// everything that the call names by a name, an alias or an address.
//
// When nothing goes with t, a lister says so with Nothing. An empty answer
// is taken for a mistake where t exists.
//
// The gate asks it before the handler runs, and the handler again, under
// its own lock, for Confirm. So it takes no lock.
type Lister func(ctx context.Context, w Where, r Request, t Target) ([]Target, error)

// Nothing is the answer of a lister that looked, and found that nothing
// goes with t. Confirm takes it too.
func Nothing(t Target) []Target { return []Target{{Of: t.URN, Effect: effectNothing}} }

// Listed is the answer of a lister that looked at everything and found
// these.
func Listed(t Target, found []Target) []Target {
	if len(found) == 0 {
		return Nothing(t)
	}
	return found
}

// UnlistedError is the error of a lister that could not tell what goes
// with a target. Actions are all that it may give: the call goes on if no
// rule names one of them, or the target. Dependents leaves them out.
type UnlistedError struct {
	Actions []string
	Err     error
}

func (e *UnlistedError) Error() string { return e.Err.Error() }

// Unwrap returns the lister's own error.
func (e *UnlistedError) Unwrap() error { return e.Err }

// DependentLister is a service that has listers, by the action that is
// checked. An action has one lister at most.
type DependentLister interface {
	ApprovalListers() map[string]Lister
}

// Dependents returns the function that asks listers, for CallOptions.
func Dependents(w Where, listers map[string]Lister) func(context.Context, Request, Target) ([]Target, error) {
	return func(ctx context.Context, r Request, t Target) ([]Target, error) {
		list := listers[t.Action]
		if list == nil {
			return nil, nil
		}
		out, err := list(ctx, w, r, t)
		if err != nil {
			return nil, &UnlistedError{Err: err}
		}
		if slices.ContainsFunc(out, func(d Target) bool { return d.Of != t.URN }) {
			return nil, apierr.Internal(fmt.Errorf("approval: the lister of %s gave something that goes with another target", t.Action))
		}
		return out, nil
	}
}

// HashOf is the Hash of a dependent: the SHA-256, in hex, of parts, each
// with its length before it, so that no two lists of parts are one.
func HashOf(parts ...string) string {
	h := newHasher()
	h.list(parts)
	sum := h.sum()
	return hex.EncodeToString(sum[:])
}
