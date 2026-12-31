package store

import "context"

// Reader reads records. A Tx is one, so that code which decides from
// records can run inside the transaction that acts on the decision.
type Reader interface {
	// Get returns the record or ErrNotFound.
	Get(scope Scope, id string) (Record, error)
	// List returns every record in the scope in creation order.
	List(scope Scope) ([]Record, error)
}

// Reading returns a Reader of s outside any transaction.
func Reading(ctx context.Context, s Store) Reader { return reading{ctx, s} }

type reading struct {
	ctx context.Context //nolint:containedctx // one call's, as a Tx's is
	s   Store
}

func (r reading) Get(scope Scope, id string) (Record, error) { return r.s.Get(r.ctx, scope, id) }
func (r reading) List(scope Scope) ([]Record, error)         { return r.s.List(r.ctx, scope) }
