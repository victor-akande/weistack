package authz

import (
	"context"
	"errors"
	"io"
	"maps"
	"net/http"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

// A gate starts pending, and stays so until the request's permission is
// decided: by a check, or because none is needed (Public, Own, Granted).
// Nothing a route declares, or forgets to declare, ends that but the
// decision itself. While the gate is pending,
//
//   - the store refuses the request's writes (GuardStore), also those of
//     work it leaves behind, whose context still carries the gate;
//   - the request can only be answered with an error (Serve): in place of
//     anything else, body and headers, the caller gets an internal error.
//
// An error is let through because a handler may refuse a request that it
// cannot read before it knows what to check. Either event is a bug in the
// handler: it is logged with the operation, and is the request's decision
// in the audit log.

// ErrUnchecked refuses what a request does before its permission check.
var ErrUnchecked = errors.New("authz: the request's permission has not been checked")

// Serve serves r with next, under g.
func (g *Gate) Serve(next http.Handler, w http.ResponseWriter, r *http.Request) {
	r = r.WithContext(WithGate(r.Context(), g))
	pw := &pendingWriter{ResponseWriter: w, g: g, r: r}
	returned := false
	defer func() {
		if !returned && !pw.wrote && g.blocked() {
			pw.restore() // the server answers the panic
		}
	}()
	next.ServeHTTP(pw, r)
	returned = true
	// A handler that wrote nothing is answered with 200.
	pw.allows(http.StatusOK)
}

// blocked reports whether the request may not succeed: its permission is
// not decided, or it tried to write before it was.
func (g *Gate) blocked() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.consulted || g.reported
}

// undecided reports whether nothing is decided or reported yet.
func (g *Gate) undecided() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.consulted && !g.reported
}

// report records, once, that the request in ctx acted before its check.
func (g *Gate) report(ctx context.Context) {
	g.mu.Lock()
	again := g.reported
	g.reported = true
	g.mu.Unlock()
	if again {
		return
	}
	info := reqctx.From(ctx)
	info.SetDecision(audit.Decision{
		Outcome: audit.OutcomeRefused, By: audit.ByUnchecked, Detail: "the operation did not check its permission",
	})
	g.log.ErrorContext(ctx, "operation refused: it did not check its permission",
		"service", info.Service, "operation", info.Operation(), "request_id", info.RequestID)
}

// Unchecked returns ErrUnchecked, and records it, when ctx is that of a
// request whose permission is not decided. Whatever changes state outside
// the store on a request's behalf asks it first.
func Unchecked(ctx context.Context) error {
	g := GateFrom(ctx)
	if g == nil || g.Consulted() {
		return nil
	}
	g.report(ctx)
	return ErrUnchecked
}

// pendingWriter lets only errors through while its gate is pending.
type pendingWriter struct {
	http.ResponseWriter
	g *Gate
	r *http.Request
	// wrote says the response has begun, and refused that it is the
	// internal error, so that the handler's own is dropped.
	wrote, refused bool
	// before are the headers as they were when a handler could first set
	// one while the gate was pending.
	before http.Header
}

// allows reports whether the handler may write with the status. If not,
// the request has been answered.
func (w *pendingWriter) allows(status int) bool {
	switch {
	case w.wrote:
		return !w.refused
	case status < http.StatusOK && status != http.StatusSwitchingProtocols:
		// An early answer, such as 103, carries the handler's headers, and
		// the real one follows.
		return !w.g.blocked()
	case status < http.StatusBadRequest && w.g.blocked():
		w.g.report(w.r.Context())
		w.wrote, w.refused = true, true
		w.restore()
		style := apierr.StyleFlat
		if o := w.g.serviceOptions(); o != nil {
			style = o.Style
		}
		apierr.Write(w.ResponseWriter, w.r, style, apierr.Internal(ErrUnchecked))
		return false
	}
	if w.g.undecided() {
		// What another service's check decided is not this request's.
		decide(w.r, audit.Decision{Outcome: audit.OutcomeNotChecked})
	}
	w.wrote = true
	return true
}

// restore takes back the headers the handler set.
func (w *pendingWriter) restore() {
	if w.before == nil {
		return
	}
	h := w.ResponseWriter.Header()
	clear(h)
	maps.Copy(h, w.before)
}

func (w *pendingWriter) Header() http.Header {
	h := w.ResponseWriter.Header()
	if w.before == nil && !w.wrote && w.g.blocked() {
		w.before = h.Clone()
	}
	return h
}

func (w *pendingWriter) WriteHeader(status int) {
	if w.allows(status) {
		w.ResponseWriter.WriteHeader(status)
	}
}

func (w *pendingWriter) Write(p []byte) (int, error) {
	if !w.allows(http.StatusOK) {
		return 0, ErrUnchecked
	}
	return w.ResponseWriter.Write(p)
}

// ReadFrom keeps the fast path of the writer below for a streamed file.
func (w *pendingWriter) ReadFrom(src io.Reader) (int64, error) {
	if !w.allows(http.StatusOK) {
		return 0, ErrUnchecked
	}
	return io.Copy(w.ResponseWriter, src)
}

// Unwrap lets http.ResponseController reach Flush, Hijack and deadlines,
// once the handler may answer.
func (w *pendingWriter) Unwrap() http.ResponseWriter {
	if w.g.blocked() {
		return nil
	}
	return w.ResponseWriter
}

// GuardStore returns s with the writes of a request refused until its
// permission is decided. Writes with no gate in their context pass.
func GuardStore(s store.Store) store.Store { return guarded{s} }

type guarded struct{ store.Store }

func (s guarded) Create(ctx context.Context, scope store.Scope, id string, data []byte) (store.Record, error) {
	if err := Unchecked(ctx); err != nil {
		return store.Record{}, err
	}
	return s.Store.Create(ctx, scope, id, data)
}

func (s guarded) Put(ctx context.Context, scope store.Scope, id string, data []byte) (store.Record, error) {
	if err := Unchecked(ctx); err != nil {
		return store.Record{}, err
	}
	return s.Store.Put(ctx, scope, id, data)
}

func (s guarded) CompareAndSwap(ctx context.Context, scope store.Scope, id string, version uint64, data []byte) (store.Record, error) {
	if err := Unchecked(ctx); err != nil {
		return store.Record{}, err
	}
	return s.Store.CompareAndSwap(ctx, scope, id, version, data)
}

func (s guarded) Delete(ctx context.Context, scope store.Scope, id string) error {
	if err := Unchecked(ctx); err != nil {
		return err
	}
	return s.Store.Delete(ctx, scope, id)
}

func (s guarded) Reset(ctx context.Context) error {
	if err := Unchecked(ctx); err != nil {
		return err
	}
	return s.Store.Reset(ctx)
}

// UpdateTx lets fn check the permission on what it reads: only its writes
// need the decision. A refused one ends the transaction whatever fn makes
// of the error.
func (s guarded) UpdateTx(ctx context.Context, fn func(store.Tx) error) error {
	if GateFrom(ctx) == nil {
		return s.Store.UpdateTx(ctx, fn)
	}
	return s.Store.UpdateTx(ctx, func(tx store.Tx) error {
		gt := &guardedTx{Tx: tx, ctx: ctx}
		if err := fn(gt); err != nil {
			return err
		}
		return gt.refused
	})
}

type guardedTx struct {
	store.Tx
	ctx     context.Context //nolint:containedctx // one call's, as the Tx is
	refused error
}

func (t *guardedTx) unchecked() error {
	err := Unchecked(t.ctx)
	if err != nil {
		t.refused = err
	}
	return err
}

func (t *guardedTx) Put(scope store.Scope, id string, data []byte) (store.Record, error) {
	if err := t.unchecked(); err != nil {
		return store.Record{}, err
	}
	return t.Tx.Put(scope, id, data)
}

func (t *guardedTx) Append(scope store.Scope, build func(seq uint64) (id string, data []byte, err error)) (store.Record, error) {
	if err := t.unchecked(); err != nil {
		return store.Record{}, err
	}
	return t.Tx.Append(scope, build)
}

func (t *guardedTx) Delete(scope store.Scope, id string) error {
	if err := t.unchecked(); err != nil {
		return err
	}
	return t.Tx.Delete(scope, id)
}
