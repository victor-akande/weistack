// Package reqctx carries per-request metadata through context.Context so
// that middleware, handlers and error writers agree on the request ID,
// target service and operation without importing each other.
package reqctx

import (
	"context"
	"reflect"
	"sync"
	"time"
)

// RollbackTimeout bounds cleanup work that undoes a failed or cancelled
// request so it survives the caller's cancellation without blocking forever.
const RollbackTimeout = 5 * time.Second

// Rollback returns a context detached from ctx's cancellation with its own
// RollbackTimeout, for undoing partial writes when a request fails or is
// cancelled. Values on ctx (such as request metadata) are preserved.
func Rollback(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), RollbackTimeout)
}

// Info describes one in-flight request. The routing fields are written
// once by the server before the handler runs; Operation may be set later
// by the handler, so it is guarded for the logging middleware to read.
type Info struct {
	// RequestID is echoed in the X-Request-Id response header.
	RequestID string
	// Service is the emulated service the request was routed to, or "".
	Service string
	// Region is the region the request addressed.
	Region string
	// EndpointRegion is Region when the host name gave it, and else "".
	EndpointRegion string
	// TraceID is the W3C trace the request belongs to: the caller's,
	// from its traceparent header, or a new one. It links an agent's own
	// traces to WeiStack's logs and audit trail.
	TraceID string
	// ParentSpanID is the caller's span from traceparent, or "".
	ParentSpanID string
	// SpanID is WeiStack's span for this request.
	SpanID string
	// TraceFlags are the caller's trace flags, "00" without traceparent.
	TraceFlags string

	mu        sync.Mutex
	operation string
	draft     Draft
	// bodyTypes are the request body types of the service's operations,
	// and bodyType the one the handler decoded.
	bodyTypes map[string]reflect.Type
	bodyType  reflect.Type
}

// SetOperation records the API operation name (for example "CreateVpc")
// for logs and metrics.
func (i *Info) SetOperation(op string) {
	i.mu.Lock()
	i.operation = op
	i.mu.Unlock()
}

// Operation returns the operation recorded by SetOperation, or "".
func (i *Info) Operation() string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.operation
}

// SetBodyTypes records the types the service's operations decode their
// request bodies into, by operation.
func (i *Info) SetBodyTypes(types map[string]reflect.Type) {
	i.mu.Lock()
	i.bodyTypes = types
	i.mu.Unlock()
}

// DeclaredBody returns the type the operation op is declared to decode
// its request body into, or nil when it takes none.
func (i *Info) DeclaredBody(op string) reflect.Type {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.bodyTypes[op]
}

// SetBodyType records the type of dst, a pointer, as the one the handler
// decodes the request body into.
func (i *Info) SetBodyType(dst any) {
	t := reflect.TypeOf(dst)
	if t == nil || t.Kind() != reflect.Pointer {
		return
	}
	i.mu.Lock()
	i.bodyType = t.Elem()
	i.mu.Unlock()
}

// BodyType returns the type the handler decoded the request body into,
// or nil.
func (i *Info) BodyType() reflect.Type {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.bodyType
}

type ctxKey struct{}

// With returns a copy of ctx carrying info.
func With(ctx context.Context, info *Info) context.Context {
	return context.WithValue(ctx, ctxKey{}, info)
}

// From returns the Info stored in ctx. It never returns nil: without a
// stored Info it returns a fresh, empty one, so callers need no nil checks.
func From(ctx context.Context) *Info {
	if info, ok := ctx.Value(ctxKey{}).(*Info); ok && info != nil {
		return info
	}
	return &Info{}
}
