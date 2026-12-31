package lifecycle

import (
	"context"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// Origin is where a task came from: the request that scheduled it, and
// the project it acts in. The engine copies it into the task's system
// audit event, so the event links back to the request's.
//
// A task scheduled by a request carries that request's IDs and principal.
// A task scheduled by another task (an image's activation after its save)
// carries its parent's origin, since the engine passes the running task's
// origin to Run's context. A task scheduled with no request behind it,
// such as one Resume re-schedules after a restart, has no request IDs or
// principal: origins live in memory only, so a resumed task's event links
// to its request by resource ID and job ID instead.
type Origin struct {
	// RequestID and TraceID are the request's (reqctx.Info).
	RequestID string
	TraceID   string
	// Principal is the URN of the identity the request acted as.
	Principal string
	// AccountID is the account the principal acted for.
	AccountID string
	// Region and ProjectID are the tenant the task acts in.
	Region    string
	ProjectID string
	// unchecked says the request scheduled the task before its permission
	// was decided: the engine drops it.
	unchecked bool
}

type originKey struct{}

// withOrigin returns ctx carrying o, for the tasks a task schedules.
func withOrigin(ctx context.Context, o Origin) context.Context {
	return context.WithValue(ctx, originKey{}, o)
}

type unaskedKey struct{}

// Unasked returns ctx for a change that comes from no request, although one
// carries it out: a request that finds a resource whose time is over removes
// it. The context keeps the rest, such as the request's permission check.
func Unasked(ctx context.Context) context.Context {
	return context.WithValue(ctx, unaskedKey{}, true)
}

// OriginFrom returns the origin of a task scheduled from ctx: the request
// in ctx, or, inside a running task's Run, that task's origin. Without
// either, or with Unasked, it is empty. Chain In to name the tenant.
func OriginFrom(ctx context.Context) Origin {
	if ctx.Value(unaskedKey{}) != nil {
		return Origin{}
	}
	if info := reqctx.From(ctx); info.RequestID != "" {
		d := info.Draft()
		return Origin{
			RequestID: info.RequestID,
			TraceID:   info.TraceID,
			Principal: d.Actor.PrincipalURN,
			AccountID: d.AccountID,
			Region:    info.Region,
			ProjectID: d.ProjectID,
			unchecked: authz.Unchecked(ctx) != nil,
		}
	}
	if o, ok := ctx.Value(originKey{}).(Origin); ok {
		return o
	}
	return Origin{}
}

// In returns o acting in the given region and project; empty values keep
// what o has. Call sites pass their tenant, which a resumed task also
// knows.
func (o Origin) In(region, projectID string) Origin {
	if region != "" {
		o.Region = region
	}
	if projectID != "" {
		o.ProjectID = projectID
	}
	return o
}
