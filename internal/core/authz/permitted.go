package authz

import (
	"context"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/policy"
)

// Permission is what a principal's policies say of an action, before any
// particular request.
type Permission string

// The permissions.
const (
	// Allowed: allowed on every resource.
	Allowed Permission = "allowed"
	// Denied: no policy allows it, or one denies it on every resource.
	Denied Permission = "denied"
	// Depends: allowed on some resources or under some conditions only,
	// so the answer depends on the request.
	Depends Permission = "depends"
)

// Permitted is what the gate's principal may do with a in scope s: the
// same evaluation as a request's, on no particular resource.
func (g *Gate) Permitted(ctx context.Context, s Scope, a actions.Action) (Permission, error) {
	if g.foreignProject(s) {
		return Denied, nil
	}
	if g.principal.Admin && g.principal.Session == nil {
		return Allowed, nil
	}
	grants, err := g.grantsFor(ctx, s)
	if err != nil {
		return "", err
	}
	req := policy.Request{Action: a.Name, Aliases: a.Aliases, Keys: g.keys(grants.Keys)}
	out := Allowed
	if !grants.All {
		out = permission(req, grants.Sources)
	}
	if len(grants.Session) > 0 {
		out = narrower(out, permission(req, grants.Session))
	}
	return out, nil
}

// permission evaluates req against sources.
func permission(req policy.Request, sources []policy.Source) Permission {
	d := policy.Evaluate(req, sources)
	switch {
	case d.Allowed:
		if policy.DenyPossible(req, sources) {
			// A Deny that names resources or conditions may refuse the
			// action on some resources or in some requests.
			return Depends
		}
		return Allowed
	case d.Explicit && d.OnTags:
		// The Deny depends on tags, which differ by resource and request,
		// unless no Allow could apply or another Deny surely does.
		if !policy.Possible(req, sources) || policy.EvaluateUntagged(req, sources).Explicit {
			return Denied
		}
		return Depends
	case !d.Explicit && policy.Possible(req, sources):
		return Depends
	}
	return Denied
}

// narrower is the more restrictive of two permissions.
func narrower(a, b Permission) Permission {
	switch {
	case a == Denied || b == Denied:
		return Denied
	case a == Depends || b == Depends:
		return Depends
	}
	return Allowed
}
