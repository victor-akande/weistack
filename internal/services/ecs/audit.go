package ecs

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// auditResource is route middleware that records, for the audit log, the
// resource a request's path names: the value of the first of params the
// matched route has. It runs after the request, so that the route's
// parameters are known, a refused request still names its resource, and
// a handler that reported the resource itself keeps it.
func auditResource(params ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				info := reqctx.From(r.Context())
				if info.Draft().ResourceID != "" {
					return
				}
				for _, p := range params {
					if id := chi.URLParam(r, p); id != "" {
						info.SetResource(id, "")
						return
					}
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// auditServers records the server a batch request names, when it names
// one; a request naming several records none, its body listing them.
func auditServers(r *http.Request, ids []string) {
	if len(ids) == 1 {
		reqctx.From(r.Context()).SetResource(ids[0], "")
	}
}
