package server

import (
	"context"
	"fmt"
	"net/http"
	"reflect"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// A request refused before its service's router runs (a failed
// signature or token, an injected fault) never reaches the route's
// reqctx.Op, so its event would name no operation. Each service's routes
// are mapped to their operation once, when the service is mounted, and a
// refused request looks its route up instead: the event then says
// "ListSecrets, denied by authentication", not only a method and a path.
//
// The table is built by running each route's middleware, never its
// handler, on a request with no credentials or gate: reqctx.Op and
// authz.Service only record a name there. A route that sets its
// operation in its handler (OBS, the batch actions) maps to none.

// routeOp is what a route records before its handler runs.
type routeOp struct {
	operation string
	service   string       // the authz.ServiceOptions.Name, for the trace catalogue
	actions   []string     // the IAM actions its authz.Action middleware names
	body      reflect.Type // what its handler decodes the request body into, or nil
}

// routeOps maps "METHOD pattern" to the route's operation.
type routeOps map[string]routeOp

// mapRouteOps returns the operations of router's routes, or nil when it
// is not a chi router.
func mapRouteOps(router http.Handler) routeOps {
	routes, ok := router.(chi.Routes)
	if !ok {
		return nil
	}
	ops := routeOps{}
	stop := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	// Only an invalid method fails the walk, and chi refuses one when the
	// route is added, so whatever was mapped stands.
	_ = chi.Walk(routes, func(method, pattern string, _ http.Handler, mws ...func(http.Handler) http.Handler) error {
		info := &reqctx.Info{}
		r, err := http.NewRequestWithContext(reqctx.With(context.Background(), info), method, "/", http.NoBody)
		if err != nil {
			return fmt.Errorf("probing %s %s: %w", method, pattern, err)
		}
		chain(stop, mws...).ServeHTTP(discard{}, r)
		if op := info.Operation(); op != "" {
			d := info.Draft()
			ops[method+" "+pattern] = routeOp{operation: op, service: d.AuthzService, actions: d.Actions, body: info.DeclaredBody(op)}
		}
		return nil
	})
	return ops
}

// nameRoute records on r's event the route, project and operation r
// would have run, for a request refused before the service's router.
func (s *Server) nameRoute(m *mounted, r *http.Request) {
	mux, ok := m.handler.(*chi.Mux)
	if !ok {
		return
	}
	rctx := chi.NewRouteContext()
	pattern := mux.Find(rctx, r.Method, r.URL.Path)
	if pattern == "" {
		return
	}
	info := reqctx.From(r.Context())
	info.SetRoute(pattern, rctx.URLParam("project_id"))
	if op, ok := m.ops[r.Method+" "+pattern]; ok && info.Operation() == "" {
		info.SetOperation(op.operation)
		info.SetAuthzService(op.service)
	}
}

// discard is a ResponseWriter that keeps nothing.
type discard struct{}

func (discard) Header() http.Header         { return http.Header{} }
func (discard) Write(p []byte) (int, error) { return len(p), nil }
func (discard) WriteHeader(int)             {}
