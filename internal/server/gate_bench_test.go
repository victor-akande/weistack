package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
)

// deferringService has one route, which checks its action itself.
type deferringService struct{}

func (deferringService) Name() string    { return "vpc" }
func (deferringService) Version() string { return "v1" }
func (deferringService) Routes(r chi.Router) {
	r.Use(authz.Service(authz.ServiceOptions{Name: "vpc"}))
	r.With(authz.DeferAction("vpc:vpcs:list")).Get("/v1/{project_id}/vpcs", func(w http.ResponseWriter, r *http.Request) {
		if err := authz.Check(r, "vpc:vpcs:list"); err != nil {
			apierr.Write(w, r, apierr.StyleFlat, err)
			return
		}
		_, _ = w.Write([]byte("{}"))
	})
}

// BenchmarkRequest is a request to a route that checks its action itself,
// through the whole server but its proxy: with a token, as signing would
// be most of the cost, and with no gate.
func BenchmarkRequest(b *testing.B) {
	for _, mode := range []string{config.IAMAccept, config.IAMEnforce} {
		b.Run(mode, func(b *testing.B) {
			e := newEnforceEnv(b, mode, func(o *Options) {
				o.Services, o.Permissions = []Service{deferringService{}}, everything{}
			})
			h := e.srv.Handler()
			r := httptest.NewRequest(http.MethodGet, "/vpc/v1/"+testProject+"/vpcs", nil)
			r.Host = "127.0.0.1"
			r.Header.Set("X-Auth-Token", goodToken)
			b.ReportAllocs()
			for b.Loop() {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != http.StatusOK {
					b.Fatal(w.Code, w.Body)
				}
			}
		})
	}
}

// everything grants every permission.
type everything struct{}

func (everything) Grants(context.Context, identity.Principal, authz.Scope) (authz.Grants, error) {
	return authz.Grants{All: true}, nil
}
