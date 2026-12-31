package lifecycle

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// TestUncheckedTaskDoesNotRun: a request schedules nothing before its
// permission is decided.
func TestUncheckedTaskDoesNotRun(t *testing.T) {
	t.Parallel()
	e := New(Options{})
	schedule := func(r *http.Request) {
		e.Schedule(Task{Key: "k", Kind: "ecs.server.build", Origin: OriginFrom(r.Context()).In("r", "p"), Run: func(context.Context, error) {}})
	}
	gate := authz.NewGate(authz.GateOptions{Principal: identity.Principal{Admin: true}})
	h := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		schedule(r)
		if n := e.Pending(); n != 0 {
			t.Errorf("%d tasks scheduled before the check", n)
		}
		if err := authz.Check(r, "ecs:cloudServers:start"); err != nil {
			t.Error(err)
		}
		schedule(r)
		if n := e.Pending(); n != 1 {
			t.Errorf("%d tasks scheduled after the check, want 1", n)
		}
	})
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r = r.WithContext(reqctx.With(r.Context(), &reqctx.Info{RequestID: "rid"}))
	w := httptest.NewRecorder()
	gate.Serve(authz.Service(authz.ServiceOptions{Name: "ecs"})(h), w, r)
	if w.Code != http.StatusInternalServerError {
		t.Errorf("a request that scheduled a task before its check = %d", w.Code)
	}
}
