package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/recorder"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
	"github.com/victor-akande/weistack/internal/core/store"
)

// forgetfulService defers every check to handlers that forget it.
type forgetfulService struct {
	store store.Store
	rec   *recorder.Recorder
}

func (*forgetfulService) Name() string    { return "vpc" }
func (*forgetfulService) Version() string { return "v1" }

func (s *forgetfulService) BindConfig(_ *inventory.Inventory, rec *recorder.Recorder) { s.rec = rec }

var forgetfulScope = store.Scope{Region: "r", ProjectID: "p", Kind: "thing"}

const forgetfulSecret = "what the store holds"

func (s *forgetfulService) Routes(r chi.Router) {
	r.Use(authz.Service(authz.ServiceOptions{Name: "vpc", Style: apierr.StyleFlat}))
	route := func(op string, h http.HandlerFunc) {
		r.With(reqctx.Op(op), authz.DeferAction("vpc:vpcs:create")).Post("/v1/"+op, h)
	}
	create := func(ctx context.Context) {
		_, _ = s.store.Create(ctx, forgetfulScope, "new", []byte("x"))
	}
	route("Write", func(w http.ResponseWriter, r *http.Request) {
		create(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})
	route("ReadJSON", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"value":"`+forgetfulSecret+`"}`)
	})
	route("ReadStream", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.Copy(w, struct{ io.Reader }{strings.NewReader(forgetfulSecret)}) // as a file
	})
	// The check is there, but one way out comes before it.
	route("WriteAndReturn", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "checked" {
			create(r.Context())
			return
		}
		if err := authz.Check(r, "vpc:vpcs:create"); err != nil {
			apierr.Write(w, r, apierr.StyleFlat, err)
			return
		}
		create(r.Context())
	})
	route("Record", func(w http.ResponseWriter, r *http.Request) {
		_ = s.rec.SetTracker(r.Context(), enforceAccount.ID, recorder.Tracker{})
		w.WriteHeader(http.StatusNoContent)
	})
}

// TestForgottenCheck: through the whole server, a handler that forgets
// its check changes nothing, tells nothing, and is logged and audited. The
// caller is the administrator, whom any check would let through.
func TestForgottenCheck(t *testing.T) {
	t.Parallel()
	for _, op := range []string{"Write", "ReadJSON", "ReadStream", "WriteAndReturn", "Record"} {
		for _, mode := range []string{config.IAMEnforce, config.IAMAccept} {
			t.Run(op+" "+mode, func(t *testing.T) {
				t.Parallel()
				raw := store.NewMemory()
				t.Cleanup(func() { _ = raw.Close() })
				var log strings.Builder
				e := newAuditEnv(t, mode, func(o *Options) {
					o.Store, o.Logger = raw, slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelError}))
					o.Services = []Service{&forgetfulService{store: authz.GuardStore(raw)}}
				})
				r := request(http.MethodPost, "http://vpc.localhost/v1/"+op, "")
				sigcheck.SignSDKHMAC(r, enforceAdmin.AccessKey, enforceAdmin.SecretKey, r.URL.Path, nil, enforceNow)
				w := httptest.NewRecorder()
				e.srv.Handler().ServeHTTP(w, r)
				ev := e.sink.last(t)
				dump, err := raw.Dump(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if mode == config.IAMAccept {
					if w.Code >= http.StatusMultipleChoices || log.Len() > 0 || ev.Decision.Outcome != audit.OutcomeNotChecked {
						t.Errorf("without a gate: %d, log %q, decision %+v", w.Code, log.String(), ev.Decision)
					}
					if writes := !strings.HasPrefix(op, "Read"); writes != (len(dump) > 0) {
						t.Errorf("without a gate the store holds %v", dump)
					}
					return
				}
				if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), forgetfulSecret) {
					t.Errorf("answer = %d %s", w.Code, w.Body)
				}
				if len(dump) > 0 {
					t.Errorf("the store holds %v", dump)
				}
				if ev.Op.Operation != op || ev.Result.Status != http.StatusInternalServerError || ev.Result.Code != apierr.CodeInternal ||
					ev.Decision.Outcome != audit.OutcomeRefused || ev.Decision.By != audit.ByUnchecked {
					t.Errorf("event = %+v", ev)
				}
				if !strings.Contains(log.String(), "did not check its permission") || !strings.Contains(log.String(), "operation="+op) {
					t.Errorf("log = %q", log.String())
				}
			})
		}
	}
}
