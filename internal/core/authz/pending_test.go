package authz

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

const secretText = "the stored secret"

var testScope = store.Scope{Region: "r", ProjectID: "p", Kind: "thing"}

// planted serves handler on a route that defers its check, to a caller
// who may do everything, and returns the response, the request's audit
// draft and the log.
func planted(t *testing.T, handler http.HandlerFunc, with ...func(http.Handler) http.Handler) (*httptest.ResponseRecorder, reqctx.Draft, string) {
	t.Helper()
	if with == nil {
		with = []func(http.Handler) http.Handler{DeferAction("vpc:vpcs:create")}
	}
	r := chi.NewRouter()
	r.Use(Service(ServiceOptions{Name: "vpc", Style: apierr.StyleNested}))
	r.With(reqctx.Op("PlantedOperation")).With(with...).Post("/things", handler)
	var log strings.Builder
	g := NewGate(GateOptions{
		Principal: identity.Principal{UserID: "u"}, Provider: &fakeProvider{grants: Grants{All: true}},
		Log: slog.New(slog.NewTextHandler(&log, nil)),
	})
	info := &reqctx.Info{RequestID: "rid", Service: "vpc", Region: "r"}
	req := httptest.NewRequest(http.MethodPost, "/things", strings.NewReader(secretText))
	w := httptest.NewRecorder()
	w.Header().Set("X-Request-Id", "rid") // as the server sets it, before
	g.Serve(r, w, req.WithContext(reqctx.With(req.Context(), info)))
	return w, info.Draft(), log.String()
}

// check is what the planted handlers forget.
func check(r *http.Request) error {
	return Check(r, "vpc:vpcs:create", Resource{Type: "vpc", Path: "*"})
}

// wantUnchecked checks that a request whose handler forgot its check got
// an internal error and nothing else, was logged and will be audited.
func wantUnchecked(t *testing.T, w *httptest.ResponseRecorder, d reqctx.Draft, log string) {
	t.Helper()
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), `{"error":{"code":"`+apierr.CodeInternal+`","message":"internal error in weistack"}}`) {
		t.Errorf("answer = %d %s, want an internal error in the service's envelope", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), secretText) {
		t.Errorf("the answer leaks data: %s", w.Body)
	}
	if w.Header().Get("X-Leak") != "" || w.Header().Get("X-Request-Id") != "rid" {
		t.Errorf("headers = %v, want the server's and not the handler's", w.Header())
	}
	if d.Decision.Outcome != audit.OutcomeRefused || d.Decision.By != audit.ByUnchecked || d.Status != http.StatusInternalServerError {
		t.Errorf("audit draft = %+v", d)
	}
	if strings.Count(log, "level=ERROR") != 1 || !strings.Contains(log, "PlantedOperation") {
		t.Errorf("log = %q, want one error that names the operation", log)
	}
	if strings.Contains(log, secretText) {
		t.Errorf("the log holds data: %s", log)
	}
}

func TestForgottenCheck(t *testing.T) {
	t.Parallel()
	for name, answer := range map[string]http.HandlerFunc{
		"JSON": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Leak", secretText)
			_, _ = io.WriteString(w, `{"secret":"`+secretText+`"}`)
		},
		"status and body": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Leak", secretText)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, secretText)
		},
		"stream": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Leak", secretText)
			w.Header().Set("Content-Length", "17")
			_, _ = io.Copy(w, struct{ io.Reader }{r.Body}) // through ReadFrom, as a file
			_, _ = io.WriteString(w, secretText)
		},
		"flush": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Leak", secretText)
			if http.NewResponseController(w).Flush() == nil {
				t.Error("a response was flushed before its check")
			}
		},
		"hijack": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Leak", secretText)
			if _, _, err := http.NewResponseController(w).Hijack(); err == nil {
				t.Error("a connection was taken over before its check")
			}
		},
		"redirect": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Leak", secretText)
			w.WriteHeader(http.StatusNotModified)
		},
		"silence":               func(http.ResponseWriter, *http.Request) {},
		"a check after writing": func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, secretText); _ = check(r) },
		"another service's check": func(w http.ResponseWriter, r *http.Request) {
			_ = CheckDependency(r, "kms", "kms:cmk:createDataKey")
			_, _ = io.WriteString(w, secretText)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, d, log := planted(t, answer)
			wantUnchecked(t, w, d, log)
		})
	}
	t.Run("a route that declares nothing", func(t *testing.T) {
		t.Parallel()
		w, d, log := planted(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, secretText) }, reqctx.Op("PlantedOperation"))
		wantUnchecked(t, w, d, log)
	})
	t.Run("a check that failed", func(t *testing.T) {
		t.Parallel()
		g := NewGate(GateOptions{Principal: identity.Principal{UserID: "u"}, Provider: &fakeProvider{err: errors.New("store down")}})
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _ = check(r); _, _ = io.WriteString(w, secretText) })
		w := httptest.NewRecorder()
		g.Serve(Service(ServiceOptions{Name: "vpc"})(h), w, httptest.NewRequest(http.MethodGet, "/", nil))
		if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), secretText) {
			t.Errorf("answer = %d %s", w.Code, w.Body)
		}
	})
}

// TestForgottenCheckPanic: what a handler set before its check does not
// leave with the answer to its panic.
func TestForgottenCheckPanic(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	w.Header().Set("X-Request-Id", "rid")
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic was swallowed")
			}
		}()
		h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("X-Leak", secretText); panic("kaboom") })
		NewGate(GateOptions{}).Serve(h, w, httptest.NewRequest(http.MethodGet, "/", nil))
	}()
	if w.Header().Get("X-Leak") != "" || w.Header().Get("X-Request-Id") != "rid" {
		t.Errorf("headers = %v", w.Header())
	}
}

// TestCheckedAnswers: a request that was checked, or refused before its
// check, is answered as its handler says.
func TestCheckedAnswers(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		handler http.HandlerFunc
		with    func(http.Handler) http.Handler
		want    int
	}{
		"checked": {func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Early", "kept")
			if err := check(r); err != nil {
				t.Error(err)
			}
			w.WriteHeader(http.StatusAccepted)
			if err := http.NewResponseController(w).Flush(); err != nil {
				t.Errorf("flushing after the check: %v", err)
			}
			_, _ = io.Copy(w, strings.NewReader("body"))
		}, Defer(), http.StatusAccepted},
		"public": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Early", "kept")
			w.WriteHeader(http.StatusAccepted)
			_, _ = io.WriteString(w, "body")
		}, Public(), http.StatusAccepted},
		"the caller's own": {func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Early", "kept")
			Own(r)
			w.WriteHeader(http.StatusAccepted)
			_, _ = io.WriteString(w, "body")
		}, DeferActions("vpc:vpcs:create"), http.StatusAccepted},
		"a bad request": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Early", "kept")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "body")
		}, Defer(), http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, d, log := planted(t, c.handler, c.with)
			if w.Code != c.want || w.Body.String() != "body" || w.Header().Get("X-Early") != "kept" {
				t.Errorf("answer = %d %q %v", w.Code, w.Body, w.Header())
			}
			if d.Decision.Outcome == audit.OutcomeRefused || strings.Contains(log, "ERROR") {
				t.Errorf("decision %+v, log %q", d.Decision, log)
			}
		})
	}
}

// guardedWrites are the ways to write to a store.
var guardedWrites = map[string]func(context.Context, store.Store) error{
	"Create": func(ctx context.Context, s store.Store) error {
		_, err := s.Create(ctx, testScope, "new", nil)
		return err
	},
	"Put": func(ctx context.Context, s store.Store) error {
		_, err := s.Put(ctx, testScope, "new", nil)
		return err
	},
	"CompareAndSwap": func(ctx context.Context, s store.Store) error {
		_, err := s.CompareAndSwap(ctx, testScope, "old", 1, nil)
		return err
	},
	"Delete": func(ctx context.Context, s store.Store) error { return s.Delete(ctx, testScope, "old") },
	"Reset":  func(ctx context.Context, s store.Store) error { return s.Reset(ctx) },
	// The errors of a transaction's own writes are dropped on purpose.
	"Tx.Put": func(ctx context.Context, s store.Store) error {
		return s.UpdateTx(ctx, func(tx store.Tx) error { _, _ = tx.Put(testScope, "new", nil); return nil })
	},
	"Tx.Append": func(ctx context.Context, s store.Store) error {
		return s.UpdateTx(ctx, func(tx store.Tx) error {
			_, _ = tx.Append(testScope, func(uint64) (string, []byte, error) { return "new", nil, nil })
			return nil
		})
	},
	"Tx.Delete": func(ctx context.Context, s store.Store) error {
		return s.UpdateTx(ctx, func(tx store.Tx) error { _ = tx.Delete(testScope, "old"); return nil })
	},
}

func newGuarded(t *testing.T) (raw, guarded store.Store) {
	t.Helper()
	raw = store.NewMemory()
	t.Cleanup(func() { _ = raw.Close() })
	if _, err := raw.Create(t.Context(), testScope, "old", []byte("1")); err != nil {
		t.Fatal(err)
	}
	return raw, GuardStore(raw)
}

func ids(t *testing.T, s store.Store) string {
	t.Helper()
	recs, err := s.List(t.Context(), testScope)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range recs {
		out = append(out, r.ID+string(r.Data))
	}
	return strings.Join(out, " ")
}

func TestForgottenCheckWrites(t *testing.T) {
	t.Parallel()
	for name, write := range guardedWrites {
		for _, c := range []struct {
			name    string
			handler func(s store.Store, w http.ResponseWriter, r *http.Request)
		}{
			{"answered", func(s store.Store, w http.ResponseWriter, r *http.Request) {
				if err := write(r.Context(), s); !errors.Is(err, ErrUnchecked) {
					t.Errorf("%s: %v, want ErrUnchecked", name, err)
				}
				_, _ = io.WriteString(w, secretText)
			}},
			// The check comes, but after the write.
			{"checked too late", func(s store.Store, w http.ResponseWriter, r *http.Request) {
				_ = write(r.Context(), s)
				_ = check(r)
				_, _ = io.WriteString(w, secretText)
			}},
			// An early return skips the check of the rest.
			{"early return", func(s store.Store, _ http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					_ = write(r.Context(), s)
					return
				}
				_ = check(r)
			}},
			// The work goes on after the request.
			{"background", func(s store.Store, _ http.ResponseWriter, r *http.Request) {
				ctx, done := context.WithoutCancel(r.Context()), make(chan struct{})
				go func() { defer close(done); _ = write(ctx, s) }()
				<-done
			}},
		} {
			t.Run(name+" "+c.name, func(t *testing.T) {
				t.Parallel()
				raw, guarded := newGuarded(t)
				w, d, log := planted(t, func(w http.ResponseWriter, r *http.Request) { c.handler(guarded, w, r) })
				wantUnchecked(t, w, d, log)
				if got := ids(t, raw); got != "old1" {
					t.Errorf("the store holds %q", got)
				}
			})
		}
	}
	// The handler reports the refused write as any store failure.
	w, d, log := planted(t, func(w http.ResponseWriter, r *http.Request) {
		_, guarded := newGuarded(t)
		_, err := guarded.Create(r.Context(), testScope, "new", nil)
		apierr.Write(w, r, apierr.StyleNested, err)
	})
	wantUnchecked(t, w, d, log)
}

func TestCheckedWrites(t *testing.T) {
	t.Parallel()
	for name, write := range guardedWrites {
		raw, guarded := newGuarded(t)
		w, _, log := planted(t, func(w http.ResponseWriter, r *http.Request) {
			if err := errors.Join(check(r), write(r.Context(), guarded)); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			w.WriteHeader(http.StatusNoContent)
		})
		if w.Code != http.StatusNoContent || log != "" || ids(t, raw) == "old1" {
			t.Errorf("%s: %d, log %q, store %q", name, w.Code, log, ids(t, raw))
		}
		// Without a gate, nothing is asked.
		raw, guarded = newGuarded(t)
		if err := write(t.Context(), guarded); err != nil || ids(t, raw) == "old1" {
			t.Errorf("%s without a gate: %v, store %q", name, err, ids(t, raw))
		}
	}
	// A handler may check inside its transaction, on what it read there.
	raw, guarded := newGuarded(t)
	w, _, _ := planted(t, func(w http.ResponseWriter, r *http.Request) {
		if err := guarded.UpdateTx(r.Context(), func(tx store.Tx) error {
			if _, err := tx.Get(testScope, "old"); err != nil {
				return err
			}
			if err := check(r); err != nil {
				return err
			}
			_, err := tx.Put(testScope, "new", nil)
			return err
		}); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	if w.Code != http.StatusNoContent || ids(t, raw) != "old1 new" {
		t.Errorf("a check in a transaction = %d, store %q", w.Code, ids(t, raw))
	}
}

// A request that needs no permission still stays within its account.
func TestPublicOfAForeignProject(t *testing.T) {
	t.Parallel()
	owner := func(id, _ string) (string, bool) {
		a, ok := map[string]string{"mine": "acct", "theirs": "other"}[id]
		return a, ok
	}
	for _, admin := range []bool{true, false} {
		for project, want := range map[string]int{"mine": http.StatusOK, "theirs": http.StatusForbidden, "nobodys": http.StatusForbidden} {
			ran := false
			r := chi.NewRouter()
			r.Use(Service(ServiceOptions{Name: "cts", Style: apierr.StyleFlat}))
			r.With(reqctx.Op("UpdateConfiguration"), Public()).Put("/v3/{project_id}/configuration", func(http.ResponseWriter, *http.Request) { ran = true })
			g := NewGate(GateOptions{
				Principal: identity.Principal{UserID: "u", AccountID: "acct", Admin: admin}, Provider: &fakeProvider{},
				Log: slog.New(slog.DiscardHandler), ProjectOwner: owner,
			})
			info := &reqctx.Info{Service: "cts", Region: "r"}
			req := httptest.NewRequest(http.MethodPut, "/v3/"+project+"/configuration", nil)
			w := httptest.NewRecorder()
			g.Serve(r, w, req.WithContext(reqctx.With(req.Context(), info)))
			d := info.Draft().Decision
			if w.Code != want || ran != (want == http.StatusOK) {
				t.Errorf("admin %t, %s: %d %s, handler ran: %t", admin, project, w.Code, w.Body, ran)
			}
			if want == http.StatusForbidden && (d.Outcome != audit.OutcomeDenied || d.By != audit.ByForeignProject || !strings.Contains(w.Body.String(), "UpdateConfiguration")) {
				t.Errorf("admin %t, %s: decision %+v, %s", admin, project, d, w.Body)
			}
		}
	}
}

// A final 101 is a success, and an early answer carries headers.
func TestForgottenCheckInformational(t *testing.T) {
	t.Parallel()
	w, d, log := planted(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Leak", secretText)
		w.WriteHeader(http.StatusSwitchingProtocols)
	})
	wantUnchecked(t, w, d, log)

	var early []int
	g := NewGate(GateOptions{Provider: &fakeProvider{}, Log: slog.New(slog.DiscardHandler)})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	g.Serve(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Link", secretText)
		w.WriteHeader(http.StatusEarlyHints)
		w.WriteHeader(http.StatusNotFound)
	}), statuses{httptest.NewRecorder(), &early}, req.WithContext(reqctx.With(req.Context(), &reqctx.Info{})))
	if len(early) != 1 || early[0] != http.StatusNotFound {
		t.Errorf("statuses = %v, want only the 404", early)
	}
}

type statuses struct {
	*httptest.ResponseRecorder
	got *[]int
}

func (s statuses) WriteHeader(status int) {
	*s.got = append(*s.got, status)
	s.ResponseRecorder.WriteHeader(status)
}

// An error before the request's own check is not one that was allowed, even
// when another service's check passed.
func TestErrorAfterADependency(t *testing.T) {
	t.Parallel()
	w, d, _ := planted(t, func(w http.ResponseWriter, r *http.Request) {
		if err := CheckDependency(r, "kms", "kms:cmk:get"); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusBadRequest)
	})
	if w.Code != http.StatusBadRequest || d.Decision.Outcome != audit.OutcomeNotChecked {
		t.Errorf("%d, decision %+v; want 400 and not_checked", w.Code, d.Decision)
	}
}

// duringAllow is an approver that notes whether the gate was open while it
// decided.
type duringAllow struct {
	g    *Gate
	open bool
	err  error
}

func (a *duringAllow) Allow(context.Context, ...approval.Check) (string, error) {
	a.open = a.open || a.g.Consulted()
	return "", a.err
}

// The gate opens when both policy and the approver have answered, and only
// for a permission of the request's own service.
func TestGateOpensAfterTheApprover(t *testing.T) {
	t.Parallel()
	const own, others = "vpc:vpcs:create", "kms:cmk:get"
	item := Item{Action: own}
	dependency := Item{Action: others, Service: "kms"}
	each := func(items ...Item) func(*http.Request) error {
		return func(r *http.Request) error { _, err := CheckEach(r, items...); return err }
	}
	all := func(items ...Item) func(*http.Request) error {
		return func(r *http.Request) error { return CheckAll(r, items...) }
	}
	needed := apierr.New(http.StatusForbidden, approval.CodeNeeded, "needs approval")
	for name, c := range map[string]struct {
		check func(*http.Request) error
		opens bool
	}{
		"Check":                    {func(r *http.Request) error { return Check(r, own) }, true},
		"CheckSelfOr, itself":      {func(r *http.Request) error { return CheckSelfOr(r, "u", own) }, true},
		"CheckSelfOr, another":     {func(r *http.Request) error { return CheckSelfOr(r, "v", own) }, true},
		"Granted":                  {func(r *http.Request) error { return Granted(r, own, Resource{}, Given{}) }, true},
		"CheckEach":                {each(item, dependency), true},
		"CheckAll":                 {all(dependency, item), true},
		"CheckDependency":          {func(r *http.Request) error { return CheckDependency(r, "kms", others) }, false},
		"CheckEach, dependencies":  {each(dependency), false},
		"CheckAll, dependencies":   {all(dependency), false},
		"CheckAll, for rules only": {all(Item{Action: own, RulesOnly: true}), false},
	} {
		for answer, err := range map[string]error{"allowed": nil, "refused": needed, "failed": errors.New("the store is gone")} {
			t.Run(name+" "+answer, func(t *testing.T) {
				t.Parallel()
				a := &duringAllow{err: err}
				a.g = NewGate(GateOptions{
					Principal: identity.Principal{UserID: "u"}, Provider: &fakeProvider{grants: Grants{All: true}},
					Log: slog.New(slog.DiscardHandler), Approver: a,
				})
				r := chi.NewRouter()
				r.Use(Service(ServiceOptions{Name: "vpc", Style: apierr.StyleNested}))
				r.Post("/things", func(_ http.ResponseWriter, r *http.Request) {
					if got := c.check(r); (got == nil) != (err == nil) {
						t.Errorf("the check gave %v, want the approver's %v", got, err)
					}
				})
				req := httptest.NewRequest(http.MethodPost, "/things", http.NoBody)
				ctx := reqctx.With(req.Context(), &reqctx.Info{RequestID: "rid", Service: "vpc", Region: "r"})
				r.ServeHTTP(httptest.NewRecorder(), req.WithContext(WithGate(ctx, a.g)))
				if a.open {
					t.Error("the gate was open while the approver decided")
				}
				if want := c.opens && answer != "failed"; a.g.Consulted() != want {
					t.Errorf("open afterwards = %v, want %v", a.g.Consulted(), want)
				}
			})
		}
	}
}
