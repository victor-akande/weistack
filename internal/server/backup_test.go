package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/store"
)

type fakeBackups struct {
	resetErr error
	missing  []string
}

func (fakeBackups) Write(_ context.Context, w io.Writer, allowMissing bool) error {
	what := "archive"
	if allowMissing {
		what = "archive with gaps"
	}
	_, err := io.WriteString(w, what)
	return err
}

func (b fakeBackups) BeforeReset(context.Context) (ResetBackup, error) {
	return ResetBackup{Path: "/data/backups/r", MissingCount: len(b.missing), Missing: b.missing}, b.resetErr
}

func newBackupServer(t *testing.T, b Backups) (*Server, store.Store) {
	t.Helper()
	cfg, err := config.Load(nil, func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	st := store.NewMemory()
	t.Cleanup(func() { _ = st.Close() })
	srv, err := New(Options{
		Config: cfg, ProjectID: testProject, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Store: st, Engine: lifecycle.New(lifecycle.Options{}), IDs: ids.NewSeeded(1), Backups: b,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv, st
}

func TestBackupRoute(t *testing.T) {
	t.Parallel()
	srv, _ := newBackupServer(t, fakeBackups{})
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, request(http.MethodGet, "http://localhost/_weistack/backup", ""))
	if w.Code != http.StatusOK || w.Body.String() != "archive" || w.Header().Get("Content-Type") != "application/gzip" {
		t.Fatalf("GET /_weistack/backup = %d %q %v", w.Code, w.Body.String(), w.Header())
	}
	for query, want := range map[string]string{"true": "archive with gaps", "false": "archive"} {
		w = httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, request(http.MethodGet, "http://localhost/_weistack/backup?allow_missing="+query, ""))
		if w.Code != http.StatusOK || w.Body.String() != want {
			t.Errorf("allow_missing=%s: %d %q", query, w.Code, w.Body.String())
		}
	}
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, request(http.MethodGet, "http://localhost/_weistack/backup?allow_missing=some", ""))
	if w.Code != http.StatusBadRequest {
		t.Errorf("allow_missing=some: %d %q", w.Code, w.Body.String())
	}
	// Never from another machine, even with the administrator's keys.
	w = httptest.NewRecorder()
	r := request(http.MethodGet, "http://localhost/_weistack/backup", "")
	srv.NetworkHandler().ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized && w.Code != http.StatusForbidden {
		t.Fatalf("network GET /_weistack/backup = %d", w.Code)
	}
	// Without persistence there is nothing to back up.
	plain, _ := newBackupServer(t, nil)
	w = httptest.NewRecorder()
	plain.Handler().ServeHTTP(w, request(http.MethodGet, "http://localhost/_weistack/backup", ""))
	if w.Code != http.StatusNotFound {
		t.Fatalf("GET /_weistack/backup without -persist = %d", w.Code)
	}
}

// failingBackups writes wrote and then fails.
type failingBackups struct {
	fakeBackups
	wrote string
	err   error // nil for one of its own
}

func (b failingBackups) Write(_ context.Context, w io.Writer, _ bool) error {
	if b.wrote != "" {
		_, _ = io.WriteString(w, b.wrote)
	}
	if b.err != nil {
		return b.err
	}
	return errors.New("an object is missing")
}

// TestFailedBackup: a client never takes a failed backup for a whole one.
func TestFailedBackup(t *testing.T) {
	t.Parallel()
	srv, _ := newBackupServer(t, failingBackups{})
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, request(http.MethodGet, "http://localhost/_weistack/backup", ""))
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "an object is missing") ||
		strings.Contains(w.Header().Get("Content-Type"), "gzip") || w.Header().Get("Content-Disposition") != "" {
		t.Errorf("failed at once: %d %s %v", w.Code, w.Body.String(), w.Header())
	}

	srv, _ = newBackupServer(t, failingBackups{err: ErrBackupRunning})
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, request(http.MethodGet, "http://localhost/_weistack/backup", ""))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "another backup is being made") {
		t.Errorf("while another runs: %d %s", w.Code, w.Body.String())
	}

	srv, _ = newBackupServer(t, failingBackups{wrote: "half an archive"})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	res, err := http.Get(ts.URL + "/_weistack/backup")
	if err == nil {
		_, err = io.ReadAll(res.Body)
		_ = res.Body.Close()
	}
	if err == nil {
		t.Error("failed halfway: the client saw no error")
	}
}

// TestResetSaysWhatItsBackupLacks: data that was missing before stops no reset.
func TestResetSaysWhatItsBackupLacks(t *testing.T) {
	t.Parallel()
	srv, _ := newBackupServer(t, fakeBackups{missing: []string{"the object a"}})
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, request(http.MethodPost, "http://localhost/_weistack/reset", ""))
	const want = `{"status":"reset","cancelled_tasks":0,"backup":"/data/backups/r","missing_count":1,"missing":["the object a"]}`
	if got := strings.TrimSpace(w.Body.String()); w.Code != http.StatusOK || got != want {
		t.Errorf("reset = %d %s", w.Code, got)
	}
}

func TestResetRefusedWithoutABackup(t *testing.T) {
	t.Parallel()
	srv, st := newBackupServer(t, fakeBackups{resetErr: errors.New("disk full")})
	scope := store.Scope{Region: "r", ProjectID: "p", Kind: "k"}
	if _, err := st.Put(context.Background(), scope, "kept", []byte("{}")); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, request(http.MethodPost, "http://localhost/_weistack/reset", ""))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("reset = %d %s", w.Code, w.Body.String())
	}
	if _, err := st.Get(context.Background(), scope, "kept"); err != nil {
		t.Fatalf("the reset wiped data it could not back up: %v", err)
	}
}
