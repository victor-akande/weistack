package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/victor-akande/weistack/internal/core/recorder"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// readOnlyPOSTPrefixes name the operations sent as POST that change
// nothing (tag filters such as ListNatGatewayByTag, counts, queries), so
// they do not trigger a Config capture (A4).
var readOnlyPOSTPrefixes = []string{"List", "Show", "Count", "Query", "Run", "Search", "Check", "Get", "Describe"}

// newRecorder builds the Config resource recorder over the server's
// inventory. The reserved account, whose recorder alone records resources
// that belong to no account (Q8 b), is the bootstrap administrator account.
func (s *Server) newRecorder(opts Options) (*recorder.Recorder, error) {
	if opts.Store == nil {
		return nil, nil
	}
	var reserved string
	if s.dir != nil {
		reserved = s.dir.Account().ID
	}
	return recorder.New(recorder.Options{
		Store:             opts.Store,
		Source:            recorder.InventorySource(s.inventory, s.log),
		IDs:               opts.IDs,
		Logger:            s.log,
		ReservedAccountID: reserved,
		RetentionMaxDays:  s.cfg.ConfigRetentionMax,
		SweepInterval:     s.cfg.ConfigInterval,
		LifecycleDelay:    s.cfg.LifecycleDelay,
	})
}

// RunRecorder runs the Config recorder's triggers and sweep until ctx ends.
func (s *Server) RunRecorder(ctx context.Context) {
	if s.recorder != nil {
		s.recorder.Run(ctx)
	}
}

// recordConfig tells the Config recorder about every successful mutating
// service request, so it captures the change (A4). It is independent of
// the audit log: with auditing off, recording still works.
func (s *Server) recordConfig(next http.Handler) http.Handler {
	if s.recorder == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r)
		if !mutating(r.Method) || isAdminPath(r.URL.Path) {
			return
		}
		if code := sw.statusCode(); code < 200 || code > 299 {
			return
		}
		info := reqctx.From(r.Context())
		if r.Method == http.MethodPost && readOnlyOperation(info.Operation()) {
			return
		}
		s.recorder.Notify(info.RequestID)
	})
}

func readOnlyOperation(op string) bool {
	for _, p := range readOnlyPOSTPrefixes {
		if strings.HasPrefix(op, p) {
			return true
		}
	}
	return false
}

// handleConfigCapture is POST /_weistack/config/capture: one synchronous
// capture for every account with a recorder, returned when it is written,
// so tests read history without waiting on timers (A4).
func (s *Server) handleConfigCapture(w http.ResponseWriter, r *http.Request) error {
	res, err := s.recorder.CaptureAll(r.Context())
	if err != nil {
		return fmt.Errorf("config capture: %w", err)
	}
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(res)
}
