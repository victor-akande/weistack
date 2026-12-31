package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/recorder"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// readOnlyPOSTPrefixes name the operations sent as POST that change
// nothing (tag filters such as ListNatGatewayByTag, counts, queries), so
// they do not trigger a Config capture (A4).
var readOnlyPOSTPrefixes = []string{"List", "Show", "Count", "Query", "Run", "Search", "Check", "Get", "Describe"}

// credentialOperations only issue temporary credentials: they change no
// resource Config records, so they do not trigger a capture or count as
// one of the changes that did (#342). Permanent access keys are not here:
// making one changes what IAM stores.
var credentialOperations = map[string]bool{
	"AssumeAgency":             true, // STS
	"KeystoneCreateUserToken":  true, // IAM tokens
	"CreateTemporaryAccessKey": true, // IAM temporary access keys
}

// ConfigReader is a service that serves Config's data (RMS): the server
// gives it the inventory and the resource recorder once both exist.
type ConfigReader interface {
	BindConfig(inv *inventory.Inventory, rec *recorder.Recorder)
}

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
		Store:             authz.GuardStore(opts.Store),
		Source:            recorder.InventorySource(s.inventory, s.log),
		IDs:               opts.IDs,
		Logger:            s.log,
		ReservedAccountID: reserved,
		RetentionMaxDays:  s.cfg.ConfigRetentionMax,
		Writers:           opts.ConfigWriters,
		SweepInterval:     s.cfg.ConfigInterval,
		LifecycleDelay:    s.cfg.LifecycleDelay,
	})
}

// RunRecorder runs the Config recorder's triggers and sweep until ctx ends.
func (s *Server) RunRecorder(ctx context.Context) {
	if s.recorder != nil {
		// What changed while WeiStack was stopped is no request's.
		if _, err := s.recorder.CaptureAll(ctx); err != nil && ctx.Err() == nil {
			s.log.WarnContext(ctx, "config recorder capture failed", "error", err)
		}
		s.recorder.Run(ctx)
	}
}

// agentsPath is the admin path that makes and removes agents, which are
// IAM users, agencies and policies.
const agentsPath = "/_weistack/agents"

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
		info := reqctx.From(r.Context())
		if !mutating(r.Method) || isAdminPath(r.URL.Path) && !strings.HasPrefix(r.URL.Path, agentsPath+"/") && r.URL.Path != agentsPath {
			// A list can make a default resource.
			if s.recorder.Wrote(info.RequestID) {
				s.recorder.Notify()
			}
			return
		}
		if code := sw.statusCode(); code < 200 || code > 299 {
			return
		}
		if op := info.Operation(); r.Method == http.MethodPost && (readOnlyOperation(op) || credentialOperations[op]) {
			return
		}
		s.recorder.Notify()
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

// Limits of /_weistack/config/history.
const (
	configHistoryDefaultLimit = 100
	configHistoryMaxLimit     = 1000
)

// configHistoryResponse is /_weistack/config/history. next_after, when
// set, is the after value of the next page.
type configHistoryResponse struct {
	Items     []recorder.HistoryItem `json:"items"`
	NextAfter *uint64                `json:"next_after"`
}

// handleConfigHistory is GET /_weistack/config/history: an account's
// recorded history as WeiStack stores it, with what Huawei's history API
// does not show (A17, B2): commit_seq, generation_id, source and the
// request_id of the change that triggered the capture. account_id
// defaults to the primary account; resource_id selects one resource;
// after and limit page by commit_seq, oldest first.
func (s *Server) handleConfigHistory(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	account := q.Get("account_id")
	if account == "" && s.dir != nil {
		account = s.dir.Account().ID
	}
	if account == "" {
		return apierr.New(http.StatusBadRequest, "WeiStack.0400", "give account_id")
	}
	limit := configHistoryDefaultLimit
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > configHistoryMaxLimit {
			return apierr.New(http.StatusBadRequest, "WeiStack.0400", "limit is 1 to %d", configHistoryMaxLimit)
		}
		limit = n
	}
	var after uint64
	if raw := q.Get("after"); raw != "" {
		n, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return apierr.New(http.StatusBadRequest, "WeiStack.0400", "after is a commit_seq")
		}
		after = n
	}
	all, err := s.recorder.History(r.Context(), account)
	if err != nil {
		return fmt.Errorf("config history: %w", err)
	}
	out := configHistoryResponse{Items: []recorder.HistoryItem{}}
	for _, h := range all {
		if h.CommitSeq <= after || q.Get("resource_id") != "" && h.ID != q.Get("resource_id") {
			continue
		}
		if len(out.Items) == limit {
			next := out.Items[len(out.Items)-1].CommitSeq
			out.NextAfter = &next
			break
		}
		out.Items = append(out.Items, h)
	}
	return httpx.WriteJSON(w, http.StatusOK, out)
}
