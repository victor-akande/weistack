package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/version"
)

// errNoSuchAdminAPI answers an unknown /_weistack path: the gateway's
// error, with a hint about WeiStack's own API rather than about service
// prefixes (C-040-2).
var errNoSuchAdminAPI = apierr.ErrNoSuchAPI.WithHint("no such WeiStack admin endpoint: docs/configuration.md lists the /_weistack API")

// newAdmin builds the /_weistack router.
func (s *Server) newAdmin() http.Handler {
	r := chi.NewRouter()
	missing := func(w http.ResponseWriter, req *http.Request) {
		apierr.Write(w, req, apierr.StyleFlat, errNoSuchAdminAPI)
	}
	r.NotFound(missing)
	r.MethodNotAllowed(func(w http.ResponseWriter, req *http.Request) {
		apierr.Write(w, req, apierr.StyleFlat, apierr.New(http.StatusMethodNotAllowed,
			"WeiStack.0405", "method %s is not allowed on %s", req.Method, req.URL.Path))
	})
	r.Route(adminPrefix, func(r chi.Router) {
		// Open to every client, as they need these before credentials.
		r.With(reqctx.Op("Health")).Get("/health", s.adminOp(s.handleHealth))
		r.With(reqctx.Op("ListOperations")).Get("/operations", s.adminOp(s.handleOperations))
		// Any signed caller, about its own policies.
		r.With(reqctx.Op("CheckPermissions"), s.callerAuth).Post("/permissions", s.adminOp(s.handlePermissions))
		if s.ca != nil {
			r.With(reqctx.Op("GetCACertificate")).Get("/ca", s.adminOp(s.handleCA))
		}
		if s.lanCA != nil {
			r.With(reqctx.Op("GetLANCACertificate")).Get("/lan-ca", s.adminOp(s.handleLANCA))
		}
		// The rest need the administrator. Each route names its operation
		// before adminAuth runs, so a refused request has a name too.
		admin := func(op string, mw ...func(http.Handler) http.Handler) chi.Router {
			return r.With(append([]func(http.Handler) http.Handler{reqctx.Op(op), s.adminAuth}, mw...)...)
		}
		// These hand out something that outlives temporary credentials.
		permanent := func(op string, mw ...func(http.Handler) http.Handler) chi.Router {
			return r.With(append([]func(http.Handler) http.Handler{reqctx.Op(op), s.permanentAdminAuth}, mw...)...)
		}
		admin("ListServices").Get("/services", s.adminOp(s.handleServices))
		admin("ListInventory").Get("/inventory", s.adminOp(s.handleInventory))
		permanent("DumpState", s.localOnly).Get("/state", s.adminOp(s.handleState))
		admin("Reset", s.localOnly).Post("/reset", s.adminOp(s.handleReset))
		if s.backups != nil {
			permanent("Backup", s.localOnly).Get("/backup", s.adminOp(s.handleBackup))
		}
		if s.accounts != nil {
			admin("ListAccounts").Get("/accounts", s.adminOp(s.handleListAccounts))
			permanent("NewAccount").Post("/accounts", s.adminOp(s.handleNewAccount))
		}
		if s.agents != nil {
			s.adminAgents(admin, permanent)
		}
		if s.buckets != nil {
			admin("AdoptBuckets").Post("/obs/adopt", s.adminOp(s.handleAdoptBuckets))
		}
		if s.approvals != nil {
			s.adminApprovals(r, admin)
		}
		if s.faults != nil {
			admin("ListFaults").Get("/faults", s.adminOp(s.handleListFaults))
			admin("AddFault").Post("/faults", s.adminOp(s.handleAddFault))
			admin("ClearFaults").Delete("/faults", s.adminOp(s.handleClearFaults))
			admin("RemoveFault").Delete("/faults/{id}", s.adminOp(s.handleRemoveFault))
		}
		if s.auditReader != nil {
			admin("ListAuditEvents").Get("/audit", s.adminOp(s.handleAudit))
		}
		if s.recorder != nil {
			admin("CaptureConfig").Post("/config/capture", s.adminOp(s.handleConfigCapture))
			admin("ListConfigHistory").Get("/config/history", s.adminOp(s.handleConfigHistory))
		}
		if s.cfg.Metrics {
			admin("Metrics").Get("/metrics", s.adminOp(s.handleMetrics))
		}
	})
	return r
}

// adminOp renders an admin handler's errors. The route names the
// operation, with reqctx.Op.
func (s *Server) adminOp(fn func(http.ResponseWriter, *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := fn(w, r); err != nil {
			s.log.ErrorContext(r.Context(), "admin operation failed", "operation", reqctx.From(r.Context()).Operation(), "error", err)
			apierr.Write(w, r, apierr.StyleFlat, err)
		}
	}
}

type healthResponse struct {
	Status        string  `json:"status"`
	Version       string  `json:"version"`
	UptimeSeconds float64 `json:"uptime_seconds"`
	// Reason is set only when Status is not "ok", so monitoring and
	// orchestration see why the instance is unhealthy.
	Reason    string         `json:"reason,omitempty"`
	Isolation *isolationInfo `json:"isolation,omitempty"`
	// Approvals is absent until there are approval rules.
	Approvals *approvalHealth `json:"approvals,omitempty"`
}

type isolationInfo struct {
	ServerView    string `json:"server_view"`
	SeparatedUser bool   `json:"separated_user"`
	Verdict       string `json:"verdict"`
	PID           int    `json:"pid,omitempty"`
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) error {
	iso := &isolationInfo{
		ServerView:    s.isolation.ServerView,
		SeparatedUser: s.isolation.SeparatedUser,
		Verdict:       IsolationVerdict,
	}
	if isLoopbackRemote(r.RemoteAddr) && s.pid > 0 {
		iso.PID = s.pid
	}
	resp := healthResponse{
		Status:        "ok",
		Version:       version.Version,
		UptimeSeconds: s.now().Sub(s.started).Round(time.Millisecond).Seconds(),
		Isolation:     iso,
		Approvals:     s.approvalHealth(r),
	}
	status := http.StatusOK
	// When the audit log can no longer be written, WeiStack is failing
	// closed (refusing mutating requests), so it reports unhealthy rather
	// than letting orchestration believe it is serving normally.
	if s.audit.Failed() {
		resp.Status, resp.Reason, status = "unavailable", "the audit log cannot be written; changes are refused", http.StatusServiceUnavailable
	}
	return httpx.WriteJSON(w, status, resp)
}

type servicesResponse struct {
	Version   string `json:"version"`
	Region    string `json:"region"`
	ProjectID string `json:"project_id"`
	// AccountID and AccountName are the emulator's account, the "domain"
	// of Huawei Cloud's IAM (a provider's domain_id).
	AccountID   string        `json:"account_id,omitempty"`
	AccountName string        `json:"account_name,omitempty"`
	Persist     bool          `json:"persist"`
	Services    []serviceInfo `json:"services"`
}

type serviceInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

func (s *Server) handleServices(w http.ResponseWriter, _ *http.Request) error {
	out := servicesResponse{
		Version:   version.Version,
		Region:    s.cfg.Region,
		ProjectID: s.projectID,
		Persist:   s.cfg.Persist,
		Services:  make([]serviceInfo, 0, len(s.names)),
	}
	if s.dir != nil {
		out.AccountID, out.AccountName = s.dir.Account().ID, s.dir.Account().Name
	}
	for _, name := range s.names {
		out.Services = append(out.Services, serviceInfo{Name: name, Version: s.services[name].svc.Version()})
	}
	return httpx.WriteJSON(w, http.StatusOK, out)
}

type stateResponse struct {
	// Resources is keyed by "region/project/kind".
	Resources map[string][]stateRecord `json:"resources"`
}

type stateRecord struct {
	ID      string          `json:"id"`
	Version uint64          `json:"version"`
	Data    json.RawMessage `json:"data"`
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) error {
	dump, err := s.store.Dump(r.Context())
	if err != nil {
		return apierr.Internal(err)
	}
	out := stateResponse{Resources: make(map[string][]stateRecord, len(dump))}
	for scope, recs := range dump {
		list := make([]stateRecord, 0, len(recs))
		for _, rec := range recs {
			data := json.RawMessage(rec.Data)
			if !json.Valid(data) {
				// Not JSON (should not happen for service records):
				// emit it as a JSON string rather than a broken document.
				data, _ = json.Marshal(string(rec.Data))
			}
			list = append(list, stateRecord{ID: rec.ID, Version: rec.Version, Data: data})
		}
		out.Resources[scope] = list
	}
	return httpx.WriteJSON(w, http.StatusOK, out)
}

type resetResponse struct {
	Status         string `json:"status"`
	CancelledTasks int    `json:"cancelled_tasks"`
	// Backup is where the wiped data was archived, under -persist.
	Backup string `json:"backup,omitempty"`
	// MissingCount is how many stored items had no data left to archive, and
	// Missing names the first of them.
	MissingCount int      `json:"missing_count,omitempty"`
	Missing      []string `json:"missing,omitempty"`
}

// handleReset returns the emulator to its just-started state: pending
// transitions are dropped, the store is wiped and services re-seed.
func (s *Server) handleReset(w http.ResponseWriter, r *http.Request) error {
	// Persisted data is archived first; without the archive, nothing is
	// wiped. What had no data before is no reason to stay: a reset is the
	// way out of such a state.
	var backup ResetBackup
	if s.backups != nil {
		var err error
		if backup, err = s.backups.BeforeReset(r.Context()); err != nil {
			s.log.ErrorContext(r.Context(), "not resetting: archiving the data first failed", "error", err)
			return apierr.New(http.StatusInternalServerError, "WeiStack.0500",
				"not resetting: archiving the data first failed, so nothing was wiped: %v", err)
		}
		if backup.MissingCount > 0 {
			s.log.WarnContext(r.Context(), "the data of stored items was missing, so the backup made before the reset does not have it",
				"count", backup.MissingCount, "missing", backup.Missing, "backup", backup.Path)
		}
	}
	cancelled := s.engine.CancelAll()
	if s.faults != nil {
		s.faults.Clear()
	}
	if err := s.store.Reset(r.Context()); err != nil {
		return apierr.Internal(err)
	}
	for _, name := range s.names {
		if rs, ok := s.services[name].svc.(Resetter); ok {
			if err := rs.Reset(r.Context()); err != nil {
				return apierr.Internal(err)
			}
		}
	}
	s.recordReset(r, backup, cancelled)
	s.log.InfoContext(r.Context(), "state reset", "cancelled_tasks", cancelled, "backup", backup.Path)
	return httpx.WriteJSON(w, http.StatusOK, resetResponse{
		Status: "reset", CancelledTasks: cancelled, Backup: backup.Path, MissingCount: backup.MissingCount, Missing: backup.Missing,
	})
}

// handleBackup streams an archive of the persisted data. An error after
// the first bytes breaks the connection, so that no client takes the short
// archive for a whole one. ?allow_missing=true makes one without the data
// that is missing, which its manifest names.
func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) error {
	allowMissing := false
	if v := r.URL.Query().Get("allow_missing"); v != "" {
		var err error
		if allowMissing, err = strconv.ParseBool(v); err != nil {
			return apierr.New(http.StatusBadRequest, "WeiStack.0400", "invalid allow_missing %q", v).WithHint("use true or false")
		}
	}
	name := "weistack-backup-" + s.now().UTC().Format("20060102T150405Z") + ".tar.gz"
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	out := &startedWriter{w: w}
	err := s.backups.Write(r.Context(), out, allowMissing)
	if err == nil {
		return nil
	}
	s.log.ErrorContext(r.Context(), "backup failed", "error", err)
	if out.started {
		panic(http.ErrAbortHandler)
	}
	w.Header().Del("Content-Type")
	w.Header().Del("Content-Disposition")
	if errors.Is(err, ErrBackupRunning) {
		return apierr.New(http.StatusConflict, "WeiStack.0409", "no backup was made: %v", err)
	}
	return apierr.New(http.StatusInternalServerError, "WeiStack.0500", "no backup was made: %v", err)
}

// startedWriter knows whether anything was written.
type startedWriter struct {
	w       io.Writer
	started bool
}

func (s *startedWriter) Write(p []byte) (int, error) {
	s.started = true
	return s.w.Write(p)
}

// handleCA serves the proxy's CA certificate, so clients of a container
// can fetch it without access to its file system.
func (s *Server) handleCA(w http.ResponseWriter, _ *http.Request) error {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.ca.CertPEM())
	return nil
}

// handleLANCA serves the certificate of the CA that -lan's listener
// presents, for other machines to trust for WeiStack alone.
func (s *Server) handleLANCA(w http.ResponseWriter, _ *http.Request) error {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.lanCA.CertPEM())
	return nil
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) error {
	dump, err := s.store.Dump(r.Context())
	if err != nil {
		return apierr.Internal(err)
	}
	resources := make(map[string]int)
	for scope, recs := range dump {
		resources[kindOf(scope)] += len(recs)
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	s.metrics.write(w, resources, s.engine.Pending())
	return nil
}

// kindOf extracts the resource kind from a "region/project/kind" scope.
func kindOf(scope string) string {
	for i := len(scope) - 1; i >= 0; i-- {
		if scope[i] == '/' {
			return scope[i+1:]
		}
	}
	return scope
}
