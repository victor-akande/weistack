// Package cts emulates Huawei Cloud's Cloud Trace Service (CTS v3) as a
// view of WeiStack's own audit log: every request and system change the
// log keeps is a trace, shown in Huawei's shapes so that the SDKs, KooCLI
// and Terraform read it unchanged.
//
// CTS only reads the log (through an audit.Reader). Nothing it serves can
// write to the log or delete from it; its own configuration, which
// decides what the trace list shows, lives in the store.
//
// Request and response shapes mirror the models of the official Go SDK
// (huaweicloud-sdk-go-v3, services/cts/v3).
package cts

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

// CentralRegion is the region that shows the traces of global services
// (IAM, STS, EPS), as CTS's central region on Huawei's international
// site does. Other regions show them only when their configuration sets
// is_sync_global_trace.
const CentralRegion = "ap-southeast-1"

// Accounts names the emulator's primary account: the account a request
// with unknown credentials (-iam=accept) acts for. identity.Directory is
// one.
type Accounts interface {
	Account() identity.Account
}

// Deriver derives a key for a purpose from the data directory's vault
// key. vault.Vault is one.
type Deriver interface {
	Derive(label string) []byte
}

// Deps are the dependencies of the CTS service.
type Deps struct {
	Store  store.Store
	Logger *slog.Logger
	// Log is the audit log, read only.
	Log audit.Reader
	// Vault makes trace IDs that are stable for the data directory.
	Vault    Deriver
	Accounts Accounts
	// Now defaults to time.Now.
	Now func() time.Time
}

// Service is the CTS emulator.
type Service struct {
	store    store.Store
	log      *slog.Logger
	trail    audit.Reader
	ids      traceIDs
	accounts Accounts
	now      func() time.Time
}

// New returns the CTS service.
func New(d Deps) (*Service, error) {
	if d.Store == nil || d.Logger == nil || d.Log == nil || d.Vault == nil || d.Accounts == nil {
		return nil, errors.New("cts: Store, Logger, Log, Vault and Accounts are required")
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	return &Service{
		store: d.Store, log: d.Logger, trail: d.Log, accounts: d.Accounts, now: d.Now,
		ids: newTraceIDs(d.Vault),
	}, nil
}

// Name implements server.Service.
func (s *Service) Name() string { return "cts" }

// Version implements server.Service.
func (s *Service) Version() string { return "v3 (traces, configuration)" }

// Routes implements server.Service. Each route's action is from its API
// page and CTS's action tables; the configuration's page says it needs
// no permission.
func (s *Service) Routes(r chi.Router) {
	act := authz.Action
	r.Use(authz.Service(authz.ServiceOptions{Name: "cts", Style: apierr.StyleFlat, Deny: denied}))

	r.With(reqctx.Op("ListTraces"), act("cts:trace:list")).Get("/v3/{project_id}/traces", s.handle(s.handleListTraces))
	r.With(reqctx.Op("ShowConfiguration"), authz.Public()).Get("/v3/{project_id}/configuration", s.handle(s.handleShowConfiguration))
	r.With(reqctx.Op("UpdateConfiguration"), authz.Public()).Put("/v3/{project_id}/configuration", s.handle(s.handleUpdateConfiguration))
	r.With(reqctx.Op("ListOperations"), act("cts:notification:listOperation")).Get("/v3/{project_id}/operations", s.handle(s.handleListOperations))
	r.With(reqctx.Op("ListUserResources"), act("cts:trace:listTraceUser")).Get("/v3/{project_id}/user-resources", s.handle(s.handleListUserResources))
	// The path names the account (domain), not the project.
	r.With(reqctx.Op("ListTraceResources"), act("cts:trace:listResource")).Get("/v3/{domain_id}/resources", s.handle(s.handleListTraceResources))
}

// tenant is the region and project a request acts on.
type tenant struct {
	Region    string
	ProjectID string
}

type handler func(w http.ResponseWriter, r *http.Request, t tenant) error

func (s *Service) handle(fn handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		info := reqctx.From(ctx)
		t := tenant{Region: info.Region, ProjectID: chi.URLParam(r, "project_id")}
		err := fn(w, r, t)
		if err == nil {
			return
		}
		var apiErr *apierr.Error
		if !errors.As(err, &apiErr) {
			s.log.ErrorContext(ctx, "cts operation failed", "operation", info.Operation(), "error", err)
		} else if cause := errors.Unwrap(apiErr); cause != nil && apiErr.Status >= http.StatusInternalServerError {
			s.log.ErrorContext(ctx, "cts operation failed", "operation", info.Operation(), "error", cause)
		}
		apierr.Write(w, r, apierr.StyleFlat, err)
	}
}

// accountID returns the account the request acts for: the caller's, or
// with unknown credentials (-iam=accept) the primary account.
func (s *Service) accountID(ctx context.Context) string {
	if id := auth.FromContext(ctx); id.Known && id.Principal.AccountID != "" {
		return id.Principal.AccountID
	}
	return s.accounts.Account().ID
}
