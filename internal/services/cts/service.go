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
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/cmk"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/quota"
	"github.com/victor-akande/weistack/internal/core/reqbody"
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

// Buckets is WeiStack's OBS as CTS's trackers see it: the bucket a data
// tracker follows and the bucket a tracker would transfer to must exist.
// No trace file is written there in v0.5 (D5).
type Buckets interface {
	// BucketAccount reports whether a bucket exists and the account that
	// owns it ("" when its owner's account is unknown).
	BucketAccount(ctx context.Context, name string) (account string, ok bool, err error)
	// CanCreateBucket returns the error that CreateBucket would give now.
	// full says that it is the bucket quota's. It takes no lock.
	CanCreateBucket(ctx context.Context, owner, name string) (full bool, err error)
	// CreateBucket creates a private bucket in region, owned by owner
	// (auth.Identity.Owner), as is_obs_created asks.
	CreateBucket(ctx context.Context, owner, region, name string) error
	// BucketEntry is a bucket's entry in the approval of a call on the
	// target of. ok is false when there is no such bucket.
	BucketEntry(ctx context.Context, name, of string) (entry approval.Target, ok bool, err error)
}

// Topics is WeiStack's SMN as the approval of a notification sees it.
type Topics interface {
	// TopicEntry is the entry of the topic that topicURN names now. ok is
	// false when the project has none such.
	TopicEntry(ctx context.Context, w approval.Where, topicURN, of string) (entry approval.Target, ok bool, err error)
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
	// IDs makes tracker and notification IDs; nil uses a random
	// generator.
	IDs *ids.Generator
	// Quotas limit the data trackers of a project (cts.data_tracker).
	Quotas quota.Limits
	// Buckets is OBS. Nil means no bucket exists.
	Buckets Buckets
	// Topics is SMN. Nil means no topic exists.
	Topics Topics
	// Keys are KMS's, to check a tracker's kms_id. Nil accepts any ID.
	Keys cmk.Keys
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
	gen      *ids.Generator
	quotas   quota.Limits
	buckets  Buckets
	topics   Topics
	keys     cmk.Keys
	// ns derives stable IDs (LTS groups and streams) from tracker IDs.
	ns []byte

	// mu serialises tracker and notification changes, which check then
	// write, and the creation of the system tracker on first use.
	mu sync.Mutex
}

// New returns the CTS service.
func New(d Deps) (*Service, error) {
	if d.Store == nil || d.Logger == nil || d.Log == nil || d.Vault == nil || d.Accounts == nil {
		return nil, errors.New("cts: Store, Logger, Log, Vault and Accounts are required")
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.IDs == nil {
		d.IDs = ids.New()
	}
	return &Service{
		store: d.Store, log: d.Logger, trail: d.Log, accounts: d.Accounts, now: d.Now,
		ids: newTraceIDs(d.Vault), gen: d.IDs, quotas: d.Quotas, buckets: d.Buckets, topics: d.Topics, keys: d.Keys,
		ns: d.Vault.Derive("weistack:cts:derived-id"),
	}, nil
}

// Name implements server.Service.
func (s *Service) Name() string { return "cts" }

// Version implements server.Service.
func (s *Service) Version() string { return "v3 (traces, trackers, notifications, tags)" }

// Routes implements server.Service. Each route's action is from its API
// page and CTS's action tables; the configuration's page says it needs
// no permission.
func (s *Service) Routes(r chi.Router) {
	act := authz.Action
	r.Use(authz.Service(serviceOptions))
	r.Use(reqbody.Use(requestBodies))

	r.With(reqctx.Op("ListTraces"), act("cts:trace:list")).Get("/v3/{project_id}/traces", s.handle(s.handleListTraces))
	r.With(reqctx.Op("ShowConfiguration"), authz.Public()).Get("/v3/{project_id}/configuration", s.handle(s.handleShowConfiguration))
	r.With(reqctx.Op("UpdateConfiguration"), authz.Public()).Put("/v3/{project_id}/configuration", s.handle(s.handleUpdateConfiguration))
	r.With(reqctx.Op("ListOperations"), act("cts:notification:listOperation")).Get("/v3/{project_id}/operations", s.handle(s.handleListOperations))
	r.With(reqctx.Op("ListUserResources"), act("cts:trace:listTraceUser")).Get("/v3/{project_id}/user-resources", s.handle(s.handleListUserResources))
	// The path names the account (domain), not the project.
	r.With(reqctx.Op("ListTraceResources"), act("cts:trace:listResource")).Get("/v3/{domain_id}/resources", s.handle(s.handleListTraceResources))

	// Trackers. The bucket check names the account, and Huawei files it
	// under cts:tracker:list. An update or a delete is checked by its
	// handler, on the trackers it changes (checkEach).
	r.With(reqctx.Op("CreateTracker"), act("cts:tracker:create")).Post("/v3/{project_id}/tracker", s.handle(s.handleCreateTracker))
	r.With(reqctx.Op("UpdateTracker"), authz.DeferAction("cts:tracker:update")).Put("/v3/{project_id}/tracker", s.handle(s.handleUpdateTracker))
	r.With(reqctx.Op("ListTrackers"), act("cts:tracker:list")).Get("/v3/{project_id}/trackers", s.handle(s.handleListTrackers))
	r.With(reqctx.Op("DeleteTracker"), authz.DeferAction("cts:tracker:delete")).Delete("/v3/{project_id}/trackers", s.handle(s.handleDeleteTracker))
	r.With(reqctx.Op("ListQuotas"), act("cts:quota:get")).Get("/v3/{project_id}/quotas", s.handle(s.handleListQuotas))
	r.With(reqctx.Op("CheckObsBuckets"), act("cts:tracker:list")).Post("/v3/{domain_id}/checkbucket", s.handle(s.handleCheckObsBuckets))

	// Key event notifications: stored, not delivered until SMN exists (D6).
	r.With(reqctx.Op("CreateNotification"), act("cts:notification:create")).Post("/v3/{project_id}/notifications", s.handle(s.handleCreateNotification))
	r.With(reqctx.Op("UpdateNotification"), authz.DeferAction("cts:notification:update")).Put("/v3/{project_id}/notifications", s.handle(s.handleUpdateNotification))
	r.With(reqctx.Op("DeleteNotification"), authz.DeferAction("cts:notification:delete")).Delete("/v3/{project_id}/notifications", s.handle(s.handleDeleteNotification))
	r.With(reqctx.Op("ListNotifications"), act("cts:notification:list")).Get("/v3/{project_id}/notifications/{notification_type}", s.handle(s.handleListNotifications))

	// Tracker tags; cts-tracker is the only resource type CTS documents.
	const tags = "/v3/{project_id}/" + tagResourceType
	r.With(reqctx.Op("BatchCreateResourceTags"), authz.DeferAction("cts:tag:create")).Post(tags+"/{resource_id}/tags/create", s.handle(s.handleBatchCreateTags))
	r.With(reqctx.Op("BatchDeleteResourceTags"), authz.DeferAction("cts:tag:delete")).Delete(tags+"/{resource_id}/tags/delete", s.handle(s.handleBatchDeleteTags))
	r.With(reqctx.Op("AddResourceTag"), authz.DeferAction("cts:resourceTag:create")).Post(tags+"/{resource_id}/tags", s.handle(s.handleAddTag))
	r.With(reqctx.Op("DeleteResourceTag"), authz.DeferAction("cts:resourceTag:delete")).Delete(tags+"/{resource_id}/tags/{key}", s.handle(s.handleDeleteTag))
	r.With(reqctx.Op("ListResourcesTag"), act("cts:tag:listForResource")).Get(tags+"/{resource_id}/tags", s.handle(s.handleListResourceTags))
	r.With(reqctx.Op("ListProjectsTag"), act("cts:tag:listForProject")).Get(tags+"/tags", s.handle(s.handleListProjectTags))
	r.With(reqctx.Op("ListFilterResources"), act("cts:resource:filter")).Post(tags+"/resource-instances/filter", s.handle(s.handleFilterResources))
	r.With(reqctx.Op("ListCountResources"), act("cts:resource:count")).Post(tags+"/resource-instances/count", s.handle(s.handleCountResources))
}

// tenant is the region and project a request acts on.
type tenant struct {
	Region    string
	ProjectID string
}

// checkEach reports whether the caller may perform the action on every
// one of the resources of type typ, for an operation whose path does not
// name what it changes. With no IDs, because the request is malformed or
// names nothing that exists, it checks every resource of the type, so
// that only a caller with the permission learns so.
func checkEach(r *http.Request, action, typ string, ids ...string) error {
	if len(ids) == 0 {
		ids = []string{"*"}
	}
	res := make([]authz.Resource, len(ids))
	for i, id := range ids {
		res[i] = authz.Resource{Type: typ, Path: id}
	}
	return authz.Check(r, action, res...)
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
			if !errors.Is(err, store.ErrInvalidScope) {
				s.log.ErrorContext(ctx, "cts operation failed", "operation", info.Operation(), "error", err)
			}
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
