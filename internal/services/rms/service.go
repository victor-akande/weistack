// Package rms emulates Huawei Cloud's Config service (RMS): the account's
// resources, their relationships and history, and the resource recorder
// that keeps them.
//
// Config is global: it is served on the rms host, with every route under
// /v1/resource-manager/domains/{domain_id}. all-resources and the
// provider and type routes read the live inventory; tracked-resources,
// relations and history read what the recorder recorded
// (internal/core/recorder).
package rms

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
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/recorder"
	"github.com/victor-akande/weistack/internal/core/reqbody"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// Accounts finds accounts by ID. identity.Directory implements it.
type Accounts interface {
	AccountByID(id string) (identity.Account, bool)
}

// Buckets finds which account owns an OBS bucket.
type Buckets interface {
	BucketAccount(ctx context.Context, name string) (account string, ok bool, err error)
}

// Topics finds the region and project of an existing SMN topic.
type Topics interface {
	TopicProject(ctx context.Context, urn string) (region, projectID string, ok bool, err error)
}

// Agencies finds an account's IAM agency by name.
type Agencies interface {
	FindAgency(ctx context.Context, accountID, pathName string) (id string, maxSession time.Duration, ok bool)
}

// Deps are the service's dependencies.
type Deps struct {
	Logger   *slog.Logger
	Accounts Accounts
	// ProjectOwner says which account owns a project, for SMN topics.
	ProjectOwner func(projectID, region string) (string, bool)
	Buckets      Buckets
	Topics       Topics
	Agencies     Agencies
	// Region is the emulator's region, which ListRegions and
	// ListProviders show.
	Region string

	// Delivery (C3a). Without a Publisher nothing is delivered.
	Publisher Publisher
	Trust     AgencyTrust
	Audit     audit.Sink
	// Now is the clock of notification times; time.Now if nil.
	Now func() time.Time

	// Snapshots to OBS (C3b). Without Objects none are written.
	Objects ObjectWriter
	// KeylessBuckets lets a snapshot go to a bucket with no account, as
	// -iam=accept allows when the tracker is set.
	KeylessBuckets bool
	// SnapshotInterval is how often a snapshot is written; 24h if zero.
	SnapshotInterval time.Duration
	// ChunkInterval is how often change files are written; 6h if zero.
	ChunkInterval time.Duration
	// IDs makes snapshot IDs; a new generator if nil.
	IDs *ids.Generator
}

// ObjectWriter writes an object into a bucket of an account. The OBS
// service implements it.
type ObjectWriter interface {
	WriteObject(ctx context.Context, account, bucket, key string, body []byte, contentType string, keyless bool) error
}

// Service is the Config emulator.
type Service struct {
	Deps
	inv *inventory.Inventory
	rec *recorder.Recorder
	del deliverer
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// New returns the Config service.
func New(d Deps) (*Service, error) {
	if d.Logger == nil || d.Accounts == nil || d.ProjectOwner == nil || d.Buckets == nil || d.Topics == nil || d.Agencies == nil || d.Region == "" {
		return nil, errors.New("rms: Logger, Accounts, ProjectOwner, Buckets, Topics, Agencies and Region are required")
	}
	if (d.Publisher != nil || d.Objects != nil) && d.Trust == nil {
		return nil, errors.New("rms: a Publisher or Objects needs Trust")
	}
	if d.SnapshotInterval <= 0 {
		d.SnapshotInterval = 24 * time.Hour
	}
	if d.ChunkInterval <= 0 {
		d.ChunkInterval = 6 * time.Hour
	}
	if d.IDs == nil {
		d.IDs = ids.New()
	}
	return &Service{Deps: d}, nil
}

// BindConfig implements server.ConfigReader.
func (s *Service) BindConfig(inv *inventory.Inventory, rec *recorder.Recorder) {
	s.inv, s.rec = inv, rec
	if rec != nil {
		rec.OnCapture(s.deliverAll)
	}
}

// Name implements server.Service.
func (s *Service) Name() string { return "rms" }

// Version implements server.Service.
func (s *Service) Version() string {
	return "v1 (resources, relations, history, the resource recorder)"
}

// Routes implements server.Service. Each action is the one the
// operation's API page names (api-rms rms_04_01xx to 0601); providers and
// regions need none.
func (s *Service) Routes(r chi.Router) {
	r.Use(authz.Service(authz.ServiceOptions{Name: "rms", Global: true, Style: apierr.StyleFlat, Deny: deny}))
	r.Use(reqbody.Use(requestBodies))
	list, get := authz.Action("rms:resources:list"), authz.Action("rms:resources:get")
	r.Route("/v1/resource-manager/domains/{domain_id}", func(r chi.Router) {
		r.With(reqctx.Op("ListAllResources"), list).Get("/all-resources", s.handle(s.handleListAll))
		r.With(reqctx.Op("CountAllResources"), list).Get("/all-resources/count", s.handle(s.handleCountAll))
		r.With(reqctx.Op("ListAllTags"), list).Get("/all-resources/tags", s.handle(s.handleTagsAll))
		r.With(reqctx.Op("CollectAllResourcesSummary"), list).Get("/all-resources/summary", s.handle(s.handleSummaryAll))
		r.With(reqctx.Op("ShowResourceDetail"), get).Get("/all-resources/{resource_id}", s.handle(s.handleShowAll))
		r.With(reqctx.Op("ShowResourceRelationsDetail"), authz.Action("rms:resources:getRelation")).
			Get("/all-resources/{resource_id}/relations", s.handle(s.handleRelationsLive))

		r.With(reqctx.Op("ListResources"), list).Get("/provider/{provider}/type/{type}/resources", s.handle(s.handleListType))
		r.With(reqctx.Op("ShowResourceById"), get).Get("/provider/{provider}/type/{type}/resources/{resource_id}", s.handle(s.handleShowType))

		r.With(reqctx.Op("ListTrackedResources"), list).Get("/tracked-resources", s.handle(s.handleListTracked))
		r.With(reqctx.Op("CountTrackedResources"), list).Get("/tracked-resources/count", s.handle(s.handleCountTracked))
		r.With(reqctx.Op("ListTrackedResourceTags"), list).Get("/tracked-resources/tags", s.handle(s.handleTagsTracked))
		r.With(reqctx.Op("CollectTrackedResourcesSummary"), list).Get("/tracked-resources/summary", s.handle(s.handleSummaryTracked))
		r.With(reqctx.Op("ShowTrackedResourceDetail"), get).Get("/tracked-resources/{resource_id}", s.handle(s.handleShowTracked))

		r.With(reqctx.Op("ShowResourceRelations"), authz.Action("rms:resources:summarize")).
			Get("/resources/{resource_id}/relations", s.handle(s.handleRelationsRecorded))
		r.With(reqctx.Op("ShowResourceHistory"), authz.Action("rms:resources:getHistory")).
			Get("/resources/{resource_id}/history", s.handle(s.handleHistory))

		r.With(reqctx.Op("ListProviders"), authz.Public()).Get("/providers", s.handle(s.handleProviders))
		r.With(reqctx.Op("ListRegions"), authz.Public()).Get("/regions", s.handle(s.handleRegions))

		r.With(reqctx.Op("ShowTrackerConfig"), authz.Action("rms:trackerConfig:get")).Get("/tracker-config", s.handle(s.handleShowTracker))
		r.With(reqctx.Op("CreateTrackerConfig"), authz.DeferAction("rms:trackerConfig:put")).Put("/tracker-config", s.handleDeferred(s.handlePutTracker))
		r.With(reqctx.Op("DeleteTrackerConfig"), authz.Action("rms:trackerConfig:delete")).Delete("/tracker-config", s.handle(s.handleDeleteTracker))
	})
}

type handler func(w http.ResponseWriter, r *http.Request, domain string) error

func (s *Service) handle(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		domain := chi.URLParam(r, "domain_id")
		err := s.checkDomain(r, domain)
		if err == nil {
			err = h(w, r, domain)
		}
		if err != nil {
			apierr.Write(w, r, apierr.StyleFlat, err)
		}
	}
}

// handleDeferred is handle for a route that checks its action itself
// (authz.DeferAction): the handler calls checkDomain once it has.
func (s *Service) handleDeferred(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := h(w, r, chi.URLParam(r, "domain_id")); err != nil {
			apierr.Write(w, r, apierr.StyleFlat, err)
		}
	}
}

// bound reports an emulator whose server never gave the service its
// inventory and recorder (server.ConfigReader).
func (s *Service) bound() error {
	if s.inv == nil || s.rec == nil {
		return apierr.Internal(errors.New("rms: the inventory and recorder are not bound"))
	}
	return nil
}

// checkDomain checks {domain_id} (B1): under -iam=enforce it must be the
// caller's own account, and it must be an account WeiStack has. The
// caller check comes first, so a refused caller learns nothing about
// other accounts.
func (s *Service) checkDomain(r *http.Request, id string) error {
	switch {
	case len(id) > maxDomainLen:
		return errDomainTooLong
	case authz.Enforced(r) && auth.FromContext(r.Context()).Principal.AccountID != id:
		return errAccessDenied()
	}
	if _, ok := s.Accounts.AccountByID(id); !ok {
		return errDomainIllegal
	}
	return nil
}

func writeJSON(w http.ResponseWriter, v any) error {
	return httpx.WriteJSON(w, http.StatusOK, v)
}
