// Package kps emulates Huawei Cloud Key Pair Service (part of Data Encryption
// Workshop) mounted on kms.{region}.myhuaweicloud.com under /v3/{project_id},
// and backs the Nova /v2.1/{project_id}/os-keypairs API on ECS.
//
// Request and response shapes mirror the models of the official Go SDK
// (huaweicloud-sdk-go-v3, services/kps/v3). Private keys are stored only when
// key protection is enabled (sealed by the emulator vault or a KMS data key),
// and are never logged.
package kps

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/cmk"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/reqbody"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/core/vault"
	"github.com/victor-akande/weistack/internal/services/ecs"
	"github.com/victor-akande/weistack/internal/services/kms"
)

var _ ecs.Keypairs = (*Service)(nil)

// Tenant identifies the region and project a request acts on.
type Tenant struct {
	Region    string
	ProjectID string
}

// Servers is the subset of ECS that KPS uses for associate and disassociate
// tasks. ecs.Service implements it.
type Servers interface {
	ServerExists(ctx context.Context, region, projectID, serverID string) (name string, ok bool, err error)
	// ServerKeyName is the key pair a server is bound to, "" when it has
	// none or does not exist.
	ServerKeyName(ctx context.Context, region, projectID, serverID string) (string, error)
	SetKeyName(ctx context.Context, region, projectID, serverID, keyName string) error
	// ClearKeyName unbinds a server from its key pair if that is still
	// bound, and reports whether it was.
	ClearKeyName(ctx context.Context, region, projectID, serverID, bound string) (bool, error)
}

// Deps are the dependencies of the KPS service.
type Deps struct {
	Store     store.Store
	IDs       *ids.Generator
	Engine    *lifecycle.Engine
	Logger    *slog.Logger
	Vault     *vault.Vault
	Keys      cmk.Keys
	Servers   Servers
	Directory *identity.Directory
	// Clock defaults to time.Now.
	Clock func() time.Time
}

// Service is the KPS emulator.
type Service struct {
	store   store.Store
	ids     *ids.Generator
	engine  *lifecycle.Engine
	log     *slog.Logger
	vault   *vault.Vault
	keys    cmk.Keys
	servers Servers
	dir     *identity.Directory
	clock   func() time.Time

	// mu serialises creation checks (unique keypair names and per-project
	// IDs), and keeps a key pair as it is from where a bind or a delete
	// reads it to where it is used. ECS's store is written under it, by
	// SetKeyName, and ECS's lock is not taken.
	mu sync.Mutex
}

// New returns a new KPS service.
func New(d Deps) (*Service, error) {
	if d.Store == nil || d.IDs == nil || d.Engine == nil || d.Logger == nil || d.Vault == nil {
		return nil, errors.New("kps: Store, IDs, Engine, Logger and Vault are required")
	}
	if d.Clock == nil {
		d.Clock = time.Now
	}
	return &Service{
		store:   d.Store,
		ids:     d.IDs,
		engine:  d.Engine,
		log:     d.Logger,
		vault:   d.Vault,
		keys:    d.Keys,
		servers: d.Servers,
		dir:     d.Directory,
		clock:   d.Clock,
	}, nil
}

// KMSExtension returns a kms.Extension that mounts KPS's /v3/{project_id}
// routes on the KMS host.
func (s *Service) KMSExtension() kms.Extension {
	return kmsExtension{s: s}
}

type kmsExtension struct {
	s *Service
}

func (e kmsExtension) Routes(r chi.Router) {
	e.s.routes(r)
}

// routes names each route's action (api-dew Permission_2). The operations
// whose body names the key pairs check the action themselves, on every
// key pair named, before they look any of them up (checkKeypairs).
func (s *Service) routes(r chi.Router) {
	act := authz.Action
	kp := authz.Param("SSHKeyPair", "keypair_name")

	r.Route("/v3/{project_id}", func(r chi.Router) {
		r.Use(authz.Service(serviceOptions))
		r.Use(reqbody.Use(requestBodies))

		r.With(reqctx.Op("CreateKeypair"), authz.DeferAction("kps:SSHKeyPair:create")).Post("/keypairs", s.handle(s.handleCreateKeypair))
		r.With(reqctx.Op("ListKeypairs"), act("kps:SSHKeyPair:list")).Get("/keypairs", s.handle(s.handleListKeypairs))
		r.With(reqctx.Op("ImportPrivateKey"), authz.DeferAction("kps:SSHKeyPair:importPrivateKey")).Post("/keypairs/private-key/import", s.handle(s.handleImportPrivateKey))
		r.With(reqctx.Op("ExportPrivateKey"), authz.DeferAction("kps:SSHKeyPair:exportPrivateKey")).Post("/keypairs/private-key/export", s.handle(s.handleExportPrivateKey))
		r.With(reqctx.Op("BatchExportPrivateKey"), authz.DeferAction("kps:SSHKeyPair:exportPrivateKey")).Post("/keypairs/private-key/batch-export", s.handle(s.handleBatchExportPrivateKey))
		r.With(reqctx.Op("AssociateKeypair"), authz.DeferAction("kps:SSHKeyPair:bind")).Post("/keypairs/associate", s.handle(s.handleAssociateKeypair))
		r.With(reqctx.Op("DisassociateKeypair"), authz.DeferAction("kps:SSHKeyPair:unbind")).Post("/keypairs/disassociate", s.handle(s.handleDisassociateKeypair))
		r.With(reqctx.Op("BatchAssociateKeypair"), authz.DeferAction("kps:SSHKeyPair:bind")).Post("/keypairs/batch-associate", s.handle(s.handleBatchAssociateKeypair))
		r.With(reqctx.Op("BatchImportKeypair"), authz.DeferAction("kps:SSHKeyPair:create")).Post("/keypairs/batch-import", s.handle(s.handleBatchImportKeypair))

		r.With(reqctx.Op("ListKeypairDetail"), reportResource, act("kps:SSHKeyPair:get", kp)).Get("/keypairs/{keypair_name}", s.handle(s.handleListKeypairDetail))
		r.With(reqctx.Op("UpdateKeypairDescription"), reportResource, act("kps:SSHKeyPair:update", kp)).Put("/keypairs/{keypair_name}", s.handle(s.handleUpdateKeypairDescription))
		r.With(reqctx.Op("DeleteKeypair"), reportResource, act("kps:SSHKeyPair:delete", kp)).Delete("/keypairs/{keypair_name}", s.handle(s.handleDeleteKeypair))
		r.With(reqctx.Op("ClearPrivateKey"), reportResource, act("kps:SSHKeyPair:clearPrivateKey", kp)).Delete("/keypairs/{keypair_name}/private-key", s.handle(s.handleClearPrivateKey))

		r.With(reqctx.Op("ListKeypairTask"), reportResource, act("kps::getTask")).Get("/tasks/{task_id}", s.handle(s.handleListKeypairTask))
		r.With(reqctx.Op("ListRunningTask"), act("kps::getRunningTask")).Get("/running-tasks", s.handle(s.handleListRunningTask))
		r.With(reqctx.Op("ListFailedTask"), act("kps::getFailedTask")).Get("/failed-tasks", s.handle(s.handleListFailedTask))
		r.With(reqctx.Op("DeleteAllFailedTask"), act("kps::deleteFailedTask")).Delete("/failed-tasks", s.handle(s.handleDeleteAllFailedTask))
		r.With(reqctx.Op("DeleteFailedTask"), reportResource, act("kps::deleteFailedTask")).Delete("/failed-tasks/{task_id}", s.handle(s.handleDeleteFailedTask))
	})
}

// reportResource records the key pair or task the path names on the
// request's audit event, before the route authorizes it. A key pair's
// name is its ID in KPS's API, so it is both.
func reportResource(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := reqctx.From(r.Context())
		if name := chi.URLParam(r, "keypair_name"); name != "" {
			info.SetResource(name, name)
		} else {
			info.SetResource(chi.URLParam(r, "task_id"), "")
		}
		next.ServeHTTP(w, r)
	})
}

// reportKeypair records the key pair a body names on the request's audit
// event.
func reportKeypair(r *http.Request, name string) {
	reqctx.From(r.Context()).SetResource(name, name)
}

// keypairAuthItem builds an authz.Item for an action on every key pair a
// request names. A request that names none, or whose body does not decode,
// checks all of them.
func keypairAuthItem(action string, names ...string) authz.Item {
	res := make([]authz.Resource, 0, len(names)+1)
	for _, name := range names {
		res = append(res, authz.Resource{Type: "SSHKeyPair", Path: cmp.Or(name, "*")})
	}
	if len(res) == 0 {
		res = append(res, authz.Resource{Type: "SSHKeyPair", Path: "*"})
	}
	return authz.Item{Action: action, Resources: res}
}

// checkKeypairs reports whether the caller may perform the action on every
// key pair a request names. A request that names none, or whose body does
// not decode, is checked on all of them.
func checkKeypairs(r *http.Request, action string, names ...string) error {
	it := keypairAuthItem(action, names...)
	return authz.Check(r, it.Action, it.Resources...)
}

type handler func(w http.ResponseWriter, r *http.Request, t Tenant) error

func (s *Service) handle(fn handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		info := reqctx.From(ctx)
		// The route named the operation (reqctx.Op) before authorizing it.
		op := info.Operation()
		t := Tenant{Region: info.Region, ProjectID: chi.URLParam(r, "project_id")}

		err := fn(w, r, t)
		if err == nil {
			return
		}
		var apiErr *apierr.Error
		if !errors.As(err, &apiErr) && !errors.Is(err, store.ErrInvalidScope) {
			s.log.ErrorContext(ctx, "kps operation failed", "operation", op, "error", err)
		}
		apierr.Write(w, r, apierr.StyleFlat, err)
	}
}

func (s *Service) keypairs(t Tenant) store.Collection[Keypair] {
	return store.Of[Keypair](s.store, store.Scope{Region: t.Region, ProjectID: t.ProjectID, Kind: kindKeypair})
}

func (s *Service) tasks(t Tenant) store.Collection[Task] {
	return store.Of[Task](s.store, store.Scope{Region: t.Region, ProjectID: t.ProjectID, Kind: kindTask})
}

func (s *Service) failedTasks(t Tenant) store.Collection[Task] {
	return store.Of[Task](s.store, store.Scope{Region: t.Region, ProjectID: t.ProjectID, Kind: kindFailedTask})
}

// callerUserID returns the IAM user ID of the request's caller. Under
// -iam=accept (unknown credentials), every caller acts as the account's root.
func (s *Service) callerUserID(ctx context.Context) string {
	if id := auth.FromContext(ctx); id.Known && id.Principal.UserID != "" {
		return id.Principal.UserID
	}
	if s.dir != nil {
		return s.dir.Account().RootUserID()
	}
	return "00000000000000000000000000000000"
}

func (s *Service) accountID(ctx context.Context) string {
	if id := auth.FromContext(ctx); id.Known && id.Principal.AccountID != "" {
		return id.Principal.AccountID
	}
	if s.dir != nil {
		return s.dir.Account().ID
	}
	return ""
}

// isVisible reports whether the caller may see kp: domain-scoped key pairs are
// visible to everyone in the project; user-scoped key pairs belong to their
// owner.
func (s *Service) isVisible(ctx context.Context, kp Keypair) bool {
	if kp.Scope == "domain" {
		return true
	}
	return kp.UserID == s.callerUserID(ctx)
}

// Exists implements ecs.Keypairs.
func (s *Service) Exists(ctx context.Context, region, projectID, name string) (bool, error) {
	if name == "" {
		return false, nil
	}
	kp, err := s.keypairs(Tenant{Region: region, ProjectID: projectID}).Get(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return s.isVisible(ctx, kp), nil
}
