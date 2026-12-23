// Package smn emulates Huawei Cloud's Simple Message Notification (SMN v2)
// service mounted on smn.{region}.myhuaweicloud.com (path prefix /smn).
//
// Request and response shapes mirror huaweicloud-sdk-go-v3 services/smn/v2.
package smn

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/hostpattern"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/quota"
	"github.com/victor-akande/weistack/internal/core/reqbody"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/core/vault"
)

// Tenant identifies the region and project a request acts on.
type Tenant struct {
	Region    string
	ProjectID string
}

// Resolver resolves hostnames to IP addresses for outbound SMN deliveries.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Deps are the dependencies of the SMN service.
type Deps struct {
	Store     store.Store
	IDs       *ids.Generator
	Logger    *slog.Logger
	Vault     *vault.Vault
	Quotas    quota.Limits
	Directory *identity.Directory
	Allow     []*hostpattern.Pattern // -smn-allow, compiled
	Resolver  Resolver               // default net.DefaultResolver
	Dial      func(ctx context.Context, network, addr string) (net.Conn, error)
	Clock     lifecycle.Clock // default lifecycle.SystemClock{}
}

// Service is the SMN emulator.
type Service struct {
	store store.Store
	ids   *ids.Generator
	log   *slog.Logger
	// interfaceAddrs lists this machine's addresses; nil is
	// net.InterfaceAddrs. Tests inject a failure (#243).
	interfaceAddrs func() ([]net.Addr, error)
	vault          *vault.Vault
	quotas         quota.Limits
	dir            *identity.Directory
	guard          *guard
	resolver       Resolver
	dial           func(ctx context.Context, network, addr string) (net.Conn, error)
	clock          lifecycle.Clock

	rtMu sync.RWMutex
	rt   Runtime

	signMu sync.Mutex

	// onConfirmToken is a test-only hook notified when a confirmation token
	// is issued (used until delivery exists in PR 3).
	onConfirmToken func(subURN, token string)

	// mu serialises topic/template/subscription creation and mutations.
	mu sync.Mutex
}

// New returns a new SMN service.
func New(d Deps) (*Service, error) {
	if d.Store == nil || d.IDs == nil || d.Logger == nil || d.Vault == nil {
		return nil, errors.New("smn: Store, IDs, Logger and Vault are required")
	}
	if d.Clock == nil {
		d.Clock = lifecycle.SystemClock{}
	}
	if d.Resolver == nil {
		d.Resolver = net.DefaultResolver
	}
	return &Service{
		store:    d.Store,
		ids:      d.IDs,
		log:      d.Logger,
		vault:    d.Vault,
		quotas:   d.Quotas,
		dir:      d.Directory,
		guard:    newGuard(d.Allow, nil, nil),
		resolver: d.Resolver,
		dial:     d.Dial,
		clock:    d.Clock,
	}, nil
}

// setOwnAddrs configures the listener addresses and local interface addresses
// that the endpoint guard refuses.
func (s *Service) setOwnAddrs(own []netip.AddrPort, ifaceAddrs []netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.guard.setOwn(own, ifaceAddrs)
}

// Name implements server.Service.
func (s *Service) Name() string { return "smn" }

// Version implements server.Service.
func (s *Service) Version() string { return "v2" }

// Routes implements server.Service.
func (s *Service) Routes(r chi.Router) {
	act := authz.Action
	anyTopic := authz.Fixed("topic", "*")
	anyTemplate := authz.Fixed("template", "*")
	tmplRes := authz.Param("template", "message_template_id")
	svcOpt := authz.Service(authz.ServiceOptions{
		Name:  "smn",
		Style: apierr.StyleRequestIDCodeMessage,
		Deny:  denied,
	})

	// Public subscription link and signing certificate routes (not under a project).
	r.Group(func(r chi.Router) {
		r.Use(svcOpt)
		r.With(reqctx.Op("ConfirmSubscription"), authz.Public()).Get("/rest/v2/notifications/subscription/confirm", s.handleLink(s.handleConfirmSubscription))
		r.With(reqctx.Op("UnsubscribeSubscription"), authz.Public()).Get("/rest/v2/notifications/subscription/unsubscribe", s.handleLink(s.handleUnsubscribeSubscription))
		r.With(reqctx.Op("DownloadHttpCert"), authz.Public()).Get("/smn/{certificate_id}", s.handle(s.handleDownloadCert))
		r.With(reqctx.Op("DownloadHttpSignCert"), authz.Public()).Get("/v2/notifications/certifications/download/{certificate_id}", s.handle(s.handleDownloadCert))
	})

	r.Route("/v2/{project_id}", func(r chi.Router) {
		r.Use(svcOpt)
		r.Use(reqbody.Use(requestBodies))

		// Topics.
		r.With(reqctx.Op("CreateTopic"), act("smn:topic:create", anyTopic)).Post("/notifications/topics", s.handle(s.handleCreateTopic))
		r.With(reqctx.Op("ListTopics"), act("smn:topic:listTopic", anyTopic)).Get("/notifications/topics", s.handle(s.handleListTopics))
		r.With(reqctx.Op("ListTopicDetails"), s.reportTopic, act("smn:topic:get", s.topicResource)).Get("/notifications/topics/{topic_urn}", s.handle(s.handleListTopicDetails))
		r.With(reqctx.Op("UpdateTopic"), s.reportTopic, act("smn:topic:updateTopic", s.topicResource)).Put("/notifications/topics/{topic_urn}", s.handle(s.handleUpdateTopic))
		r.With(reqctx.Op("DeleteTopic"), s.reportTopic, act("smn:topic:delete", s.topicResource)).Delete("/notifications/topics/{topic_urn}", s.handle(s.handleDeleteTopic))
		r.With(reqctx.Op("PublishMessage"), s.reportTopic, act("smn:topic:publish", s.topicResource)).Post("/notifications/topics/{topic_urn}/publish", s.handle(s.handlePublishMessage))

		// Topic attributes.
		r.With(reqctx.Op("ListTopicAttributes"), s.reportTopic, act("smn:topic:listAttributes", s.topicResource)).Get("/notifications/topics/{topic_urn}/attributes", s.handle(s.handleListTopicAttributes))
		r.With(reqctx.Op("UpdateTopicAttribute"), s.reportTopic, act("smn:topic:updateAttribute", s.topicResource)).Put("/notifications/topics/{topic_urn}/attributes/{name}", s.handle(s.handleUpdateTopicAttribute))
		r.With(reqctx.Op("DeleteTopicAttributeByName"), s.reportTopic, act("smn:topic:deleteAttribute", s.topicResource)).Delete("/notifications/topics/{topic_urn}/attributes/{name}", s.handle(s.handleDeleteTopicAttributeByName))
		r.With(reqctx.Op("DeleteTopicAttributes"), s.reportTopic, act("smn:topic:deleteAttribute", s.topicResource)).Delete("/notifications/topics/{topic_urn}/attributes", s.handle(s.handleDeleteTopicAttributes))

		// Subscriptions.
		r.With(reqctx.Op("AddSubscription"), s.reportTopic, act("smn:topic:subscribe", s.topicResource)).Post("/notifications/topics/{topic_urn}/subscriptions", s.handle(s.handleAddSubscription))
		r.With(reqctx.Op("ListSubscriptions"), act("smn:topic:listSubscriptions", anyTopic)).Get("/notifications/subscriptions", s.handle(s.handleListSubscriptions))
		r.With(reqctx.Op("ListSubscriptionsByTopic"), s.reportTopic, act("smn:topic:listSubscriptionsByTopic", s.topicResource)).Get("/notifications/topics/{topic_urn}/subscriptions", s.handle(s.handleListSubscriptionsByTopic))
		r.With(reqctx.Op("UpdateSubscription"), s.reportTopic, act("smn:topic:updateSubscription", s.topicResource)).Put("/notifications/topics/{topic_urn}/subscriptions/{subscription_urn}", s.handle(s.handleUpdateSubscription))
		r.With(reqctx.Op("CancelSubscription"), s.reportSubscription, act("smn:topic:deleteSubscription", s.subscriptionTopicResource)).Delete("/notifications/subscriptions/{subscription_urn}", s.handle(s.handleCancelSubscription))
		r.With(reqctx.Op("DeleteSubscriptionsByTopic"), s.reportTopic, act("smn:topic:deleteSubscription", s.topicResource)).Delete("/notifications/topics/{topic_urn}/subscriptions/{subscription_urn}", s.handle(s.handleDeleteSubscriptionsByTopic))

		// Message templates.
		r.With(reqctx.Op("CreateMessageTemplate"), act("smn:template:create", anyTemplate)).Post("/notifications/message_template", s.handle(s.handleCreateMessageTemplate))
		r.With(reqctx.Op("ListMessageTemplates"), act("smn:template:listTemplates", anyTemplate)).Get("/notifications/message_template", s.handle(s.handleListMessageTemplates))
		r.With(reqctx.Op("ListMessageTemplateDetails"), s.reportTemplate, act("smn:template:get", tmplRes)).Get("/notifications/message_template/{message_template_id}", s.handle(s.handleListMessageTemplateDetails))
		r.With(reqctx.Op("UpdateMessageTemplate"), s.reportTemplate, act("smn:template:update", tmplRes)).Put("/notifications/message_template/{message_template_id}", s.handle(s.handleUpdateMessageTemplate))
		r.With(reqctx.Op("DeleteMessageTemplate"), s.reportTemplate, act("smn:template:delete", tmplRes)).Delete("/notifications/message_template/{message_template_id}", s.handle(s.handleDeleteMessageTemplate))

		// Topic tags (without /notifications).
		r.With(reqctx.Op("ListProjectTags"), act("smn:tag:list", anyTopic)).Get("/{resource_type}/tags", s.handle(s.handleListProjectTags))
		r.With(reqctx.Op("CreateResourceTag"), s.reportTagTopic, authz.DeferAction("smn:tag:create")).Post("/{resource_type}/{resource_id}/tags", s.handle(s.handleCreateResourceTag))
		r.With(reqctx.Op("DeleteResourceTag"), s.reportTagTopic, authz.DeferAction("smn:tag:delete")).Delete("/{resource_type}/{resource_id}/tags/{key}", s.handle(s.handleDeleteResourceTag))
		r.With(reqctx.Op("ListResourceTags"), s.reportTagTopic, act("smn:tag:list", s.tagTopicResource)).Get("/{resource_type}/{resource_id}/tags", s.handle(s.handleListResourceTags))
		r.With(reqctx.Op("BatchCreateOrDeleteResourceTags"), s.reportTagTopic, authz.DeferAction("smn:tag:batchModify")).Post("/{resource_type}/{resource_id}/tags/action", s.handle(s.handleBatchCreateOrDeleteResourceTags))
	})
}

type handler func(w http.ResponseWriter, r *http.Request, t Tenant) error

func (s *Service) handle(fn handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		info := reqctx.From(ctx)
		op := info.Operation()
		t := Tenant{Region: info.Region, ProjectID: chi.URLParam(r, "project_id")}

		err := fn(w, r, t)
		if err == nil {
			return
		}
		var apiErr *apierr.Error
		if !errors.As(err, &apiErr) {
			switch {
			case errors.Is(err, apierr.ErrDataFull):
				apiErr = apierr.ErrDataFull
			case errors.Is(err, store.ErrInvalidScope):
				apiErr = apierr.ErrNoSuchAPI
			default:
				s.log.ErrorContext(ctx, "smn operation failed", "operation", op)
				apiErr = errInternal
			}
		}
		apierr.Write(w, r, apierr.StyleRequestIDCodeMessage, apiErr)
	}
}

type linkHandler func(w http.ResponseWriter, r *http.Request) error

func (s *Service) handleLink(fn linkHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		info := reqctx.From(ctx)
		err := fn(w, r)
		if err == nil {
			return
		}
		var apiErr *apierr.Error
		if !errors.As(err, &apiErr) {
			switch {
			case errors.Is(err, apierr.ErrDataFull):
				apiErr = apierr.ErrDataFull
			case errors.Is(err, store.ErrInvalidScope):
				apiErr = apierr.ErrNoSuchAPI
			default:
				s.log.ErrorContext(ctx, "smn operation failed", "operation", info.Operation())
				apiErr = errInternal
			}
		}
		writeLinkError(w, r, apiErr.Status, apiErr.Code, apiErr.Message)
	}
}

func decodeJSON(r *http.Request, dst any) error {
	if err := httpx.DecodeJSON(r, dst); err != nil {
		if errors.Is(err, httpx.ErrBodyTooLarge) {
			return apierr.New(http.StatusRequestEntityTooLarge, "WeiStack.0413", "request body too large")
		}
		return errBadRequest("the request body is not valid JSON")
	}
	return nil
}

func (s *Service) topics(t Tenant) store.Collection[Topic] {
	return store.Of[Topic](s.store, store.Scope{Region: t.Region, ProjectID: t.ProjectID, Kind: kindTopic})
}

func (s *Service) templates(t Tenant) store.Collection[Template] {
	return store.Of[Template](s.store, store.Scope{Region: t.Region, ProjectID: t.ProjectID, Kind: kindTemplate})
}

func (s *Service) subscriptions(t Tenant) store.Collection[Subscription] {
	return store.Of[Subscription](s.store, store.Scope{Region: t.Region, ProjectID: t.ProjectID, Kind: kindSubscription})
}

func (s *Service) nowMillis() int64 {
	return s.clock.Now().UTC().UnixMilli()
}

func (s *Service) findTopicByID(ctx context.Context, t Tenant, id string) (Topic, bool, error) {
	if id == "" {
		return Topic{}, false, nil
	}
	all, err := s.topics(t).List(ctx, func(tp Topic) bool { return tp.ID == id })
	if err != nil || len(all) == 0 {
		return Topic{}, false, err
	}
	return all[0], true, nil
}

// resolveTopicByURN validates {topic_urn}, checks that it belongs to tenant t,
// and loads the topic.
func (s *Service) resolveTopicByURN(ctx context.Context, t Tenant, rawURN string) (Topic, error) {
	region, projectID, name, ok := parseTopicURN(rawURN)
	if !ok {
		return Topic{}, errTopicURNInvalid
	}
	if region != t.Region || projectID != t.ProjectID {
		return Topic{}, errTopicNotFound
	}
	tp, err := s.topics(t).Get(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return Topic{}, errTopicNotFound
	}
	if err != nil {
		return Topic{}, err
	}
	return tp, nil
}

// resolveTagTopic loads the topic named by {resource_id} on a tag route.
// When X-SMN-RESOURCEID-TYPE is "name" (case-insensitive), resource_id is the
// topic name; otherwise it is the topic_id.
func (s *Service) resolveTagTopic(ctx context.Context, r *http.Request, t Tenant) (Topic, error) {
	resID := chi.URLParam(r, "resource_id")
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-SMN-RESOURCEID-TYPE")), "name") {
		tp, err := s.topics(t).Get(ctx, resID)
		if errors.Is(err, store.ErrNotFound) {
			return Topic{}, errTopicNotFound
		}
		if err != nil {
			return Topic{}, err
		}
		return tp, nil
	}
	tp, ok, err := s.findTopicByID(ctx, t, resID)
	if err != nil {
		return Topic{}, err
	}
	if !ok {
		return Topic{}, errTopicNotFound
	}
	return tp, nil
}

// topicResource builds the IAM 5.0 topic resource from {topic_urn} using
// topic.ID (W14). Returns false when the URN is malformed or the topic does
// not exist, letting the handler answer 400 or 404.
func (s *Service) topicResource(r *http.Request) (authz.Resource, bool) {
	t := Tenant{Region: reqctx.From(r.Context()).Region, ProjectID: chi.URLParam(r, "project_id")}
	tp, err := s.resolveTopicByURN(r.Context(), t, urnParam(r, "topic_urn"))
	if err != nil {
		return authz.Resource{}, false
	}
	return authz.Resource{Type: "topic", Path: tp.ID}, true
}

// subscriptionTopicResource builds the IAM 5.0 topic resource from
// {subscription_urn} for CancelSubscription.
func (s *Service) subscriptionTopicResource(r *http.Request) (authz.Resource, bool) {
	t := Tenant{Region: reqctx.From(r.Context()).Region, ProjectID: chi.URLParam(r, "project_id")}
	region, projectID, topicName, _, ok := parseSubscriptionURN(urnParam(r, "subscription_urn"))
	if !ok || region != t.Region || projectID != t.ProjectID {
		return authz.Resource{}, false
	}
	tp, err := s.topics(t).Get(r.Context(), topicName)
	if err != nil {
		return authz.Resource{}, false
	}
	return authz.Resource{Type: "topic", Path: tp.ID}, true
}

// tagTopicResource builds the IAM 5.0 topic resource from a tag route's
// {resource_type}/{resource_id}.
func (s *Service) tagTopicResource(r *http.Request) (authz.Resource, bool) {
	if chi.URLParam(r, "resource_type") != tagResourceTypeTopic {
		return authz.Resource{}, false
	}
	t := Tenant{Region: reqctx.From(r.Context()).Region, ProjectID: chi.URLParam(r, "project_id")}
	tp, err := s.resolveTagTopic(r.Context(), r, t)
	if err != nil {
		return authz.Resource{}, false
	}
	return authz.Resource{Type: "topic", Path: tp.ID}, true
}

// reportTopic records the topic URN and name on the request's audit event
// before authorization (W15).
func (s *Service) reportTopic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		urn := urnParam(r, "topic_urn")
		if urn != "" {
			_, _, name, ok := parseTopicURN(urn)
			if ok {
				reqctx.From(r.Context()).SetResource(urn, name)
			} else {
				reqctx.From(r.Context()).SetResource(urn, "")
			}
		}
		if subURN := urnParam(r, "subscription_urn"); subURN != "" {
			_, _, topicName, _, ok := parseSubscriptionURN(subURN)
			if ok {
				reqctx.From(r.Context()).SetResource(subURN, topicName)
			} else {
				reqctx.From(r.Context()).SetResource(subURN, "")
			}
		}
		next.ServeHTTP(w, r)
	})
}

// reportSubscription records the subscription URN and topic name on
// subscription-path routes before authorization.
func (s *Service) reportSubscription(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		subURN := urnParam(r, "subscription_urn")
		if subURN != "" {
			_, _, topicName, _, ok := parseSubscriptionURN(subURN)
			if ok {
				reqctx.From(r.Context()).SetResource(subURN, topicName)
			} else {
				reqctx.From(r.Context()).SetResource(subURN, "")
			}
		}
		next.ServeHTTP(w, r)
	})
}

// reportTagTopic records the topic URN and name on tag routes before
// authorization.
func (s *Service) reportTagTopic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		info := reqctx.From(ctx)
		if chi.URLParam(r, "resource_type") == tagResourceTypeTopic {
			t := Tenant{Region: info.Region, ProjectID: chi.URLParam(r, "project_id")}
			if tp, err := s.resolveTagTopic(ctx, r, t); err == nil {
				info.SetResource(topicURN(t, tp.Name), tp.Name)
			} else if resID := chi.URLParam(r, "resource_id"); resID != "" {
				if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-SMN-RESOURCEID-TYPE")), "name") {
					info.SetResource(topicURN(t, resID), resID)
				} else {
					info.SetResource(resID, "")
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// reportTemplate records the template ID (and name when found) on the
// request's audit event before authorization.
func (s *Service) reportTemplate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		info := reqctx.From(ctx)
		id := chi.URLParam(r, "message_template_id")
		if id != "" {
			info.SetResource(id, "")
			t := Tenant{Region: info.Region, ProjectID: chi.URLParam(r, "project_id")}
			if tmpl, err := s.templates(t).Get(ctx, id); err == nil {
				info.SetResource(id, tmpl.Name)
			}
		}
		next.ServeHTTP(w, r)
	})
}

// TopicProject returns the region and project of the topic a URN names,
// if the topic exists, for services that send to SMN topics (Config's
// resource recorder). Which account owns the project is the caller's
// check.
func (s *Service) TopicProject(ctx context.Context, rawURN string) (region, projectID string, ok bool, err error) {
	region, projectID, name, valid := parseTopicURN(rawURN)
	if !valid {
		return "", "", false, nil
	}
	_, err = s.topics(Tenant{Region: region, ProjectID: projectID}).Get(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return region, projectID, true, nil
}
