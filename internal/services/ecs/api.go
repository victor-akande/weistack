package ecs

import (
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/pagination"
	"github.com/victor-akande/weistack/internal/core/reqbody"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/core/zones"
)

// Routes implements server.Service. Paths are those of the real API.
// Each route names the IAM action it needs (usermanual-permissions
// iam_11_0007, checked against each operation's API page); start, stop,
// reboot, delete, disk attachment and tag changes check theirs once the
// body is read.
func (s *Service) Routes(r chi.Router) {
	act, server, keypair := authz.Action, authz.Param("instance", "server_id"), authz.Param("keypair", "keypair_name")
	r.Use(authz.Service(authz.ServiceOptions{Name: "ecs", Style: apierr.StyleNested}))
	r.Use(reqbody.Use(requestBodies))
	r.Use(auditResource("server_id", "keypair_name", "job_id"))
	r.With(reqctx.Op("ListFlavors"), act("ecs:cloudServerFlavors:get")).Get("/v1/{project_id}/cloudservers/flavors", s.handle(s.handleListFlavors))
	r.With(reqctx.Op("ShowServerLimits"), act("ecs:cloudServerQuotas:get")).Get("/v1/{project_id}/cloudservers/limits", s.handle(s.handleShowLimits))

	// Pay-per-use creation exists under two versions with one body.
	r.With(reqctx.Op("CreatePostPaidServers"), authz.DeferAction("ecs:cloudServers:createServers")).Post("/v1/{project_id}/cloudservers", s.handle(s.handleCreateServers))
	r.With(reqctx.Op("CreateServers"), authz.DeferAction("ecs:cloudServers:createServers")).Post("/v1.1/{project_id}/cloudservers", s.handle(s.handleCreateServers))
	r.With(reqctx.Op("ListServersDetails"), act("ecs:cloudServers:listServersDetails")).Get("/v1/{project_id}/cloudservers/detail", s.handle(s.handleListServers))
	r.With(reqctx.Op("DeleteServers"), authz.DeferActions("ecs:cloudServers:deleteServers")).Post("/v1/{project_id}/cloudservers/delete", s.handle(s.handleDeleteServers))
	r.With(reqctx.Op("BatchAction"), authz.DeferActions("ecs:cloudServers:start", "ecs:cloudServers:stop", "ecs:cloudServers:reboot")).Post("/v1/{project_id}/cloudservers/action", s.handle(s.handleBatchAction))
	r.With(reqctx.Op("ListServerTags"), act("ecs:cloudServers:listServerTags")).Get("/v1/{project_id}/cloudservers/tags", s.handle(s.handleListProjectTags))
	r.With(reqctx.Op("ShowServer"), act("ecs:cloudServers:showServer", server)).Get("/v1/{project_id}/cloudservers/{server_id}", s.handle(s.handleShowServer))
	r.With(reqctx.Op("UpdateServer"), act("ecs:cloudServers:updateServer", server)).Put("/v1/{project_id}/cloudservers/{server_id}", s.handle(s.handleUpdateServer))
	r.With(reqctx.Op("ResizePostPaidServer"), act("ecs:cloudServers:resize", server)).Post("/v1/{project_id}/cloudservers/{server_id}/resize", s.handle(s.handleResize))
	r.With(reqctx.Op("ListServerBlockDevices"), act("ecs:cloudServers:listServerVolumeAttachments", server)).Get("/v1/{project_id}/cloudservers/{server_id}/block_device", s.handle(s.handleListBlockDevices))
	r.With(reqctx.Op("ShowServerBlockDevice"), act("ecs:cloudServers:showServerBlockDevice", server)).Get("/v1/{project_id}/cloudservers/{server_id}/block_device/{volume_id}", s.handle(s.handleShowBlockDevice))
	r.With(reqctx.Op("AttachServerVolume"), authz.DeferAction("ecs:cloudServers:attach")).Post("/v1/{project_id}/cloudservers/{server_id}/attachvolume", s.handle(s.handleAttachVolume))
	r.With(reqctx.Op("DetachServerVolume"), act("ecs:cloudServers:detachVolume", server)).Delete("/v1/{project_id}/cloudservers/{server_id}/detachvolume/{volume_id}", s.handle(s.handleDetachVolume))
	r.With(reqctx.Op("UpdateServerBlockDevice"), act("ecs:cloudServers:updateServerBlockDevice", server)).Put("/v1/{project_id}/cloudservers/{server_id}/block_device/{volume_id}", s.handle(s.handleUpdateBlockDevice))
	r.With(reqctx.Op("ShowServerTags"), act("ecs:cloudServers:showServerTags", server)).Get("/v1/{project_id}/cloudservers/{server_id}/tags", s.handle(s.handleShowTags))
	r.With(reqctx.Op("BatchServerTags"), authz.DeferActions("ecs:cloudServers:batchCreateServerTags", "ecs:cloudServers:batchDeleteServerTags")).Post("/v1/{project_id}/cloudservers/{server_id}/tags/action", s.handle(s.handleTagAction))
	// Querying a job needs no permission: its API page (ecs_02_0901)
	// has no authorization section.
	r.With(reqctx.Op("ShowJob"), authz.Public()).Get("/v1/{project_id}/jobs/{job_id}", s.handle(s.handleShowJob))
	// The Nova API is discarded and its page names no action; its
	// replacement, GET /v1/{project_id}/availability-zones (ecs_02_1501),
	// needs listServersDetails.
	r.With(reqctx.Op("NovaListAvailabilityZones"), act("ecs:cloudServers:listServersDetails")).Get("/v2.1/{project_id}/os-availability-zone", s.handle(s.handleListZones))
	// Nova SSH key pairs (DEW historical API v2.1; ECS SSHKeyActions).
	r.With(reqctx.Op("NovaCreateKeypair"), act("ecs:serverKeypairs:create")).Post("/v2.1/{project_id}/os-keypairs", s.handle(s.handleNovaCreateKeypair))
	r.With(reqctx.Op("NovaListKeypairs"), act("ecs:serverKeypairs:list")).Get("/v2.1/{project_id}/os-keypairs", s.handle(s.handleNovaListKeypairs))
	r.With(reqctx.Op("NovaShowKeypair"), act("ecs:serverKeypairs:get", keypair)).Get("/v2.1/{project_id}/os-keypairs/{keypair_name}", s.handle(s.handleNovaShowKeypair))
	r.With(reqctx.Op("NovaDeleteKeypair"), act("ecs:serverKeypairs:delete", keypair)).Delete("/v2.1/{project_id}/os-keypairs/{keypair_name}", s.handle(s.handleNovaDeleteKeypair))
}

// instances are the URN resources of servers.
func instances(ids []string) []authz.Resource {
	out := make([]authz.Resource, 0, len(ids))
	for _, id := range ids {
		out = append(out, authz.Resource{Type: "instance", Path: id})
	}
	return out
}

type handler func(w http.ResponseWriter, r *http.Request, t Tenant) error

// handle adapts a handler: it resolves the tenant, renders errors in the
// ECS envelope and logs failures under the operation the route named
// (reqctx.Op).
func (s *Service) handle(fn handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		info := reqctx.From(r.Context())
		// The route named the operation (reqctx.Op) before authorizing it.
		op := info.Operation()
		t := Tenant{Region: info.Region, ProjectID: chi.URLParam(r, "project_id")}

		err := fn(w, r, t)
		if err == nil {
			return
		}
		var apiErr *apierr.Error
		if !errors.As(err, &apiErr) && !errors.Is(err, store.ErrInvalidScope) {
			s.log.ErrorContext(r.Context(), "ecs operation failed", "operation", op, "error", err)
		}
		apierr.Write(w, r, apierr.StyleNested, err)
	}
}

// flavorLimits bounds "limit" on ListFlavors; without one every flavor
// is returned.
var flavorLimits = pagination.Limits{Default: math.MaxInt32, Min: 1, Max: math.MaxInt32}

type listFlavorsResponse struct {
	Flavors []Flavor `json:"flavors"`
}

func (s *Service) handleListFlavors(w http.ResponseWriter, r *http.Request, t Tenant) error {
	q := r.URL.Query()
	page, err := pagination.ParseMarker(q, flavorLimits)
	if err != nil {
		return errInvalidRequest("%s", err)
	}
	all := s.ListFlavors(t, q.Get("availability_zone"))
	if id := q.Get("flavor_id"); id != "" {
		kept := all[:0]
		for _, f := range all {
			if f.ID == id {
				kept = append(kept, f)
			}
		}
		all = kept
	}
	out, err := pagination.ByMarker(all, func(f Flavor) string { return f.ID }, page)
	if err != nil {
		return errInvalidRequest("%s", err)
	}
	return httpx.WriteJSON(w, http.StatusOK, listFlavorsResponse{Flavors: out})
}

// The types below mirror the SDK models ecs/v2 NovaAvailabilityZone and
// NovaAvailabilityZoneState.
type zoneState struct {
	Available bool `json:"available"`
}

type zoneInfo struct {
	ZoneState zoneState `json:"zoneState"`
	Hosts     []string  `json:"hosts"`
	ZoneName  string    `json:"zoneName"`
}

type listZonesResponse struct {
	AvailabilityZoneInfo []zoneInfo `json:"availabilityZoneInfo"`
}

func (s *Service) handleListZones(w http.ResponseWriter, _ *http.Request, t Tenant) error {
	res := listZonesResponse{AvailabilityZoneInfo: []zoneInfo{}}
	for _, az := range zones.Of(t.Region) {
		res.AvailabilityZoneInfo = append(res.AvailabilityZoneInfo, zoneInfo{ZoneState: zoneState{Available: true}, ZoneName: az})
	}
	return httpx.WriteJSON(w, http.StatusOK, res)
}

// decode reads a JSON body, mapping every failure to Ecs.0005.
func decode(r *http.Request, dst any) error {
	if err := httpx.DecodeJSON(r, dst); err != nil {
		return errInvalidRequest("request body is illegal: %s", err)
	}
	return nil
}

func (s *Service) handleCreateServers(w http.ResponseWriter, r *http.Request, t Tenant) error {
	var req createServersRequest
	if err := decode(r, &req); err != nil {
		if denied := s.checkServerCreate(r, t, nil); denied != nil {
			return denied
		}
		return err
	}
	if err := s.checkServerCreate(r, t, req.Server); err != nil {
		return err
	}
	if req.Server == nil {
		return errInvalidRequest("request body is illegal: it must contain a server object")
	}
	if req.DryRun {
		return apierr.NotImplemented("ecs", "CreateServers with dry_run")
	}
	job, ids, err := s.CreateServers(r.Context(), t, *req.Server)
	if err != nil {
		return err
	}
	info := reqctx.From(r.Context())
	if len(ids) == 1 {
		info.SetResource(ids[0], req.Server.Name)
	}
	info.SetJob(job.JobID)
	return httpx.WriteJSON(w, http.StatusOK, createServersResponse{JobID: job.JobID, ServerIDs: ids})
}

func (s *Service) handleShowServer(w http.ResponseWriter, r *http.Request, t Tenant) error {
	srv, err := s.GetServer(r.Context(), t, chi.URLParam(r, "server_id"))
	if err != nil {
		return err
	}
	disks, err := s.volumes.DisksOf(r.Context(), t.evs(), srv.ID)
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, serverResponse{Server: s.detail(r.Context(), t, srv, disks)})
}

// Paging of ListServersDetails: offset is a page number starting at 1,
// limit is the page size (25 when omitted, at most 1000).
const (
	defaultServerLimit = 25
	maxServerLimit     = 1000
)

func splitList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func (s *Service) handleListServers(w http.ResponseWriter, r *http.Request, t Tenant) error {
	q := r.URL.Query()
	limit, page := defaultServerLimit, 1
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > maxServerLimit {
			return errInvalidRequest("limit must be an integer from 1 to %d", maxServerLimit)
		}
		limit = n
	}
	if raw := q.Get("offset"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			return errInvalidRequest("offset must be a non-negative integer")
		}
		if n > 1 {
			page = n
		}
	}

	all, err := s.ListServers(r.Context(), t, ListServersFilter{
		Name:                q.Get("name"),
		Status:              q.Get("status"),
		Flavor:              q.Get("flavor"),
		IP:                  q.Get("ip"),
		IPEq:                q.Get("ip_eq"),
		ServerID:            q.Get("server_id"),
		ReservationID:       q.Get("reservation_id"),
		EnterpriseProjectID: q.Get("enterprise_project_id"),
		Tags:                splitList(q.Get("tags")),
		NotTags:             splitList(q.Get("not-tags")),
	})
	if err != nil {
		return err
	}
	disksBySrv, err := s.volumes.DisksByServer(r.Context(), t.evs())
	if err != nil {
		return err
	}
	window := pagination.ByOffset(all, pagination.Offset{Offset: (page - 1) * limit, Limit: limit})
	res := listServersResponse{Count: len(all), Servers: make([]ServerDetail, 0, len(window))}
	for _, srv := range window {
		res.Servers = append(res.Servers, s.detail(r.Context(), t, srv, disksBySrv[srv.ID]))
	}
	return httpx.WriteJSON(w, http.StatusOK, res)
}

func (s *Service) handleDeleteServers(w http.ResponseWriter, r *http.Request, t Tenant) error {
	var req deleteServersRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	ids := make([]string, 0, len(req.Servers))
	for _, ref := range req.Servers {
		ids = append(ids, ref.ID)
	}
	auditServers(r, ids)
	if err := authz.Check(r, "ecs:cloudServers:deleteServers", instances(ids)...); err != nil {
		return err
	}
	job, err := s.deleteServers(r.Context(), t, ids, req.DeletePublicIP, req.DeleteVolume)
	if err != nil {
		return err
	}
	reqctx.From(r.Context()).SetJob(job.JobID)
	return httpx.WriteJSON(w, http.StatusOK, jobResponse{JobID: job.JobID})
}

func (s *Service) handleShowJob(w http.ResponseWriter, r *http.Request, t Tenant) error {
	job, err := s.GetJob(r.Context(), t, chi.URLParam(r, "job_id"))
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, job)
}

func refIDs(refs []serverRef) []string {
	ids := make([]string, 0, len(refs))
	for _, ref := range refs {
		ids = append(ids, ref.ID)
	}
	return ids
}

// handleBatchAction serves start, stop and reboot, which share one path
// and are told apart by the body's single top-level key.
func (s *Service) handleBatchAction(w http.ResponseWriter, r *http.Request, t Tenant) error {
	var req batchActionRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	info := reqctx.From(r.Context())
	var (
		job Job
		err error
	)
	switch {
	case req.Start != nil && req.Stop == nil && req.Reboot == nil:
		info.SetOperation("BatchStartServers")
		ids := refIDs(req.Start.Servers)
		auditServers(r, ids)
		if err := authz.Check(r, "ecs:cloudServers:start", instances(ids)...); err != nil {
			return err
		}
		job, err = s.StartServers(r.Context(), t, ids)
	case req.Stop != nil && req.Start == nil && req.Reboot == nil:
		info.SetOperation("BatchStopServers")
		ids := refIDs(req.Stop.Servers)
		auditServers(r, ids)
		if err := authz.Check(r, "ecs:cloudServers:stop", instances(ids)...); err != nil {
			return err
		}
		job, err = s.StopServers(r.Context(), t, ids, req.Stop.Type)
	case req.Reboot != nil && req.Start == nil && req.Stop == nil:
		info.SetOperation("BatchRebootServers")
		ids := refIDs(req.Reboot.Servers)
		auditServers(r, ids)
		if err := authz.Check(r, "ecs:cloudServers:reboot", instances(ids)...); err != nil {
			return err
		}
		job, err = s.RebootServers(r.Context(), t, ids, req.Reboot.Type)
	default:
		return errInvalidRequest("request body is illegal: it must contain exactly one of os-start, os-stop and reboot")
	}
	if err != nil {
		return err
	}
	info.SetJob(job.JobID)
	return httpx.WriteJSON(w, http.StatusOK, jobResponse{JobID: job.JobID})
}

func (s *Service) handleUpdateServer(w http.ResponseWriter, r *http.Request, t Tenant) error {
	var req updateServerRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	if req.Server == nil {
		return errInvalidRequest("request body is illegal: it must contain a server object")
	}
	srv, err := s.UpdateServer(r.Context(), t, chi.URLParam(r, "server_id"), *req.Server)
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, updateServerResponse{Server: s.updateResult(r.Context(), t, srv)})
}

func (s *Service) handleResize(w http.ResponseWriter, r *http.Request, t Tenant) error {
	var req resizeRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	if req.Resize == nil {
		return errInvalidRequest("request body is illegal: it must contain a resize object")
	}
	if req.DryRun {
		return apierr.NotImplemented("ecs", "ResizePostPaidServer with dry_run")
	}
	job, err := s.ResizeServer(r.Context(), t, chi.URLParam(r, "server_id"), *req.Resize)
	if err != nil {
		return err
	}
	reqctx.From(r.Context()).SetJob(job.JobID)
	return httpx.WriteJSON(w, http.StatusOK, jobResponse{JobID: job.JobID})
}

func (s *Service) handleShowTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	tags, err := s.GetServerTags(r.Context(), t, chi.URLParam(r, "server_id"))
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, serverTagsResponse{Tags: tags})
}

func (s *Service) handleTagAction(w http.ResponseWriter, r *http.Request, t Tenant) error {
	var req tagActionRequest
	decErr := decode(r, &req)
	id := chi.URLParam(r, "server_id")
	info := reqctx.From(r.Context())
	action := "ecs:cloudServers:batchCreateServerTags"
	switch req.Action {
	case "create":
		info.SetOperation("BatchCreateServerTags")
	case "delete":
		info.SetOperation("BatchDeleteServerTags")
		action = "ecs:cloudServers:batchDeleteServerTags"
	}
	switch {
	case decErr != nil:
		if denied := checkServerPathOnly(r, id, action); denied != nil {
			return denied
		}
		return decErr
	case req.Action != "create" && req.Action != "delete":
		if denied := checkServerPathOnly(r, id, action); denied != nil {
			return denied
		}
		return errInvalidRequest("action must be create or delete")
	case req.Action == "create" && len(req.Tags) > maxTags:
		if denied := checkServerPathOnly(r, id, action); denied != nil {
			return denied
		}
		return errTooManyTags
	}
	var err error
	if req.Action == "create" {
		err = s.tagWrite(r, t, id, action,
			func(stored []string) []authz.RequestTag { return upsertRequestTags(stored, req.Tags) },
			func() error { return validateAddTags(req.Tags) },
			func(srv *Server) error { return applyAddTags(srv, req.Tags) })
	} else {
		err = s.tagWrite(r, t, id, action,
			func(stored []string) []authz.RequestTag { return deleteRequestTags(stored, req.Tags) },
			func() error { return validateDeleteTags(req.Tags) },
			func(srv *Server) error { return applyDeleteTags(srv, req.Tags) })
	}
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Service) handleListProjectTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	tags, err := s.ListProjectTags(r.Context(), t)
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, projectTagsResponse{Tags: tags})
}

func (s *Service) handleShowLimits(w http.ResponseWriter, r *http.Request, t Tenant) error {
	limits, err := s.ShowLimits(r.Context(), t)
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, showServerLimitsResponse{Absolute: limits})
}
