package evs

import (
	"errors"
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
)

// Routes implements server.Service. Paths are those of the real API.
func (s *Service) Routes(r chi.Router) {
	act, vol, snap := authz.Action, authz.Param("volume", "volume_id"), authz.Param("snapshot", "snapshot_id")
	r.Use(authz.Service(authz.ServiceOptions{Name: "evs", Style: apierr.StyleNested}))
	r.Use(reqbody.Use(requestBodies))
	r.Use(auditResource("volume_id", "snapshot_id", "job_id", "target_project_id"))

	// Volumes (§3.1)
	r.With(reqctx.Op("CreateVolume"), authz.DeferAction("evs:volumes:create")).Post("/v2.1/{project_id}/cloudvolumes", s.handle(s.handleCreateVolume))
	r.With(reqctx.Op("ListVolumes"), act("evs:volumes:list")).Get("/v2/{project_id}/cloudvolumes/detail", s.handle(s.handleListVolumes))
	r.With(reqctx.Op("ShowVolume"), act("evs:volumes:get", vol)).Get("/v2/{project_id}/cloudvolumes/{volume_id}", s.handle(s.handleShowVolume))
	r.With(reqctx.Op("UpdateVolume"), act("evs:volumes:update", vol)).Put("/v2/{project_id}/cloudvolumes/{volume_id}", s.handle(s.handleUpdateVolume))
	r.With(reqctx.Op("DeleteVolume"), act("evs:volumes:delete", vol)).Delete("/v2/{project_id}/cloudvolumes/{volume_id}", s.handle(s.handleDeleteVolume))
	r.With(reqctx.Op("ResizeVolume"), act("evs:volumes:resize", vol)).Post("/v2.1/{project_id}/cloudvolumes/{volume_id}/action", s.handle(s.handleResizeVolume))

	// Snapshots (§3.2)
	r.With(reqctx.Op("CreateSnapshot"), authz.DeferAction("evs:snapshots:create")).Post("/v2/{project_id}/cloudsnapshots", s.handle(s.handleCreateSnapshot))
	r.With(reqctx.Op("ListSnapshots"), act("evs:snapshots:list")).Get("/v2/{project_id}/cloudsnapshots/detail", s.handle(s.handleListSnapshots))
	r.With(reqctx.Op("ShowSnapshot"), act("evs:snapshots:get", snap)).Get("/v2/{project_id}/cloudsnapshots/{snapshot_id}", s.handle(s.handleShowSnapshot))
	r.With(reqctx.Op("UpdateSnapshot"), act("evs:snapshots:update", snap)).Put("/v2/{project_id}/cloudsnapshots/{snapshot_id}", s.handle(s.handleUpdateSnapshot))
	r.With(reqctx.Op("DeleteSnapshot"), act("evs:snapshots:delete", snap)).Delete("/v2/{project_id}/cloudsnapshots/{snapshot_id}", s.handle(s.handleDeleteSnapshot))
	r.With(reqctx.Op("RollbackSnapshot"), authz.DeferAction("evs:snapshots:rollback")).Post("/v2/{project_id}/cloudsnapshots/{snapshot_id}/rollback", s.handle(s.handleRollbackSnapshot))

	// Tags (§3.3)
	r.With(reqctx.Op("BatchVolumeTags"), authz.DeferActions("evs:volumes:tagResource", "evs:volumes:unTagResource")).Post("/v2/{project_id}/cloudvolumes/{volume_id}/tags/action", s.handle(s.handleBatchVolumeTags))
	r.With(reqctx.Op("ShowVolumeTags"), act("evs:volumes:listTagsForResource", vol)).Get("/v2/{project_id}/cloudvolumes/{volume_id}/tags", s.handle(s.handleShowVolumeTags))
	r.With(reqctx.Op("ListVolumeTags"), act("evs:volumes:listTags")).Get("/v2/{project_id}/cloudvolumes/tags", s.handle(s.handleListVolumeTags))

	// Types, zones and jobs (§3.4)
	r.With(reqctx.Op("CinderListVolumeTypes"), act("evs:types:get")).Get("/v2/{project_id}/types", s.handle(s.handleListVolumeTypes))
	r.With(reqctx.Op("CinderListAvailabilityZones"), authz.Public()).Get("/v2/{project_id}/os-availability-zone", s.handle(s.handleListAvailabilityZones))
	r.With(reqctx.Op("ShowJob"), authz.Public()).Get("/v1/{project_id}/jobs/{job_id}", s.handle(s.handleShowJob))

	// Quotas
	r.With(reqctx.Op("CinderListQuotas"), act("evs:quotas:get")).Get("/v2/{project_id}/os-quota-sets/{target_project_id}", s.handle(s.handleListQuotas))
}

type handler func(w http.ResponseWriter, r *http.Request, t Tenant) error

// handle resolves the tenant, renders errors in the EVS envelope,
// {"error": {"code": ..., "message": ...}}, and logs failures under the
// operation the route named (reqctx.Op).
func (s *Service) handle(fn handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		info := reqctx.From(r.Context())
		// The route named the operation (reqctx.Op) before authorizing it.
		op := info.Operation()
		err := fn(w, r, Tenant{Region: info.Region, ProjectID: chi.URLParam(r, "project_id")})
		if err == nil {
			return
		}
		var apiErr *apierr.Error
		if !errors.As(err, &apiErr) && !errors.Is(err, store.ErrInvalidScope) {
			s.log.ErrorContext(r.Context(), "evs operation failed", "operation", op, "error", err)
		}
		apierr.Write(w, r, apierr.StyleNested, err)
	}
}

type showVolumeResponse struct {
	Volume volumeDetail `json:"volume"`
}

func (s *Service) handleShowVolume(w http.ResponseWriter, r *http.Request, t Tenant) error {
	id := chi.URLParam(r, "volume_id")
	v, err := s.volumes(t).Get(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		return errVolumeNotFound
	}
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, showVolumeResponse{Volume: detail(v, t, r)})
}

type listVolumesResponse struct {
	Count   int            `json:"count"`
	Volumes []volumeDetail `json:"volumes"`
}

const maxLimit = 1000

func (s *Service) handleListVolumes(w http.ResponseWriter, r *http.Request, t Tenant) error {
	q := r.URL.Query()
	page, err := pagination.ParseOffset(q, pagination.Limits{Default: maxLimit, Min: 1, Max: 1 << 30})
	switch {
	case errors.Is(err, pagination.ErrInvalidOffset):
		return errInvalidRequest
	case err != nil:
		return errInvalidLimit
	case page.Limit > maxLimit:
		return errLimitTooLarge
	}

	all, err := s.volumes(t).List(r.Context(), nil)
	if err != nil {
		return err
	}
	var ids map[string]bool
	if raw := strings.Trim(q.Get("ids"), "[]"); raw != "" {
		ids = map[string]bool{}
		for _, id := range strings.Split(raw, ",") {
			ids[strings.Trim(strings.TrimSpace(id), `"'`)] = true
		}
	}
	eq := func(want, got string) bool { return want == "" || want == got }
	matched := make([]volume, 0, len(all))
	for _, v := range all {
		if !eq(q.Get("id"), v.ID) ||
			!eq(q.Get("availability_zone"), v.AvailabilityZone) ||
			!eq(q.Get("status"), v.Status) ||
			(ids != nil && !ids[v.ID]) {
			continue
		}
		if srvID := q.Get("server_id"); srvID != "" && !hasServerAttachment(v, srvID) {
			continue
		}
		if name := q.Get("name"); name != "" && !strings.Contains(v.Name, name) {
			continue
		}
		if ma := q.Get("multiattach"); ma != "" {
			if want, err := strconv.ParseBool(ma); err == nil && v.Multiattach != want {
				continue
			}
		}
		if vtID := q.Get("volume_type_id"); vtID != "" {
			if vt, ok := volumeTypeByID[vtID]; !ok || v.VolumeType != vt {
				continue
			}
		}
		if ep := q.Get("enterprise_project_id"); ep != "" && ep != "all_granted_eps" {
			volEP := v.EnterpriseProjectID
			if volEP == "" {
				volEP = "0"
			}
			if volEP != ep {
				continue
			}
		}
		matched = append(matched, v)
	}

	out := listVolumesResponse{Count: len(matched), Volumes: []volumeDetail{}}
	for _, v := range pagination.ByOffset(matched, page) {
		out.Volumes = append(out.Volumes, detail(v, t, r))
	}
	return httpx.WriteJSON(w, http.StatusOK, out)
}
