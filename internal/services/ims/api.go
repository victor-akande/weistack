package ims

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/pagination"
	"github.com/victor-akande/weistack/internal/core/reqbody"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Routes implements server.Service. Paths are those of the real API.
// IMS's API pages name no actions; these are the action table's
// (usermanual-permissions iam_11_0008). Images are created only from
// ECS servers, which is ims:serverImages:create.
func (s *Service) Routes(r chi.Router) {
	act, image := authz.Action, authz.Param("image", "image_id")
	r.Use(authz.Service(authz.ServiceOptions{Name: "ims", Style: apierr.StyleNested}))
	r.Use(reqbody.Use(requestBodies))
	r.Use(auditResource("image_id", "job_id"))
	r.With(reqctx.Op("ListImages"), act("ims:images:list")).Get("/v2/cloudimages", s.handle(s.handleListImages))
	r.With(reqctx.Op("CreateImage"), authz.DeferAction("ims:serverImages:create")).Post("/v2/cloudimages/action", s.handle(s.handleCreateImage))
	r.With(reqctx.Op("UpdateImage"), act("ims:images:updateImage", image)).Patch("/v2/cloudimages/{image_id}", s.handle(s.handleUpdateImage))
	r.With(reqctx.Op("GlanceShowImage"), act("ims:images:get", image)).Get("/v2/images/{image_id}", s.handle(s.handleShowImage))
	r.With(reqctx.Op("GlanceDeleteImage"), act("ims:images:deleteImage", image)).Delete("/v2/images/{image_id}", s.handle(s.handleDeleteImage))
	r.With(reqctx.Op("ShowJob"), act("ims:images:getJob")).Get("/v1/{project_id}/jobs/{job_id}", s.handle(s.handleShowJob))
	r.With(reqctx.Op("ShowImageQuota"), act("ims:quotas:get")).Get("/v1/cloudimages/quota", s.handle(s.handleShowImageQuota))
	r.With(reqctx.Op("AddImageTag"), authz.DeferAction("ims:images:setTags")).Post("/v2/{project_id}/images/{image_id}/tags", s.handle(s.handleAddImageTag))
	r.With(reqctx.Op("BatchAddOrDeleteTags"), authz.DeferAction("ims:images:setOrDeleteTags")).Post("/v2/{project_id}/images/{image_id}/tags/action", s.handle(s.handleBatchImageTags))
	r.With(reqctx.Op("DeleteImageTag"), authz.DeferAction("ims:images:deleteTags")).Delete("/v2/{project_id}/images/{image_id}/tags/{key}", s.handle(s.handleDeleteImageTag))
	r.With(reqctx.Op("ListImageTags"), act("ims:images:showImageTags", image)).Get("/v2/{project_id}/images/{image_id}/tags", s.handle(s.handleListImageTags))
	r.With(reqctx.Op("ListImagesTags"), act("ims:images:listImageTags")).Get("/v2/{project_id}/images/tags", s.handle(s.handleListImagesTags))
	r.With(reqctx.Op("ListImageByTags"), act("ims:images:listImagesByTag")).Post("/v2/{project_id}/images/resource_instances/action", s.handle(s.handleListImageByTags))
}

// listLimits bounds "limit" on ListImages: 1 to 1000, 1000 when omitted.
var listLimits = pagination.Limits{Default: 1000, Min: 1, Max: 1000}

type handler func(w http.ResponseWriter, r *http.Request, t Tenant) error

// handle adapts a handler: it resolves the tenant, renders errors in the
// IMS envelope and logs failures under the operation the route named
// (reqctx.Op).
func (s *Service) handle(fn handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		info := reqctx.From(r.Context())
		// The route named the operation (reqctx.Op) before authorizing it.
		op := info.Operation()

		err := fn(w, r, s.tenant(r))
		if err == nil {
			return
		}
		var apiErr *apierr.Error
		if !errors.As(err, &apiErr) && !errors.Is(err, store.ErrInvalidScope) {
			s.log.ErrorContext(r.Context(), "ims operation failed", "operation", op, "error", err)
		}
		apierr.Write(w, r, apierr.StyleNested, err)
	}
}

// tenant resolves the caller's project. IMS paths carry no project ID:
// SDKs send it in the X-Project-Id header, and without one the
// emulator's default project applies.
func (s *Service) tenant(r *http.Request) Tenant {
	t := Tenant{Region: reqctx.From(r.Context()).Region, ProjectID: s.defaultProject}
	if id := auth.FromContext(r.Context()).ProjectID; projectIDRE.MatchString(id) {
		t.ProjectID = id
	}
	return t
}

func (s *Service) handleListImages(w http.ResponseWriter, r *http.Request, t Tenant) error {
	q := r.URL.Query()
	f := ListImagesFilter{
		ImageType:       q.Get("__imagetype"),
		Visibility:      q.Get("visibility"),
		ID:              q.Get("id"),
		Name:            q.Get("name"),
		Status:          q.Get("status"),
		Platform:        q.Get("__platform"),
		OSType:          q.Get("__os_type"),
		OSBit:           q.Get("__os_bit"),
		Owner:           q.Get("owner"),
		Tag:             q.Get("tag"),
		DiskFormat:      q.Get("disk_format"),
		ContainerFormat: q.Get("container_format"),
		VirtualEnvType:  q.Get("virtual_env_type"),
		SortKey:         q.Get("sort_key"),
		SortDir:         q.Get("sort_dir"),
	}
	if raw := q.Get("protected"); raw != "" {
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return errInvalidRequest("protected %q is not a boolean", raw)
		}
		f.Protected = &b
	}
	page, err := pagination.ParseMarker(q, listLimits)
	if err != nil {
		return errInvalidRequest("%s", err)
	}

	all, err := s.ListImages(r.Context(), t, f)
	if err != nil {
		return err
	}
	out, err := pagination.ByMarker(all, func(img Image) string { return img.ID }, page)
	if err != nil {
		return errInvalidRequest("%s", err)
	}

	res := listImagesResponse{Images: out}
	// next_marker is only present when another page follows.
	if n := len(out); n > 0 && out[n-1].ID != all[len(all)-1].ID {
		res.PageInfo = &pageInfo{NextMarker: out[n-1].ID}
	}
	return httpx.WriteJSON(w, http.StatusOK, res)
}

func (s *Service) handleShowImage(w http.ResponseWriter, r *http.Request, t Tenant) error {
	img, err := s.GetImage(r.Context(), t, chi.URLParam(r, "image_id"))
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, img)
}

// decode reads a JSON body, mapping failures to IMS error codes.
func decode(r *http.Request, dst any) error {
	err := httpx.DecodeJSON(r, dst)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, httpx.ErrEmptyBody):
		return errEmptyBody
	default:
		return errInvalidRequest("%s", err)
	}
}

func (s *Service) handleCreateImage(w http.ResponseWriter, r *http.Request, t Tenant) error {
	var opt CreateImageOption
	decErr := decode(r, &opt)
	var tags []authz.RequestTag
	if decErr == nil {
		tags = createImageRequestTags(opt)
	}
	if err := authz.CheckRequest(r, "ims:serverImages:create", authz.Request{
		Resources: []authz.Resource{{Type: "image", Path: "*"}},
		Tags:      tags,
	}); err != nil {
		return err
	}
	if decErr != nil {
		return decErr
	}
	job, err := s.CreateImage(r.Context(), t, opt)
	if err != nil {
		return err
	}
	info := reqctx.From(r.Context())
	info.SetResource(job.Entities.ImageID, opt.Name)
	info.SetJob(job.JobID)
	return httpx.WriteJSON(w, http.StatusOK, createImageResponse{JobID: job.JobID})
}

func (s *Service) handleUpdateImage(w http.ResponseWriter, r *http.Request, t Tenant) error {
	var ops []PatchOp
	if err := decode(r, &ops); err != nil {
		return err
	}
	img, err := s.UpdateImage(r.Context(), t, chi.URLParam(r, "image_id"), ops)
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, img)
}

func (s *Service) handleDeleteImage(w http.ResponseWriter, r *http.Request, t Tenant) error {
	// The optional body ({"delete_backup": ...}) concerns full-ECS
	// images, which are not emulated; it is ignored.
	if err := s.DeleteImage(r.Context(), t, chi.URLParam(r, "image_id")); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Service) handleShowJob(w http.ResponseWriter, r *http.Request, t Tenant) error {
	// This is the one IMS path that names the project.
	t.ProjectID = chi.URLParam(r, "project_id")
	job, err := s.GetJob(r.Context(), t, chi.URLParam(r, "job_id"))
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, job)
}
