package eip

import (
	"math"
	"net/http"
	"slices"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

func (s *Service) handleCreatePublicIPTag(w http.ResponseWriter, r *http.Request, t Tenant) error {
	id := chi.URLParam(r, "publicip_id")
	var req createPublicIPTagRequest
	if err := decode(r, &req, errInvalidPublicIP); err != nil {
		if denied := checkPathOnly(r, id, "eip:publicIps:createTags"); denied != nil {
			return denied
		}
		return err
	}
	var add []tag
	if req.Tag != nil {
		add = []tag{*req.Tag}
	}
	if err := s.tagWrite(r, t, id, "eip:publicIps:createTags",
		func(stored []tag) []authz.RequestTag { return upsertRequestTags(stored, add) },
		func() error {
			if req.Tag == nil {
				return errInvalidPublicIP("tag is required")
			}
			return validateTag(*req.Tag)
		},
		func(pip *publicIP) error {
			upsertTags(pip, add)
			return nil
		},
	); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Service) handleShowPublicIPTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	tags, err := s.showPublicIPTags(r.Context(), t, chi.URLParam(r, "publicip_id"))
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, showPublicIPTagsResponse{Tags: tags})
}

func (s *Service) handleDeletePublicIPTag(w http.ResponseWriter, r *http.Request, t Tenant) error {
	id := chi.URLParam(r, "publicip_id")
	key := chi.URLParam(r, "key")
	keys := []string{key}
	if err := s.tagWrite(r, t, id, "eip:publicIps:deleteTags",
		func(stored []tag) []authz.RequestTag { return deleteRequestTags(stored, keys) },
		func() error { return nil },
		func(pip *publicIP) error {
			pip.Tags = slices.DeleteFunc(pip.Tags, func(existing tag) bool {
				return existing.Key == key
			})
			return nil
		},
	); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Service) handleBatchPublicIPTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	id := chi.URLParam(r, "publicip_id")
	var req batchPublicIPTagsRequest
	decErr := decode(r, &req, errInvalidPublicIP)
	action := "eip:publicIps:createTags"
	if req.Action == "delete" {
		reqctx.From(r.Context()).SetOperation("BatchDeletePublicipTags")
		action = "eip:publicIps:deleteTags"
	}
	switch {
	case decErr != nil:
		if denied := checkPathOnly(r, id, action); denied != nil {
			return denied
		}
		return decErr
	case req.Action != "create" && req.Action != "delete":
		if denied := checkPathOnly(r, id, action); denied != nil {
			return denied
		}
		return errInvalidPublicIP("invalid action %q", req.Action)
	}
	validate := func() error {
		if len(req.Tags) == 0 {
			return errInvalidPublicIP("tags must not be empty")
		}
		for _, tg := range req.Tags {
			if err := validateTag(tg); err != nil {
				return err
			}
		}
		return nil
	}
	var err error
	if req.Action == "create" {
		err = s.tagWrite(r, t, id, action,
			func(stored []tag) []authz.RequestTag { return upsertRequestTags(stored, req.Tags) },
			validate,
			func(pip *publicIP) error {
				upsertTags(pip, req.Tags)
				return nil
			},
		)
	} else {
		keys := make([]string, 0, len(req.Tags))
		for _, tg := range req.Tags {
			keys = append(keys, tg.Key)
		}
		err = s.tagWrite(r, t, id, action,
			func(stored []tag) []authz.RequestTag { return deleteRequestTags(stored, keys) },
			validate,
			func(pip *publicIP) error {
				pip.Tags = slices.DeleteFunc(pip.Tags, func(existing tag) bool {
					return slices.ContainsFunc(req.Tags, func(d tag) bool {
						return d.Key == existing.Key
					})
				})
				return nil
			},
		)
	}
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Service) handleListPublicIPsByTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	var req listPublicIPsByTagsRequest
	if err := decode(r, &req, errInvalidPublicIP); err != nil {
		return err
	}
	if req.Action != "filter" && req.Action != "count" {
		return errInvalidPublicIP("invalid action %q", req.Action)
	}

	limit := defaultTagFilterPage
	offset := 0
	if req.Action == "filter" {
		if req.Limit != nil {
			n, ok := parseTagInt(req.Limit)
			if !ok || n < 1 || n > maxTagFilterPage {
				return errInvalidPublicIP("limit must be between 1 and %d", maxTagFilterPage)
			}
			limit = n
		}
		if req.Offset != nil {
			n, ok := parseTagInt(req.Offset)
			if !ok || n < 0 {
				return errInvalidPublicIP("offset must not be negative")
			}
			offset = n
		}
	}

	pips, err := s.listPublicIPsByTags(r.Context(), t, req.Tags)
	if err != nil {
		return err
	}
	if req.Action == "count" {
		return httpx.WriteJSON(w, http.StatusOK, listPublicIPsByTagsResponse{TotalCount: len(pips)})
	}

	resources := []taggedResource{}
	if offset < len(pips) {
		end := min(offset+limit, len(pips))
		for _, pip := range pips[offset:end] {
			tags := []tag{}
			if len(pip.Tags) > 0 {
				tags = slices.Clone(pip.Tags)
			}
			resources = append(resources, taggedResource{
				ResourceDetail: nil,
				ResourceID:     pip.ID,
				ResourceName:   pip.Alias,
				Tags:           tags,
			})
		}
	}
	return httpx.WriteJSON(w, http.StatusOK, struct {
		Resources  []taggedResource `json:"resources"`
		TotalCount int              `json:"total_count"`
	}{
		Resources:  resources,
		TotalCount: len(pips),
	})
}

func (s *Service) handleListPublicIPTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	tags, err := s.listPublicIPTags(r.Context(), t)
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, listPublicIPTagsResponse{Tags: tags})
}

func parseTagInt(raw any) (int, bool) {
	switch v := raw.(type) {
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v {
			return 0, false
		}
		if v > float64(math.MaxInt32) || v < float64(math.MinInt32) {
			return 0, false
		}
		return int(v), true
	case string:
		n, err := strconv.Atoi(v)
		if err != nil {
			return 0, false
		}
		return n, true
	default:
		return 0, false
	}
}
