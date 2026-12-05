package ims

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/store"
)

const (
	maxTagKeyLen         = 36
	maxTagValueLen       = 43
	maxTagsPerImage      = 10
	maxDeleteTagKeyLen   = 127
	maxDeleteTagValueLen = 255
	maxFilterTags        = 10
	maxFilterTagValues   = 10
	maxFilterTagKeyLen   = 127
	maxFilterTagValueLen = 255
	maxMatchValueLen     = 255
	defaultTagFilterPage = 10
	maxTagFilterPage     = 1000
)

type addImageTagRequest struct {
	Tag *TagKeyValue `json:"tag"`
}

type batchImageTagsRequest struct {
	Action string         `json:"action"`
	Tags   []*TagKeyValue `json:"tags"`
}

type listImageTagsResponse struct {
	Tags []TagKeyValue `json:"tags"`
}

type projectImageTag struct {
	Key    string   `json:"key"`
	Values []string `json:"values"`
}

type listImagesTagsResponse struct {
	Tags []projectImageTag `json:"tags"`
}

type imageTagFilter struct {
	Key    string   `json:"key"`
	Values []string `json:"values"`
}

type imageTagMatch struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type listImageByTagsRequest struct {
	Action        string            `json:"action"`
	Tags          []*imageTagFilter `json:"tags"`
	TagsAny       []*imageTagFilter `json:"tags_any"`
	NotTags       []*imageTagFilter `json:"not_tags"`
	NotTagsAny    []*imageTagFilter `json:"not_tags_any"`
	Limit         any               `json:"limit"`
	Offset        any               `json:"offset"`
	Matches       []*imageTagMatch  `json:"matches"`
	WithoutAnyTag bool              `json:"without_any_tag"`
}

type imageTagResourceDetail struct {
	Status string `json:"status"`
}

type imageTagResource struct {
	ResourceID     string                 `json:"resource_id"`
	ResourceDetail imageTagResourceDetail `json:"resource_detail"`
	Tags           []TagKeyValue          `json:"tags"`
	ResourceName   string                 `json:"resource_name"`
}

type listImageByTagsFilterResponse struct {
	Resources  []imageTagResource `json:"resources"`
	TotalCount int                `json:"total_count"`
}

type listImageByTagsCountResponse struct {
	TotalCount int `json:"total_count"`
}

// errTagNotOwner is 403 IMG.0047 for tag operations against public images.
func errTagNotOwner(id string) *apierr.Error {
	return apierr.New(http.StatusForbidden, "IMG.0047", "Only the owner of image %s can perform this operation.", id)
}

// errTagKeyNotFound is 404 IMG.0027 for DeleteImageTag when the key is absent.
func errTagKeyNotFound(id, key string) *apierr.Error {
	return apierr.New(http.StatusNotFound, "IMG.0027", "The tag key %q does not exist on image %s.", key, id)
}

func decodeTagBody(r *http.Request, dst any) error {
	if err := httpx.DecodeJSON(r, dst); err != nil {
		return errInvalidRequest("%s", err)
	}
	return nil
}

func tagKey(raw string) string {
	k, _, _ := strings.Cut(raw, "=")
	return k
}

func formatImageTag(kv TagKeyValue) string {
	return kv.Key + "=" + kv.Value
}

func parseImageTags(raw []string) []TagKeyValue {
	out := make([]TagKeyValue, 0, len(raw))
	for _, s := range raw {
		k, v, _ := strings.Cut(s, "=")
		out = append(out, TagKeyValue{Key: k, Value: v})
	}
	return out
}

func validateImageTag(tg TagKeyValue) error {
	keyLen := utf8.RuneCountInString(tg.Key)
	if keyLen < 1 || keyLen > maxTagKeyLen {
		return errInvalidRequest("tag key must be between 1 and %d characters", maxTagKeyLen)
	}
	if utf8.RuneCountInString(tg.Value) > maxTagValueLen {
		return errInvalidRequest("tag value must not exceed %d characters", maxTagValueLen)
	}
	return nil
}

func validateDeleteImageTag(tg TagKeyValue) error {
	keyLen := utf8.RuneCountInString(tg.Key)
	if keyLen < 1 || keyLen > maxDeleteTagKeyLen {
		return errInvalidRequest("tag key must be between 1 and %d characters", maxDeleteTagKeyLen)
	}
	if utf8.RuneCountInString(tg.Value) > maxDeleteTagValueLen {
		return errInvalidRequest("tag value must not exceed %d characters", maxDeleteTagValueLen)
	}
	return nil
}

func upsertImageTags(cur []string, add []TagKeyValue) ([]string, error) {
	next := slices.Clone(cur)
	if next == nil {
		next = []string{}
	}
	for _, kv := range add {
		i := slices.IndexFunc(next, func(existing string) bool {
			return tagKey(existing) == kv.Key
		})
		if i >= 0 {
			next[i] = formatImageTag(kv)
			continue
		}
		next = append(next, formatImageTag(kv))
	}
	if len(next) > maxTagsPerImage {
		return nil, errInvalidRequest("number of tags exceeds maximum %d", maxTagsPerImage)
	}
	return next, nil
}

func deleteImageTags(cur []string, keys []string) []string {
	next := slices.DeleteFunc(slices.Clone(cur), func(existing string) bool {
		return slices.Contains(keys, tagKey(existing))
	})
	if len(next) == 0 {
		return []string{}
	}
	return next
}

func validateImageTagFilters(name string, filters []*imageTagFilter) error {
	if len(filters) > maxFilterTags {
		return errInvalidRequest("%s must not exceed %d keys", name, maxFilterTags)
	}
	seenKeys := make(map[string]bool, len(filters))
	for _, f := range filters {
		if f == nil {
			return errInvalidRequest("%s must not contain null", name)
		}
		keyLen := utf8.RuneCountInString(f.Key)
		if keyLen < 1 || keyLen > maxFilterTagKeyLen {
			return errInvalidRequest("%s key must be between 1 and %d characters", name, maxFilterTagKeyLen)
		}
		if seenKeys[f.Key] {
			return errInvalidRequest("duplicate key %q in %s", f.Key, name)
		}
		seenKeys[f.Key] = true

		if len(f.Values) > maxFilterTagValues {
			return errInvalidRequest("%s values for %q must not exceed %d items", name, f.Key, maxFilterTagValues)
		}
		seenVals := make(map[string]bool, len(f.Values))
		for _, v := range f.Values {
			if utf8.RuneCountInString(v) > maxFilterTagValueLen {
				return errInvalidRequest("%s value must not exceed %d characters", name, maxFilterTagValueLen)
			}
			if seenVals[v] {
				return errInvalidRequest("duplicate value %q for key %q in %s", v, f.Key, name)
			}
			seenVals[v] = true
		}
	}
	return nil
}

func validateImageTagMatches(matches []*imageTagMatch) error {
	seen := make(map[string]bool, len(matches))
	for _, m := range matches {
		if m == nil {
			return errInvalidRequest("matches must not contain null")
		}
		if m.Key != "resource_name" {
			return errInvalidRequest("matches key %q is invalid", m.Key)
		}
		if seen[m.Key] {
			return errInvalidRequest("duplicate matches key %q", m.Key)
		}
		seen[m.Key] = true
		if utf8.RuneCountInString(m.Value) > maxMatchValueLen {
			return errInvalidRequest("matches value must not exceed %d characters", maxMatchValueLen)
		}
	}
	return nil
}

func matchesOneFilter(tags []TagKeyValue, f *imageTagFilter) bool {
	return slices.ContainsFunc(tags, func(tg TagKeyValue) bool {
		if tg.Key != f.Key {
			return false
		}
		return len(f.Values) == 0 || slices.Contains(f.Values, tg.Value)
	})
}

func matchesAllFilters(tags []TagKeyValue, filters []*imageTagFilter) bool {
	for _, f := range filters {
		if !matchesOneFilter(tags, f) {
			return false
		}
	}
	return true
}

func matchesAnyFilter(tags []TagKeyValue, filters []*imageTagFilter) bool {
	for _, f := range filters {
		if matchesOneFilter(tags, f) {
			return true
		}
	}
	return false
}

func matchesImageTagQuery(tags []TagKeyValue, req listImageByTagsRequest) bool {
	if req.WithoutAnyTag {
		return len(tags) == 0
	}
	if len(req.Tags) > 0 && !matchesAllFilters(tags, req.Tags) {
		return false
	}
	if len(req.TagsAny) > 0 && !matchesAnyFilter(tags, req.TagsAny) {
		return false
	}
	if len(req.NotTags) > 0 && matchesAllFilters(tags, req.NotTags) {
		return false
	}
	if len(req.NotTagsAny) > 0 && matchesAnyFilter(tags, req.NotTagsAny) {
		return false
	}
	return true
}

func matchesImageName(name string, matches []*imageTagMatch) bool {
	for _, m := range matches {
		if name != m.Value {
			return false
		}
	}
	return true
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
		if err != nil || n > math.MaxInt32 || n < math.MinInt32 {
			return 0, false
		}
		return n, true
	default:
		return 0, false
	}
}

func (s *Service) updatePrivateImageTags(ctx context.Context, t Tenant, id string, fn func(cur []string) ([]string, error)) error {
	now := Time(s.now().UTC().Truncate(time.Second))
	_, err := s.privateImages(t).Update(ctx, id, func(img *Image) error {
		next, err := fn(img.Tags)
		if err != nil {
			return err
		}
		if len(next) == 0 {
			next = []string{}
		}
		img.Tags = next
		img.UpdatedAt = now
		return nil
	})
	if errors.Is(err, store.ErrNotFound) {
		if err := s.ensureSeeded(ctx, t.Region); err != nil {
			return err
		}
		if _, err := s.publicImages(t.Region).Get(ctx, id); err == nil {
			return errTagNotOwner(id)
		}
		return errImageNotFound(id)
	}
	return err
}

func (s *Service) handleAddImageTag(w http.ResponseWriter, r *http.Request, t Tenant) error {
	t.ProjectID = chi.URLParam(r, "project_id")
	id := chi.URLParam(r, "image_id")
	var req addImageTagRequest
	if err := decodeTagBody(r, &req); err != nil {
		if denied := checkImagePathOnly(r, id, "ims:images:setTags"); denied != nil {
			return denied
		}
		return err
	}
	var add []TagKeyValue
	if req.Tag != nil {
		add = []TagKeyValue{*req.Tag}
	}
	if err := s.tagWrite(r, t, id, "ims:images:setTags",
		func(stored []string) []authz.RequestTag { return upsertRequestTags(stored, add) },
		func() error {
			if req.Tag == nil {
				return errInvalidRequest("tag is required")
			}
			return validateImageTag(*req.Tag)
		},
		func(cur []string) ([]string, error) { return upsertImageTags(cur, add) },
	); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Service) handleBatchImageTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	t.ProjectID = chi.URLParam(r, "project_id")
	id := chi.URLParam(r, "image_id")
	var req batchImageTagsRequest
	decErr := decodeTagBody(r, &req)
	switch {
	case decErr != nil:
		if denied := checkImagePathOnly(r, id, "ims:images:setOrDeleteTags"); denied != nil {
			return denied
		}
		return decErr
	case req.Action != "create" && req.Action != "delete":
		if denied := checkImagePathOnly(r, id, "ims:images:setOrDeleteTags"); denied != nil {
			return denied
		}
		return errInvalidRequest("action %q must be create or delete", req.Action)
	}

	tags := make([]TagKeyValue, 0, len(req.Tags))
	for _, tp := range req.Tags {
		if tp != nil {
			tags = append(tags, *tp)
		}
	}
	validate := func() error {
		if len(req.Tags) == 0 {
			return errInvalidRequest("tags must not be empty")
		}
		seen := make(map[string]bool, len(req.Tags))
		for _, tp := range req.Tags {
			if tp == nil {
				return errInvalidRequest("tags must not contain null")
			}
			if req.Action == "create" {
				if err := validateImageTag(*tp); err != nil {
					return err
				}
			} else {
				if err := validateDeleteImageTag(*tp); err != nil {
					return err
				}
			}
			if seen[tp.Key] {
				return errInvalidRequest("duplicate tag key %q", tp.Key)
			}
			seen[tp.Key] = true
		}
		return nil
	}

	var err error
	if req.Action == "create" {
		err = s.tagWrite(r, t, id, "ims:images:setOrDeleteTags",
			func(stored []string) []authz.RequestTag { return upsertRequestTags(stored, tags) },
			validate,
			func(cur []string) ([]string, error) { return upsertImageTags(cur, tags) },
		)
	} else {
		keys := make([]string, len(tags))
		for i, tg := range tags {
			keys[i] = tg.Key
		}
		err = s.tagWrite(r, t, id, "ims:images:setOrDeleteTags",
			func(stored []string) []authz.RequestTag { return deleteRequestTags(stored, keys) },
			validate,
			func(cur []string) ([]string, error) { return deleteImageTags(cur, keys), nil },
		)
	}
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Service) handleDeleteImageTag(w http.ResponseWriter, r *http.Request, t Tenant) error {
	t.ProjectID = chi.URLParam(r, "project_id")
	id := chi.URLParam(r, "image_id")
	key := chi.URLParam(r, "key")
	if unescaped, err := url.PathUnescape(key); err == nil {
		key = unescaped
	}
	keys := []string{key}
	if err := s.tagWrite(r, t, id, "ims:images:deleteTags",
		func(stored []string) []authz.RequestTag { return deleteRequestTags(stored, keys) },
		func() error { return nil },
		func(cur []string) ([]string, error) {
			if !slices.ContainsFunc(cur, func(existing string) bool { return tagKey(existing) == key }) {
				return nil, errTagKeyNotFound(id, key)
			}
			return deleteImageTags(cur, keys), nil
		},
	); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Service) handleListImageTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	t.ProjectID = chi.URLParam(r, "project_id")
	img, err := s.ownImage(r.Context(), t, chi.URLParam(r, "image_id"), errTagNotOwner)
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, listImageTagsResponse{Tags: parseImageTags(img.Tags)})
}

func (s *Service) handleListImagesTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	t.ProjectID = chi.URLParam(r, "project_id")
	imgs, err := s.privateImages(t).List(r.Context(), nil)
	if err != nil {
		return err
	}
	byKey := map[string][]string{}
	for _, img := range imgs {
		for _, kv := range parseImageTags(img.Tags) {
			if !slices.Contains(byKey[kv.Key], kv.Value) {
				byKey[kv.Key] = append(byKey[kv.Key], kv.Value)
			}
		}
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]projectImageTag, 0, len(keys))
	for _, k := range keys {
		out = append(out, projectImageTag{Key: k, Values: byKey[k]})
	}
	return httpx.WriteJSON(w, http.StatusOK, listImagesTagsResponse{Tags: out})
}

func (s *Service) handleListImageByTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	t.ProjectID = chi.URLParam(r, "project_id")
	var req listImageByTagsRequest
	if err := decodeTagBody(r, &req); err != nil {
		return err
	}
	if req.Action != "filter" && req.Action != "count" {
		return errInvalidRequest("action %q must be filter or count", req.Action)
	}
	for _, pair := range []struct {
		name    string
		filters []*imageTagFilter
	}{
		{"tags", req.Tags},
		{"tags_any", req.TagsAny},
		{"not_tags", req.NotTags},
		{"not_tags_any", req.NotTagsAny},
	} {
		if err := validateImageTagFilters(pair.name, pair.filters); err != nil {
			return err
		}
	}
	if err := validateImageTagMatches(req.Matches); err != nil {
		return err
	}

	limit := defaultTagFilterPage
	offset := 0
	if req.Action == "filter" {
		if req.Limit != nil {
			n, ok := parseTagInt(req.Limit)
			if !ok || n < 1 || n > maxTagFilterPage {
				return errInvalidRequest("limit must be between 1 and %d", maxTagFilterPage)
			}
			limit = n
		}
		if req.Offset != nil {
			n, ok := parseTagInt(req.Offset)
			if !ok || n < 0 {
				return errInvalidRequest("offset must not be negative")
			}
			offset = n
		}
	}

	imgs, err := s.privateImages(t).List(r.Context(), nil)
	if err != nil {
		return err
	}
	var matched []Image
	for _, img := range imgs {
		if matchesImageTagQuery(parseImageTags(img.Tags), req) && matchesImageName(img.Name, req.Matches) {
			matched = append(matched, img)
		}
	}
	if req.Action == "count" {
		return httpx.WriteJSON(w, http.StatusOK, listImageByTagsCountResponse{TotalCount: len(matched)})
	}

	resources := []imageTagResource{}
	if offset < len(matched) {
		end := min(offset+limit, len(matched))
		for _, img := range matched[offset:end] {
			resources = append(resources, imageTagResource{
				ResourceID:     img.ID,
				ResourceDetail: imageTagResourceDetail{Status: img.Status},
				Tags:           parseImageTags(img.Tags),
				ResourceName:   img.Name,
			})
		}
	}
	return httpx.WriteJSON(w, http.StatusOK, listImageByTagsFilterResponse{
		Resources:  resources,
		TotalCount: len(matched),
	})
}
