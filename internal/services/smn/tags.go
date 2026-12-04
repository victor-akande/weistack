package smn

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

type tagInput struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type resourceTagView struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type listResourceTagsResponse struct {
	Tags []resourceTagView `json:"tags"`
}

type projectTagView struct {
	Key    string   `json:"key"`
	Values []string `json:"values"`
}

type listProjectTagsResponse struct {
	Tags []projectTagView `json:"tags"`
}

func checkTagResourceType(r *http.Request) error {
	if resType := chi.URLParam(r, "resource_type"); resType != tagResourceTypeTopic {
		return apierr.NotImplemented("smn", "tags for resource_type "+resType)
	}
	return nil
}

func validTagKey(k string) bool {
	if !utf8.ValidString(k) {
		return false
	}
	n := utf8.RuneCountInString(k)
	return n >= 1 && n <= maxTagKeyLen
}

func validTagValue(v string) bool {
	if !utf8.ValidString(v) {
		return false
	}
	return utf8.RuneCountInString(v) <= maxTagValueLen
}

func setTopicTags(tp *Topic, add []Tag) error {
	for _, tg := range add {
		i := slices.IndexFunc(tp.Tags, func(o Tag) bool { return o.Key == tg.Key })
		if i >= 0 {
			tp.Tags[i].Value = tg.Value
			continue
		}
		tp.Tags = append(tp.Tags, tg)
	}
	if len(tp.Tags) > maxTagsPerTopic {
		return errTooManyTags
	}
	return nil
}

func (s *Service) updateTagTopic(ctx context.Context, r *http.Request, t Tenant, action string, requestTags func([]Tag) []authz.RequestTag, fn func(*Topic) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	tp, err := s.resolveTagTopic(ctx, r, t)
	if err != nil {
		if authErr := authz.CheckRequest(r, action, authz.Request{Resources: []authz.Resource{{Type: "topic", Path: chi.URLParam(r, "resource_id"), Missing: true}}, Tags: requestTags(nil)}); authErr != nil {
			return authErr
		}
		return err
	}
	_, err = s.topics(t).Update(ctx, tp.Name, func(cur *Topic) error {
		if err := authz.CheckRequest(r, action, authz.Request{Resources: []authz.Resource{{Type: "topic", Path: tp.ID, Tags: smnAuthzTags(cur.Tags), HasTags: true}}, Tags: requestTags(cur.Tags)}); err != nil {
			return err
		}
		return fn(cur)
	})
	if errors.Is(err, store.ErrNotFound) {
		return errTopicNotFound
	}
	return err
}

func smnAuthzTags(tags []Tag) []authz.Tag {
	out := make([]authz.Tag, len(tags))
	for i, tag := range tags {
		out[i] = authz.Tag{Key: tag.Key, Value: tag.Value}
	}
	return out
}

func smnRequestTags(stored []Tag, add []Tag, keys []string, deleting bool) []authz.RequestTag {
	out := make([]authz.RequestTag, 0, len(add)+len(keys))
	if deleting {
		for _, key := range keys {
			found := false
			for _, tag := range stored {
				if tag.Key == key {
					out = append(out, authz.RequestTag{Key: key, Value: tag.Value, HasValue: true})
					found = true
					break
				}
			}
			if !found {
				out = append(out, authz.RequestTag{Key: key})
			}
		}
		return out
	}
	for _, tag := range add {
		out = append(out, authz.RequestTag{Key: tag.Key, Value: tag.Value, HasValue: true})
		for _, old := range stored {
			if old.Key == tag.Key && old.Value != tag.Value {
				out = append(out, authz.RequestTag{Key: old.Key, Value: old.Value, HasValue: true})
				break
			}
		}
	}
	return out
}

func (s *Service) handleCreateResourceTag(w http.ResponseWriter, r *http.Request, t Tenant) error {
	if authErr := authz.CheckRequest(r, "smn:tag:create", authz.Request{Resources: []authz.Resource{{Type: "topic", Path: chi.URLParam(r, "resource_id")}}}); authErr != nil {
		return authErr
	}
	if err := checkTagResourceType(r); err != nil {
		return err
	}
	var body struct {
		Tag *tagInput `json:"tag"`
	}
	if err := decodeJSON(r, &body); err != nil {
		if authErr := authz.CheckRequest(r, "smn:tag:create", authz.Request{Resources: []authz.Resource{{Type: "topic", Path: chi.URLParam(r, "resource_id")}}}); authErr != nil {
			return authErr
		}
		return err
	}
	if authErr := authz.CheckRequest(r, "smn:tag:create", authz.Request{Resources: []authz.Resource{{Type: "topic", Path: chi.URLParam(r, "resource_id")}}}); authErr != nil {
		return authErr
	}
	if body.Tag == nil {
		return errTagInvalid
	}
	if !validTagKey(body.Tag.Key) || !validTagValue(body.Tag.Value) {
		return errTagInvalid
	}
	if err := s.updateTagTopic(r.Context(), r, t, "smn:tag:create", func([]Tag) []authz.RequestTag {
		return []authz.RequestTag{{Key: body.Tag.Key, Value: body.Tag.Value, HasValue: true}}
	}, func(tp *Topic) error {
		return setTopicTags(tp, []Tag{Tag(*body.Tag)})
	}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Service) handleDeleteResourceTag(w http.ResponseWriter, r *http.Request, t Tenant) error {
	if authErr := authz.CheckRequest(r, "smn:tag:delete", authz.Request{Resources: []authz.Resource{{Type: "topic", Path: chi.URLParam(r, "resource_id")}}}); authErr != nil {
		return authErr
	}
	if err := checkTagResourceType(r); err != nil {
		return err
	}
	key := chi.URLParam(r, "key")
	if unescaped, err := url.PathUnescape(key); err == nil {
		key = unescaped
	}
	if key == "" || !utf8.ValidString(key) {
		if authErr := authz.CheckRequest(r, "smn:tag:delete", authz.Request{Resources: []authz.Resource{{Type: "topic", Path: chi.URLParam(r, "resource_id")}}}); authErr != nil {
			return authErr
		}
		return errTagInvalid
	}
	if err := s.updateTagTopic(r.Context(), r, t, "smn:tag:delete", func(stored []Tag) []authz.RequestTag { return smnRequestTags(stored, nil, []string{key}, true) }, func(tp *Topic) error {
		i := slices.IndexFunc(tp.Tags, func(o Tag) bool { return o.Key == key })
		if i < 0 {
			return errNotFound("tag key not found")
		}
		tp.Tags = slices.Delete(tp.Tags, i, i+1)
		return nil
	}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Service) handleListResourceTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	if err := checkTagResourceType(r); err != nil {
		return err
	}
	tp, err := s.resolveTagTopic(r.Context(), r, t)
	if err != nil {
		return err
	}
	tags := make([]resourceTagView, 0, len(tp.Tags))
	for _, tg := range tp.Tags {
		tags = append(tags, resourceTagView(tg))
	}
	slices.SortFunc(tags, func(a, b resourceTagView) int {
		return strings.Compare(a.Key, b.Key)
	})
	return httpx.WriteJSON(w, http.StatusOK, listResourceTagsResponse{Tags: tags})
}

func (s *Service) handleBatchCreateOrDeleteResourceTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	if authErr := authz.CheckRequest(r, "smn:tag:batchModify", authz.Request{Resources: []authz.Resource{{Type: "topic", Path: chi.URLParam(r, "resource_id")}}}); authErr != nil {
		return authErr
	}
	if err := checkTagResourceType(r); err != nil {
		return err
	}
	var body struct {
		Action string     `json:"action"`
		Tags   []tagInput `json:"tags"`
	}
	if err := decodeJSON(r, &body); err != nil {
		if authErr := authz.CheckRequest(r, "smn:tag:batchModify", authz.Request{Resources: []authz.Resource{{Type: "topic", Path: chi.URLParam(r, "resource_id")}}}); authErr != nil {
			return authErr
		}
		return err
	}
	if authErr := authz.CheckRequest(r, "smn:tag:batchModify", authz.Request{Resources: []authz.Resource{{Type: "topic", Path: chi.URLParam(r, "resource_id")}}}); authErr != nil {
		return authErr
	}
	switch body.Action {
	case "create":
		reqctx.From(r.Context()).SetOperation("BatchCreateResourceTags")
	case "delete":
		reqctx.From(r.Context()).SetOperation("BatchDeleteResourceTags")
	default:
		return errTagInvalid
	}
	if len(body.Tags) == 0 {
		return errTagInvalid
	}

	seen := make(map[string]struct{}, len(body.Tags))
	tags := make([]Tag, 0, len(body.Tags))
	for _, it := range body.Tags {
		if _, dup := seen[it.Key]; dup {
			return errTagInvalid
		}
		seen[it.Key] = struct{}{}
		if body.Action == "delete" {
			if it.Key == "" || !utf8.ValidString(it.Key) {
				return errTagInvalid
			}
			continue
		}
		if !validTagKey(it.Key) || !validTagValue(it.Value) {
			return errTagInvalid
		}
		tags = append(tags, Tag(it))
	}

	actionName := "smn:tag:batchModify"
	if body.Action == "create" {
		actionName = "smn:tag:batchModify"
	}
	if err := s.updateTagTopic(r.Context(), r, t, actionName, func(stored []Tag) []authz.RequestTag {
		keys := make([]string, 0, len(body.Tags))
		for _, it := range body.Tags {
			keys = append(keys, it.Key)
		}
		return smnRequestTags(stored, tags, keys, body.Action == "delete")
	}, func(tp *Topic) error {
		if body.Action == "create" {
			return setTopicTags(tp, tags)
		}
		tp.Tags = slices.DeleteFunc(tp.Tags, func(o Tag) bool {
			_, remove := seen[o.Key]
			return remove
		})
		return nil
	}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Service) handleListProjectTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	if err := checkTagResourceType(r); err != nil {
		return err
	}
	topics, err := s.topics(t).List(r.Context(), nil)
	if err != nil {
		return err
	}
	byKey := make(map[string]map[string]struct{})
	for _, tp := range topics {
		for _, tg := range tp.Tags {
			vals, ok := byKey[tg.Key]
			if !ok {
				vals = make(map[string]struct{})
				byKey[tg.Key] = vals
			}
			vals[tg.Value] = struct{}{}
		}
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	out := make([]projectTagView, 0, len(keys))
	for _, k := range keys {
		vals := make([]string, 0, len(byKey[k]))
		for v := range byKey[k] {
			vals = append(vals, v)
		}
		slices.Sort(vals)
		out = append(out, projectTagView{Key: k, Values: vals})
	}
	return httpx.WriteJSON(w, http.StatusOK, listProjectTagsResponse{Tags: out})
}
