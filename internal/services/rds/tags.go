package rds

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

const (
	maxTagKeyLen   = 128
	maxTagValueLen = 255
)

type batchTagsRequest struct {
	Action string `json:"action"`
	Tags   []Tag  `json:"tags"`
}

// instanceTag mirrors the SDK model rds/v3 ResourceTag.
type instanceTag struct {
	Key     string `json:"key"`
	Value   string `json:"value"`
	TagType string `json:"tag_type"`
}

type listInstanceTagsResponse struct {
	Tags []instanceTag `json:"tags"`
}

// projectTag mirrors the SDK model rds/v3 ProjectTagInfoResponse.
type projectTag struct {
	Key    string   `json:"key"`
	Values []string `json:"values"`
}

type listProjectTagsResponse struct {
	Tags []projectTag `json:"tags"`
}

func validateTagKey(key string) error {
	n := utf8.RuneCountInString(key)
	if n < 1 || n > maxTagKeyLen {
		return errInvalid("tag key must be 1 to %d characters", maxTagKeyLen)
	}
	if strings.HasPrefix(key, " ") || strings.HasSuffix(key, " ") {
		return errInvalid("tag key must not start or end with a space")
	}
	if strings.HasPrefix(key, "_sys_") {
		return errInvalid("tag key must not start with _sys_")
	}
	return nil
}

func validateTags(tags []Tag) error {
	seen := make(map[string]bool, len(tags))
	for _, tag := range tags {
		if err := validateTagKey(tag.Key); err != nil {
			return err
		}
		if utf8.RuneCountInString(tag.Value) > maxTagValueLen {
			return errInvalid("tag value must be at most %d characters", maxTagValueLen)
		}
		if seen[tag.Key] {
			return errInvalid("tag keys must be unique: duplicate key %q", tag.Key)
		}
		seen[tag.Key] = true
	}
	return nil
}

func (s *Service) batchTags(r *http.Request, t Tenant, id, action string, tags []Tag) error {
	ctx := r.Context()
	if len(tags) == 0 {
		return errInvalid("tags must not be empty")
	}
	if err := validateTags(tags); err != nil {
		return err
	}
	_, err := s.instances(t).Update(ctx, id, func(inst *Instance) error {
		actionName := "rds:instance:createTag"
		if action == "delete" {
			actionName = "rds:instance:deleteTag"
		}
		reqTags := make([]authz.RequestTag, 0, len(tags)*2)
		for _, tag := range tags {
			if action == "delete" {
				found := false
				for _, existing := range inst.Tags {
					if existing.Key == tag.Key {
						reqTags = append(reqTags, authz.RequestTag{Key: tag.Key, Value: existing.Value, HasValue: true})
						found = true
						break
					}
				}
				if !found {
					reqTags = append(reqTags, authz.RequestTag{Key: tag.Key})
				}
				continue
			}
			reqTags = append(reqTags, authz.RequestTag{Key: tag.Key, Value: tag.Value, HasValue: true})
			for _, existing := range inst.Tags {
				if existing.Key == tag.Key && existing.Value != tag.Value {
					reqTags = append(reqTags, authz.RequestTag{Key: tag.Key, Value: existing.Value, HasValue: true})
					break
				}
			}
		}
		if err := authz.CheckRequest(r, actionName, authz.Request{Resources: []authz.Resource{{Type: "instance", Path: id, Tags: rdsAuthzTags(inst.Tags), HasTags: true}}, Tags: reqTags}); err != nil {
			return err
		}
		if action == "create" {
			updated := slices.Clone(inst.Tags)
			for _, tg := range tags {
				if i := slices.IndexFunc(updated, func(existing Tag) bool { return existing.Key == tg.Key }); i >= 0 {
					updated[i].Value = tg.Value
					continue
				}
				updated = append(updated, tg)
			}
			if len(updated) > maxTags {
				return errInvalid("an instance can have at most %d tags", maxTags)
			}
			inst.Tags = updated
		} else {
			inst.Tags = slices.DeleteFunc(inst.Tags, func(existing Tag) bool {
				return slices.ContainsFunc(tags, func(d Tag) bool { return d.Key == existing.Key })
			})
		}
		inst.Updated = s.now().UTC()
		return nil
	})
	if errors.Is(err, store.ErrNotFound) {
		return errInstanceNotFound(id)
	}
	return err
}

func rdsAuthzTags(tags []Tag) []authz.Tag {
	out := make([]authz.Tag, len(tags))
	for i, tag := range tags {
		out[i] = authz.Tag{Key: tag.Key, Value: tag.Value}
	}
	return out
}

func (s *Service) listInstanceTags(ctx context.Context, t Tenant, id string) ([]instanceTag, error) {
	inst, err := s.GetInstance(ctx, t, id)
	if err != nil {
		return nil, err
	}
	out := make([]instanceTag, 0, len(inst.Tags))
	for _, tg := range inst.Tags {
		out = append(out, instanceTag{Key: tg.Key, Value: tg.Value, TagType: "user"})
	}
	return out, nil
}

func (s *Service) listProjectTags(ctx context.Context, t Tenant) ([]projectTag, error) {
	instances, err := s.instances(t).List(ctx, nil)
	if err != nil {
		return nil, err
	}
	byKey := map[string][]string{}
	for _, inst := range instances {
		for _, tg := range inst.Tags {
			if !slices.Contains(byKey[tg.Key], tg.Value) {
				byKey[tg.Key] = append(byKey[tg.Key], tg.Value)
			}
		}
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]projectTag, 0, len(keys))
	for _, k := range keys {
		vals := byKey[k]
		sort.Strings(vals)
		out = append(out, projectTag{Key: k, Values: vals})
	}
	return out, nil
}

func (s *Service) handleBatchTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	id := chi.URLParam(r, "instance_id")
	var req batchTagsRequest
	decErr := httpx.DecodeJSON(r, &req)
	if req.Action == "delete" {
		reqctx.From(r.Context()).SetOperation("BatchTagDelAction")
		if err := authz.Check(r, "rds:instance:deleteTag", authz.Resource{Type: "instance", Path: id}); err != nil {
			return err
		}
	} else {
		if err := authz.Check(r, "rds:instance:createTag", authz.Resource{Type: "instance", Path: id}); err != nil {
			return err
		}
		if decErr == nil && req.Action != "create" {
			return errInvalid("action must be create or delete")
		}
	}
	if decErr != nil {
		return errInvalid("The request body is invalid: %s", decErr)
	}
	if err := s.batchTags(r, t, id, req.Action, req.Tags); err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, struct{}{})
}

func (s *Service) handleListInstanceTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	tags, err := s.listInstanceTags(r.Context(), t, chi.URLParam(r, "instance_id"))
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, listInstanceTagsResponse{Tags: tags})
}

func (s *Service) handleListProjectTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	tags, err := s.listProjectTags(r.Context(), t)
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, listProjectTagsResponse{Tags: tags})
}
