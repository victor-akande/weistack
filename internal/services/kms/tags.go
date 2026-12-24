package kms

import (
	"errors"
	"net/http"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/quota"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// Key tags (api-dew "Tag Management"): at most 20 per key, keys of 1 to
// 36 characters and values of up to 43, without control characters or
// *<>\=.

const (
	maxTagKey   = 36
	maxTagValue = 43
)

func validTagText(s string, limit int, empty bool) bool {
	n := utf8.RuneCountInString(s)
	if n > limit || n == 0 && !empty {
		return false
	}
	for _, c := range s {
		if c < 32 || strings.ContainsRune(`*<>\=`, c) {
			return false
		}
	}
	return true
}

// checkTag validates a tag and returns its value.
func checkTag(it tagItem) (string, error) {
	if !validTagText(it.Key, maxTagKey, false) {
		return "", errTagKey
	}
	v := ""
	if it.Value != nil {
		v = *it.Value
	}
	if !validTagText(v, maxTagValue, true) {
		return "", errTagValue
	}
	return v, nil
}

// setTags adds or replaces tags on a key.
func setTags(k *key, add []tag) error {
	for _, t := range add {
		i := slices.IndexFunc(k.Tags, func(o tag) bool { return o.Key == t.Key })
		if i >= 0 {
			k.Tags[i].Value = t.Value
			continue
		}
		k.Tags = append(k.Tags, t)
	}
	if len(k.Tags) > maxTags {
		return errTooManyTags
	}
	return nil
}

func tagViews(tags []tag) []tagView {
	out := make([]tagView, 0, len(tags))
	for _, t := range tags {
		out = append(out, tagView(t))
	}
	return out
}

func (s *Service) handleKeyTags(w http.ResponseWriter, r *http.Request, t tenant) error {
	k, err := s.find(r.Context(), t, chi.URLParam(r, "key_id"))
	if err != nil {
		return err
	}
	if err := authz.CheckRequest(r, "kms:cmk:getTags", authz.Request{Resources: []authz.Resource{{Type: "KeyId", Path: k.ID, Tags: keyAuthzTags(k.Tags), HasTags: true}}}); err != nil {
		return err
	}
	return write(w, struct {
		Tags         []tagView `json:"tags"`
		ExistTagsNum int       `json:"existTagsNum"`
	}{tagViews(k.Tags), len(k.Tags)})
}

type createTagRequest struct {
	Tag *tagItem `json:"tag"`
}

func (s *Service) handleCreateTag(w http.ResponseWriter, r *http.Request, t tenant) error {
	var b createTagRequest
	if err := decode(r, &b); err != nil {
		return err
	}
	if b.Tag == nil {
		if denied := authz.CheckRequest(r, "kms:cmk:createTag", authz.Request{Resources: []authz.Resource{{Type: "KeyId", Path: chi.URLParam(r, "key_id"), Missing: true}}}); denied != nil {
			return denied
		}
		return errMissing
	}
	v := ""
	if b.Tag.Value != nil {
		v = *b.Tag.Value
	}
	if _, err := s.update(r.Context(), t, chi.URLParam(r, "key_id"), func(k *key) error {
		if err := authz.CheckRequest(r, "kms:cmk:createTag", authz.Request{Resources: []authz.Resource{{Type: "KeyId", Path: k.ID, Tags: keyAuthzTags(k.Tags), HasTags: true}}, Tags: overwriteTags(k.Tags, []authz.RequestTag{{Key: b.Tag.Key, Value: v, HasValue: true}})}); err != nil {
			return err
		}
		if _, err := checkTag(*b.Tag); err != nil {
			return err
		}
		return setTags(k, []tag{{Key: b.Tag.Key, Value: v}})
	}); err != nil {
		if errors.Is(err, errNoKey) || errors.Is(err, errKeyID) {
			if denied := authz.CheckRequest(r, "kms:cmk:createTag", authz.Request{Resources: []authz.Resource{{Type: "KeyId", Path: chi.URLParam(r, "key_id"), Missing: true}}, Tags: []authz.RequestTag{{Key: b.Tag.Key, Value: v, HasValue: true}}}); denied != nil {
				return denied
			}
		}
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Service) handleDeleteTag(w http.ResponseWriter, r *http.Request, t tenant) error {
	name := chi.URLParam(r, "key")
	if _, err := s.update(r.Context(), t, chi.URLParam(r, "key_id"), func(k *key) error {
		v, ok := keyTagValue(k.Tags, name)
		tags := []authz.RequestTag{{Key: name}}
		if ok {
			tags[0].Value, tags[0].HasValue = v, true
		}
		if err := authz.CheckRequest(r, "kms:cmk:deleteTag", authz.Request{Resources: []authz.Resource{{Type: "KeyId", Path: k.ID, Tags: keyAuthzTags(k.Tags), HasTags: true}}, Tags: tags}); err != nil {
			return err
		}
		i := slices.IndexFunc(k.Tags, func(o tag) bool { return o.Key == name })
		if i < 0 {
			return errNoTag
		}
		k.Tags = slices.Delete(k.Tags, i, i+1)
		return nil
	}); err != nil {
		if errors.Is(err, errNoKey) || errors.Is(err, errKeyID) {
			if denied := authz.CheckRequest(r, "kms:cmk:deleteTag", authz.Request{Resources: []authz.Resource{{Type: "KeyId", Path: chi.URLParam(r, "key_id"), Missing: true}}, Tags: []authz.RequestTag{{Key: name}}}); denied != nil {
				return denied
			}
		}
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

type batchTagsRequest struct {
	Tags   []tagItem `json:"tags"`
	Action string    `json:"action"`
}

func (s *Service) handleBatchTags(w http.ResponseWriter, r *http.Request, t tenant) error {
	var b batchTagsRequest
	if err := decode(r, &b); err != nil {
		return err
	}
	if b.Action != "create" && b.Action != "delete" {
		if denied := authz.CheckRequest(r, "kms:cmk:createTags", authz.Request{Resources: []authz.Resource{{Type: "KeyId", Path: chi.URLParam(r, "key_id"), Missing: true}}}); denied != nil {
			return denied
		}
		return errAction
	}
	if b.Action == "delete" {
		// The route serves both actions; CTS names a delete apart.
		reqctx.From(r.Context()).SetOperation("BatchDeleteKmsTags")
	}
	if len(b.Tags) == 0 {
		return errTagList
	}
	tags := make([]tag, 0, len(b.Tags))
	requestTags := make([]authz.RequestTag, 0, len(b.Tags))
	for _, it := range b.Tags {
		if b.Action == "delete" {
			if !validTagText(it.Key, maxTagKey, false) {
				return errTagKey
			}
			tags = append(tags, tag{Key: it.Key})
			requestTags = append(requestTags, authz.RequestTag{Key: it.Key})
			continue
		}
		v, err := checkTag(it)
		if err != nil {
			return err
		}
		tags = append(tags, tag{Key: it.Key, Value: v})
		requestTags = append(requestTags, authz.RequestTag{Key: it.Key, Value: v, HasValue: true})
	}
	if _, err := s.update(r.Context(), t, chi.URLParam(r, "key_id"), func(k *key) error {
		act := "kms:cmk:createTags"
		if b.Action == "delete" {
			act = "kms:cmk:deleteTag"
		}
		stored := overwriteTags(k.Tags, requestTags)
		if b.Action == "delete" {
			stored = make([]authz.RequestTag, 0, len(requestTags))
			for _, rt := range requestTags {
				if v, ok := keyTagValue(k.Tags, rt.Key); ok {
					rt.Value, rt.HasValue = v, true
				}
				stored = append(stored, rt)
			}
		}
		if err := authz.CheckRequest(r, act, authz.Request{Resources: []authz.Resource{{Type: "KeyId", Path: k.ID, Tags: keyAuthzTags(k.Tags), HasTags: true}}, Tags: stored}); err != nil {
			return err
		}
		if b.Action == "create" {
			return setTags(k, tags)
		}
		// Deleting tags a key does not have is not an error.
		k.Tags = slices.DeleteFunc(k.Tags, func(o tag) bool {
			return slices.ContainsFunc(tags, func(d tag) bool { return d.Key == o.Key })
		})
		return nil
	}); err != nil {
		if errors.Is(err, errNoKey) || errors.Is(err, errKeyID) {
			act := "kms:cmk:createTags"
			if b.Action == "delete" {
				act = "kms:cmk:deleteTag"
			}
			if denied := authz.CheckRequest(r, act, authz.Request{Resources: []authz.Resource{{Type: "KeyId", Path: chi.URLParam(r, "key_id"), Missing: true}}, Tags: requestTags}); denied != nil {
				return denied
			}
		}
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func keyAuthzTags(tags []tag) []authz.Tag {
	out := make([]authz.Tag, len(tags))
	for i, t := range tags {
		out[i] = authz.Tag{Key: t.Key, Value: t.Value}
	}
	return out
}

// overwriteTags presents the new values and, for each tag they overwrite
// with a different value, the stored value too (#178 Rule H).
func overwriteTags(stored []tag, add []authz.RequestTag) []authz.RequestTag {
	out := make([]authz.RequestTag, 0, len(add))
	for _, rt := range add {
		out = append(out, rt)
		if v, ok := keyTagValue(stored, rt.Key); ok && v != rt.Value {
			out = append(out, authz.RequestTag{Key: rt.Key, Value: v, HasValue: true})
		}
	}
	return out
}

func keyTagValue(tags []tag, key string) (string, bool) {
	for _, t := range tags {
		if t.Key == key {
			return t.Value, true
		}
	}
	return "", false
}

func (s *Service) handleListAllTags(w http.ResponseWriter, r *http.Request, t tenant) error {
	keys, err := s.projectKeys(r.Context(), t)
	if err != nil {
		return err
	}
	values := map[string][]string{}
	for _, k := range keys {
		for _, tg := range k.Tags {
			if !slices.Contains(values[tg.Key], tg.Value) {
				values[tg.Key] = append(values[tg.Key], tg.Value)
			}
		}
	}
	names := make([]string, 0, len(values))
	for n := range values {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]tagFilter, 0, len(names))
	for _, n := range names {
		out = append(out, tagFilter{Key: n, Values: values[n]})
	}
	return write(w, struct {
		Tags []tagFilter `json:"tags"`
	}{out})
}

// Paging of resource_instances/action.
const (
	defaultTagLimit = 10
	maxTagLimit     = 1000
)

var (
	errTagLimit  = errLimit
	errOffset    = kmsErr(http.StatusBadRequest, "KMS.0417", "Invalid offset.")
	errMatches   = kmsErr(http.StatusBadRequest, "KMS.0415", "Invalid matches.")
	errTagFilter = kmsErr(http.StatusBadRequest, "KMS.0414", "Invalid tags.")
)

// matchesFilter reports whether a key has every tag the filter names,
// with one of its values (any value when it lists none).
func matchesFilter(k key, filters []tagFilter) bool {
	for _, f := range filters {
		i := slices.IndexFunc(k.Tags, func(t tag) bool { return t.Key == f.Key })
		if i < 0 || len(f.Values) > 0 && !slices.Contains(f.Values, k.Tags[i].Value) {
			return false
		}
	}
	return true
}

func (s *Service) handleListByTags(w http.ResponseWriter, r *http.Request, t tenant) error {
	var b listByTagsRequest
	if err := decode(r, &b); err != nil {
		return err
	}
	if b.Action != "filter" && b.Action != "count" {
		return errAction
	}
	limit, offset := defaultTagLimit, 0
	if b.Limit.set {
		if b.Limit.bad || b.Limit.v < 1 || b.Limit.v > maxTagLimit {
			return errTagLimit
		}
		limit = b.Limit.v
	}
	if b.Offset.set {
		if b.Offset.bad || b.Offset.v < 0 {
			return errOffset
		}
		offset = b.Offset.v
	}
	for _, f := range b.Tags {
		if !validTagText(f.Key, maxTagKey, false) {
			return errTagFilter
		}
	}
	name := ""
	for _, m := range b.Matches {
		if m.Key != "resource_name" || m.Value == nil {
			return errMatches
		}
		name = *m.Value
	}
	keys, err := s.projectKeys(r.Context(), t)
	if err != nil {
		return err
	}
	var hits []key
	for _, k := range keys {
		if matchesFilter(k, b.Tags) && (name == "" || strings.Contains(k.Alias, name)) {
			hits = append(hits, k)
		}
	}
	if b.Action == "count" {
		return write(w, struct {
			TotalCount int `json:"total_count"`
		}{len(hits)})
	}
	res := []taggedResource{}
	if offset < len(hits) {
		for _, k := range hits[offset:min(offset+limit, len(hits))] {
			res = append(res, taggedResource{ResourceID: k.ID, ResourceDetail: details(k), ResourceName: k.Alias, Tags: tagViews(k.Tags)})
		}
	}
	return write(w, struct {
		Resources  []taggedResource `json:"resources"`
		TotalCount int              `json:"total_count"`
	}{res, len(hits)})
}

func (s *Service) handleUserInstances(w http.ResponseWriter, r *http.Request, t tenant) error {
	keys, err := s.projectKeys(r.Context(), t)
	if err != nil {
		return err
	}
	return write(w, struct {
		InstanceNum int `json:"instance_num"`
	}{customCount(keys)})
}

func customCount(keys []key) int {
	n := 0
	for _, k := range keys {
		if !k.Default {
			n++
		}
	}
	return n
}

// maxGrantsPerKey is the documented grant quota of a key.
const maxGrantsPerKey = 100

func (s *Service) handleUserQuotas(w http.ResponseWriter, r *http.Request, t tenant) error {
	keys, err := s.projectKeys(r.Context(), t)
	if err != nil {
		return err
	}
	type resource struct {
		Type  string `json:"type"`
		Used  int    `json:"used"`
		Quota int    `json:"quota"`
	}
	type quotas struct {
		Resources []resource `json:"resources"`
	}
	return write(w, struct {
		Quotas quotas `json:"quotas"`
	}{quotas{[]resource{
		{Type: "CMK", Used: customCount(keys), Quota: s.quotas.Get(quota.KMSCMK)},
		{Type: "grant_per_CMK", Used: 0, Quota: maxGrantsPerKey},
	}}})
}
