package cts

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Tracker tags (API reference, "Tag Management"). Tags are on trackers
// only, under the resource type cts-tracker, at most 20 to a tracker.
// Huawei documents no tag error codes, so a bad tag is 400 CTS.0003 and
// an unknown tracker 404 CTS.0214.

const (
	tagResourceType = "cts-tracker"

	maxTags        = 20
	maxTagKey      = 128
	maxTagValue    = 255
	maxFilterKeys  = 20
	maxFilterVals  = 20
	defaultTagPage = 200
	maxTagPage     = 200
	// The resource filter's page (ListFilterResources).
	defaultFilterLimit = 1000
	maxFilterLimit     = 1000
)

// tag is a stored tag. Field names are frozen.
type tag struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// tagItem is a tag in a request; value may be left out.
type tagItem struct {
	Key   *string `json:"key"`
	Value *string `json:"value"`
}

// validTagText reports whether s is a tag key (or value) by Huawei's
// rule: letters, digits, spaces and the characters extra, not starting
// or ending with a space, at most limit characters.
func validTagText(s string, limit int, extra string, empty bool) bool {
	n := utf8.RuneCountInString(s)
	if n > limit || (n == 0 && !empty) {
		return false
	}
	if s != strings.TrimSpace(s) {
		return false
	}
	for _, c := range s {
		if !unicode.IsLetter(c) && !unicode.IsDigit(c) && c != ' ' && !strings.ContainsRune(extra, c) {
			return false
		}
	}
	return true
}

func validTagKey(k string) bool {
	return validTagText(k, maxTagKey, "_.:=+-@", false) && !strings.HasPrefix(k, "_sys_")
}

func validTagValue(v string) bool { return validTagText(v, maxTagValue, "_.:/=+-@", true) }

// checkTags validates tags to add and returns them.
func checkTags(items []tagItem) ([]tag, error) {
	if len(items) == 0 {
		return nil, invalid("tags holds at least one tag")
	}
	out := make([]tag, 0, len(items))
	for _, it := range items {
		if it.Key == nil || !validTagKey(*it.Key) {
			return nil, invalid("a tag key is 1 to 128 letters, digits, spaces or _.:=+-@, not starting with _sys_")
		}
		v := ""
		if it.Value != nil {
			v = *it.Value
		}
		if !validTagValue(v) {
			return nil, invalid("a tag value is up to 255 letters, digits, spaces or _.:/=+-@")
		}
		out = append(out, tag{Key: *it.Key, Value: v})
	}
	return out, nil
}

// setTags adds or replaces tags on a tracker.
func setTags(k *tracker, add []tag) error {
	for _, t := range add {
		if i := slices.IndexFunc(k.Tags, func(o tag) bool { return o.Key == t.Key }); i >= 0 {
			k.Tags[i].Value = t.Value
			continue
		}
		k.Tags = append(k.Tags, t)
	}
	if len(k.Tags) > maxTags {
		return invalid("a tracker has at most " + strconv.Itoa(maxTags) + " tags")
	}
	return nil
}

// updateTags changes the tags of the tracker the route names. The
// system tracker exists from the start, so its tags can be set before
// anything else asked for it.
func (s *Service) updateTags(ctx context.Context, r *http.Request, t tenant, id, action string, requestTags func([]tag) []authz.RequestTag, fn func(*tracker) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.systemTracker(ctx, t); err != nil {
		return readFailed(err)
	}
	_, err := s.trackers(t).Update(ctx, id, func(cur *tracker) error {
		resourceTags := make([]authz.Tag, len(cur.Tags))
		for i, item := range cur.Tags {
			resourceTags[i] = authz.Tag{Key: item.Key, Value: item.Value}
		}
		if err := authz.CheckRequest(r, action, authz.Request{Resources: []authz.Resource{{Type: "tracker", Path: id, Tags: resourceTags, HasTags: true}}, Tags: requestTags(cur.Tags)}); err != nil {
			return err
		}
		return fn(cur)
	})
	var apiErr *apierr.Error
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrNotFound):
		if authErr := authz.CheckRequest(r, action, authz.Request{Resources: []authz.Resource{{Type: "tracker", Path: id, Missing: true}}, Tags: requestTags(nil)}); authErr != nil {
			return authErr
		}
		return errTrackerNotFound
	case errors.As(err, &apiErr):
		return err
	default:
		return writeFailed(err)
	}
}

func ctsRequestTags(stored, add []tag, keys []*string, deleting bool) []authz.RequestTag {
	out := make([]authz.RequestTag, 0, len(add)+len(keys))
	if deleting {
		for _, key := range keys {
			found := false
			for _, old := range stored {
				if old.Key == *key {
					out = append(out, authz.RequestTag{Key: *key, Value: old.Value, HasValue: true})
					found = true
					break
				}
			}
			if !found {
				out = append(out, authz.RequestTag{Key: *key})
			}
		}
		return out
	}
	for _, item := range add {
		out = append(out, authz.RequestTag{Key: item.Key, Value: item.Value, HasValue: true})
		for _, old := range stored {
			if old.Key == item.Key && old.Value != item.Value {
				out = append(out, authz.RequestTag{Key: old.Key, Value: old.Value, HasValue: true})
				break
			}
		}
	}
	return out
}

type batchCreateTagsBody struct {
	Tags []tagItem `json:"tags"`
}

// handleBatchCreateTags is POST /v3/{project_id}/cts-tracker/
// {resource_id}/tags/create. It answers 200 with no body, as
// documented.
func (s *Service) handleBatchCreateTags(w http.ResponseWriter, r *http.Request, t tenant) error {
	var b batchCreateTagsBody
	if err := httpx.DecodeJSON(r, &b); err != nil {
		if authErr := authz.CheckRequest(r, "cts:tag:create", authz.Request{Resources: []authz.Resource{{Type: "tracker", Path: chi.URLParam(r, "resource_id")}}}); authErr != nil {
			return authErr
		}
		return invalid("send a JSON object with tags")
	}
	add, err := checkTags(b.Tags)
	if err != nil {
		if authErr := authz.CheckRequest(r, "cts:tag:create", authz.Request{Resources: []authz.Resource{{Type: "tracker", Path: chi.URLParam(r, "resource_id")}}}); authErr != nil {
			return authErr
		}
		return err
	}
	if err := s.updateTags(r.Context(), r, t, chi.URLParam(r, "resource_id"), "cts:tag:create", func(stored []tag) []authz.RequestTag { return ctsRequestTags(stored, add, nil, false) }, func(k *tracker) error { return setTags(k, add) }); err != nil {
		return err
	}
	w.WriteHeader(http.StatusOK)
	return nil
}

type batchDeleteTagsBody struct {
	Tags []tagItem `json:"tags"`
}

// handleBatchDeleteTags is DELETE /v3/{project_id}/cts-tracker/
// {resource_id}/tags/delete, with the tags in the body: by key, or by
// key and value when a value is given. Tags the tracker lacks are
// skipped.
func (s *Service) handleBatchDeleteTags(w http.ResponseWriter, r *http.Request, t tenant) error {
	var b batchDeleteTagsBody
	if err := httpx.DecodeJSON(r, &b); err != nil {
		if authErr := authz.CheckRequest(r, "cts:tag:delete", authz.Request{Resources: []authz.Resource{{Type: "tracker", Path: chi.URLParam(r, "resource_id")}}}); authErr != nil {
			return authErr
		}
		return invalid("send a JSON object with tags")
	}
	if len(b.Tags) == 0 {
		if authErr := authz.CheckRequest(r, "cts:tag:delete", authz.Request{Resources: []authz.Resource{{Type: "tracker", Path: chi.URLParam(r, "resource_id")}}}); authErr != nil {
			return authErr
		}
		return invalid("tags holds at least one tag")
	}
	for _, it := range b.Tags {
		if it.Key == nil || *it.Key == "" {
			return invalid("each tag to delete has a key")
		}
	}
	keys := make([]*string, 0, len(b.Tags))
	for i := range b.Tags {
		keys = append(keys, b.Tags[i].Key)
	}
	err := s.updateTags(r.Context(), r, t, chi.URLParam(r, "resource_id"), "cts:tag:delete", func(stored []tag) []authz.RequestTag { return ctsRequestTags(stored, nil, keys, true) }, func(k *tracker) error {
		k.Tags = slices.DeleteFunc(k.Tags, func(o tag) bool {
			return slices.ContainsFunc(b.Tags, func(d tagItem) bool {
				return *d.Key == o.Key && (d.Value == nil || *d.Value == "" || *d.Value == o.Value)
			})
		})
		return nil
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

type addTagBody struct {
	Tag *tagItem `json:"tag"`
}

// handleAddTag is POST /v3/{project_id}/cts-tracker/{resource_id}/tags.
func (s *Service) handleAddTag(w http.ResponseWriter, r *http.Request, t tenant) error {
	var b addTagBody
	if err := httpx.DecodeJSON(r, &b); err != nil || b.Tag == nil {
		if authErr := authz.CheckRequest(r, "cts:resourceTag:create", authz.Request{Resources: []authz.Resource{{Type: "tracker", Path: chi.URLParam(r, "resource_id")}}}); authErr != nil {
			return authErr
		}
		return invalid("send a JSON object with a tag")
	}
	add, err := checkTags([]tagItem{*b.Tag})
	if err != nil {
		if authErr := authz.CheckRequest(r, "cts:resourceTag:create", authz.Request{Resources: []authz.Resource{{Type: "tracker", Path: chi.URLParam(r, "resource_id")}}}); authErr != nil {
			return authErr
		}
		return err
	}
	if err := s.updateTags(r.Context(), r, t, chi.URLParam(r, "resource_id"), "cts:resourceTag:create", func(stored []tag) []authz.RequestTag { return ctsRequestTags(stored, add, nil, false) }, func(k *tracker) error { return setTags(k, add) }); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// handleDeleteTag is DELETE /v3/{project_id}/cts-tracker/{resource_id}/
// tags/{key}. A key the tracker lacks is no error.
func (s *Service) handleDeleteTag(w http.ResponseWriter, r *http.Request, t tenant) error {
	key := chi.URLParam(r, "key")
	err := s.updateTags(r.Context(), r, t, chi.URLParam(r, "resource_id"), "cts:resourceTag:delete", func(_ []tag) []authz.RequestTag { return nil }, func(k *tracker) error {
		k.Tags = slices.DeleteFunc(k.Tags, func(o tag) bool { return o.Key == key })
		return nil
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// handleListResourceTags is GET /v3/{project_id}/cts-tracker/
// {resource_id}/tags.
func (s *Service) handleListResourceTags(w http.ResponseWriter, r *http.Request, t tenant) error {
	all, err := s.listTrackers(r.Context(), t)
	if err != nil {
		return readFailed(err)
	}
	id := chi.URLParam(r, "resource_id")
	i := slices.IndexFunc(all, func(k tracker) bool { return k.ID == id })
	if i < 0 {
		return errTrackerNotFound
	}
	return httpx.WriteJSON(w, http.StatusOK, struct {
		Tags []tag `json:"tags"`
	}{tagsOf(&all[i])})
}

func tagsOf(k *tracker) []tag {
	if k.Tags == nil {
		return []tag{}
	}
	return k.Tags
}

// projectTag is a key with the values the project's trackers give it
// (SDK-less model TmsTags).
type projectTag struct {
	Key    string   `json:"key"`
	Values []string `json:"values"`
}

// handleListProjectTags is GET /v3/{project_id}/cts-tracker/tags?limit=
// &marker=: every tag key on the project's trackers with its values, by
// key; marker is the last key of the previous page.
func (s *Service) handleListProjectTags(w http.ResponseWriter, r *http.Request, t tenant) error {
	q := r.URL.Query()
	limit := defaultTagPage
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxTagPage {
			return invalid("limit is a number from 1 to " + strconv.Itoa(maxTagPage))
		}
		limit = n
	}
	all, err := s.listTrackers(r.Context(), t)
	if err != nil {
		return readFailed(err)
	}
	values := map[string][]string{}
	for i := range all {
		for _, tg := range all[i].Tags {
			if !slices.Contains(values[tg.Key], tg.Value) {
				values[tg.Key] = append(values[tg.Key], tg.Value)
			}
		}
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if marker := q.Get("marker"); marker != "" {
		keys = slices.DeleteFunc(keys, func(k string) bool { return k <= marker })
	}
	next := ""
	if len(keys) > limit {
		keys = keys[:limit]
		next = keys[limit-1]
	}
	out := make([]projectTag, 0, len(keys))
	for _, k := range keys {
		out = append(out, projectTag{Key: k, Values: values[k]})
	}
	type pageInfo struct {
		CurrentCount int    `json:"current_count"`
		NextMarker   string `json:"next_marker,omitempty"`
	}
	return httpx.WriteJSON(w, http.StatusOK, struct {
		Tags     []projectTag `json:"tags"`
		PageInfo pageInfo     `json:"page_info"`
	}{out, pageInfo{CurrentCount: len(out), NextMarker: next}})
}

// flexInt is a number that may come as a JSON number or a string, as
// Huawei's examples send limit and offset.
type flexInt struct {
	set bool
	n   int
}

// JSONType implements reqbody.Alternatives.
func (*flexInt) JSONType() any { return "integer or string" }

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return err
	}
	f.set, f.n = true, n
	return nil
}

// resourceQuery is the body of ListFilterResources and
// ListCountResources.
type resourceQuery struct {
	WithoutAnyTag bool         `json:"without_any_tag"`
	Tags          []projectTag `json:"tags"`
	Matches       []struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	} `json:"matches"`
	Limit  flexInt `json:"limit"`
	Offset flexInt `json:"offset"`
}

// filterTrackers returns the project's trackers the query selects.
func (s *Service) filterTrackers(r *http.Request, t tenant) ([]tracker, *resourceQuery, error) {
	var q resourceQuery
	if err := httpx.DecodeJSON(r, &q); err != nil {
		return nil, nil, invalid("send a JSON object; limit and offset are numbers")
	}
	if len(q.Tags) > maxFilterKeys {
		return nil, nil, invalid("tags holds at most 20 keys")
	}
	for _, tg := range q.Tags {
		if tg.Key == "" || len(tg.Values) > maxFilterVals {
			return nil, nil, invalid("each tag has a key and at most 20 values")
		}
	}
	for _, m := range q.Matches {
		if m.Key != "resource_name" {
			return nil, nil, invalid("matches can only match resource_name")
		}
	}
	all, err := s.listTrackers(r.Context(), t)
	if err != nil {
		return nil, nil, readFailed(err)
	}
	out := slices.DeleteFunc(all, func(k tracker) bool { return !q.selects(&k) })
	return out, &q, nil
}

// selects reports whether the query selects k: untagged ones only with
// without_any_tag; otherwise every tag key given (with one of its
// values, when values are given) and every name match (a substring;
// an empty value matches every name).
func (q *resourceQuery) selects(k *tracker) bool {
	if q.WithoutAnyTag {
		return len(k.Tags) == 0
	}
	for _, want := range q.Tags {
		i := slices.IndexFunc(k.Tags, func(o tag) bool { return o.Key == want.Key })
		if i < 0 || (len(want.Values) > 0 && !slices.Contains(want.Values, k.Tags[i].Value)) {
			return false
		}
	}
	for _, m := range q.Matches {
		if !strings.Contains(k.Name, m.Value) {
			return false
		}
	}
	return true
}

type filteredResource struct {
	ResourceID     string `json:"resource_id"`
	ResourceDetail string `json:"resource_detail"`
	Tags           []tag  `json:"tags"`
	ResourceName   string `json:"resource_name"`
}

// handleFilterResources is POST /v3/{project_id}/cts-tracker/
// resource-instances/filter. limit and offset are read from the query
// or, as Terraform sends them, from the body.
func (s *Service) handleFilterResources(w http.ResponseWriter, r *http.Request, t tenant) error {
	list, q, err := s.filterTrackers(r, t)
	if err != nil {
		return err
	}
	limit, offset := defaultFilterLimit, 0
	if q.Limit.set {
		limit = q.Limit.n
	}
	if q.Offset.set {
		offset = q.Offset.n
	}
	for name, dst := range map[string]*int{"limit": &limit, "offset": &offset} {
		if v := r.URL.Query().Get(name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				return invalid(name + " is a number")
			}
			*dst = n
		}
	}
	if limit < 1 || limit > maxFilterLimit || offset < 0 {
		return invalid("limit is a number from 1 to 1000, offset a number from 0")
	}
	total := len(list)
	list = list[min(offset, total):min(offset+limit, total)]
	out := make([]filteredResource, 0, len(list))
	for i := range list {
		out = append(out, filteredResource{ResourceID: list[i].ID, ResourceName: list[i].Name, Tags: tagsOf(&list[i])})
	}
	return httpx.WriteJSON(w, http.StatusOK, struct {
		Resources  []filteredResource `json:"resources"`
		TotalCount int                `json:"total_count"`
	}{out, total})
}

// handleCountResources is POST /v3/{project_id}/cts-tracker/
// resource-instances/count.
func (s *Service) handleCountResources(w http.ResponseWriter, r *http.Request, t tenant) error {
	list, _, err := s.filterTrackers(r, t)
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, struct {
		TotalCount int `json:"total_count"`
	}{len(list)})
}

// flexInt decodes itself.
var _ json.Unmarshaler = (*flexInt)(nil)
