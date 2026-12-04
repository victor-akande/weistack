package vpc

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
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Resource tags, served through the v2.0 tag API for VPCs, subnets and
// security groups.

const (
	maxTagKeyLen         = 128
	maxTagValueLen       = 255
	maxBatchTags         = 20
	maxTagsPerVPC        = 10
	maxTagsPerSubnet     = 10
	maxFilterTags        = 10
	maxFilterTagValues   = 10
	maxMatchValueLen     = 255
	defaultTagFilterPage = 1000
	maxTagFilterPage     = 1000
)

type tagsResponse struct {
	Tags []Tag `json:"tags"`
}

type createTagRequest struct {
	Tag *Tag `json:"tag"`
}

type batchTagsRequest struct {
	Action string `json:"action"`
	Tags   []*Tag `json:"tags"`
}

type tagFilter struct {
	Key    string   `json:"key"`
	Values []string `json:"values"`
}

type tagMatch struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type listByTagsRequest struct {
	Action  string       `json:"action"`
	Limit   any          `json:"limit"`
	Offset  any          `json:"offset"`
	Tags    []*tagFilter `json:"tags"`
	Matches []*tagMatch  `json:"matches"`
}

type projectTag struct {
	Key    string   `json:"key"`
	Values []string `json:"values"`
}

type listProjectTagsResponse struct {
	Tags []projectTag `json:"tags"`
}

type taggedResource struct {
	ResourceDetail any    `json:"resource_detail"`
	ResourceID     string `json:"resource_id"`
	ResourceName   string `json:"resource_name"`
	Tags           []Tag  `json:"tags"`
}

type listByTagsCountResponse struct {
	TotalCount int `json:"total_count"`
}

type listByTagsFilterResponse struct {
	Resources  []taggedResource `json:"resources"`
	TotalCount int              `json:"total_count"`
}

type taggedItem struct {
	id   string
	name string
	tags []Tag
}

type tagFamily struct {
	resourceType   string
	createAction   string
	deleteAction   string
	batchDeleteOp  string
	maxPerResource int
	show           func(ctx context.Context, t Tenant, id string) ([]Tag, error)
	mutate         func(ctx context.Context, t Tenant, id string, fn func(cur []Tag) ([]Tag, error)) error
	listResources  func(ctx context.Context, t Tenant) ([]taggedItem, error)
}

func cloneTags(tags []Tag) []Tag {
	if len(tags) == 0 {
		return []Tag{}
	}
	return slices.Clone(tags)
}

func validateTagWith(tg Tag, invalid func(string, ...any) *apierr.Error) error {
	keyLen := utf8.RuneCountInString(tg.Key)
	if keyLen < 1 || keyLen > maxTagKeyLen {
		return invalid("Tag length is invalid. The key length must be in range [1,%d] and value in range [0,%d].", maxTagKeyLen, maxTagValueLen)
	}
	if utf8.RuneCountInString(tg.Value) > maxTagValueLen {
		return invalid("Tag length is invalid. The key length must be in range [1,%d] and value in range [0,%d].", maxTagKeyLen, maxTagValueLen)
	}
	return nil
}

func validateTag(tg Tag) error {
	return validateTagWith(tg, errInvalidTag)
}

func validateCreateTagList(tags []Tag, limit int, invalid func(string, ...any) *apierr.Error) error {
	if len(tags) > limit {
		return invalid("number of tags exceeds max num of %d.", limit)
	}
	seen := make(map[string]bool, len(tags))
	for _, tg := range tags {
		if err := validateTagWith(tg, invalid); err != nil {
			return err
		}
		if seen[tg.Key] {
			return invalid("Tag key is repeated.")
		}
		seen[tg.Key] = true
	}
	return nil
}

// parseCreateTags parses v1 create-time tag entries ("key*value", split on the
// first '*') and validates lengths, uniqueness and per-resource limit.
func parseCreateTags(raw []string, limit int) ([]Tag, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > limit {
		return nil, errInvalidTag("number of tags exceeds max num of %d.", limit)
	}
	out := make([]Tag, 0, len(raw))
	for _, entry := range raw {
		k, v, ok := strings.Cut(entry, "*")
		if !ok {
			return nil, errInvalidTag("tag %q must be in key*value format", entry)
		}
		out = append(out, Tag{Key: k, Value: v})
	}
	if err := validateCreateTagList(out, limit, errInvalidTag); err != nil {
		return nil, err
	}
	return out, nil
}

func upsertTags(cur, add []Tag, limit int) ([]Tag, error) {
	next := slices.Clone(cur)
	for _, tg := range add {
		i := slices.IndexFunc(next, func(existing Tag) bool {
			return existing.Key == tg.Key
		})
		if i >= 0 {
			next[i].Value = tg.Value
			continue
		}
		next = append(next, tg)
	}
	if len(next) > limit {
		return nil, errInvalidTag("number of tags exceeds max num of %d.", limit)
	}
	return next, nil
}

func deleteTags(cur []Tag, keys []string) []Tag {
	return slices.DeleteFunc(slices.Clone(cur), func(existing Tag) bool {
		return slices.Contains(keys, existing.Key)
	})
}

func validateTagFilters(filters []*tagFilter) error {
	if len(filters) > maxFilterTags {
		return errInvalidTag("number of tags exceeds max num of %d.", maxFilterTags)
	}
	seenKeys := make(map[string]bool, len(filters))
	for _, f := range filters {
		if f == nil {
			return errInvalidTag("Tag can not be null.")
		}
		keyLen := utf8.RuneCountInString(f.Key)
		if keyLen < 1 || keyLen > maxTagKeyLen {
			return errInvalidTag("Tag length is invalid. The key length must be in range [1,%d] and value in range [0,%d].", maxTagKeyLen, maxTagValueLen)
		}
		if seenKeys[f.Key] {
			return errInvalidTag("Tag key is repeated.")
		}
		seenKeys[f.Key] = true

		if len(f.Values) > maxFilterTagValues {
			return errInvalidTag("number of tags exceeds max num of %d.", maxFilterTagValues)
		}
		seenVals := make(map[string]bool, len(f.Values))
		for _, v := range f.Values {
			if utf8.RuneCountInString(v) > maxTagValueLen {
				return errInvalidTag("Tag length is invalid. The key length must be in range [1,%d] and value in range [0,%d].", maxTagKeyLen, maxTagValueLen)
			}
			if seenVals[v] {
				return errInvalidTag("Value of tags in resourceInstancesReq is duplicate.")
			}
			seenVals[v] = true
		}
	}
	return nil
}

func validateTagMatches(matches []*tagMatch) error {
	for _, m := range matches {
		if m == nil {
			return errInvalidTag("The list of matches contains null.")
		}
		if m.Key != "resource_name" {
			return errInvalidTag("The key of matches is invalid.")
		}
		if utf8.RuneCountInString(m.Value) > maxMatchValueLen {
			return errInvalidTag("The value's length of Matches in resourceInstancesReq is more than %d.", maxMatchValueLen)
		}
	}
	return nil
}

func matchesTagFilters(tags []Tag, filters []*tagFilter) bool {
	for _, f := range filters {
		i := slices.IndexFunc(tags, func(tg Tag) bool {
			return tg.Key == f.Key
		})
		if i < 0 {
			return false
		}
		if len(f.Values) > 0 && !slices.Contains(f.Values, tags[i].Value) {
			return false
		}
	}
	return true
}

func matchesResourceMatches(name string, matches []*tagMatch) bool {
	for _, m := range matches {
		if name != m.Value {
			return false
		}
	}
	return true
}

func aggregateProjectTags(items []taggedItem) []projectTag {
	byKey := map[string][]string{}
	for _, item := range items {
		for _, tg := range item.tags {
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
		out = append(out, projectTag{Key: k, Values: byKey[k]})
	}
	return out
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

func (s *Service) vpcTags() tagFamily {
	return tagFamily{
		resourceType:   "vpc",
		createAction:   "vpc:vpcs:createTags",
		deleteAction:   "vpc:vpcs:deleteTags",
		batchDeleteOp:  "BatchDeleteVpcTags",
		maxPerResource: maxTagsPerVPC,
		show: func(ctx context.Context, t Tenant, id string) ([]Tag, error) {
			v, err := s.GetVPC(ctx, t, id)
			if err != nil {
				return nil, err
			}
			return cloneTags(v.Tags), nil
		},
		mutate: func(ctx context.Context, t Tenant, id string, fn func([]Tag) ([]Tag, error)) error {
			if !isUUID(id) {
				return errInvalidVPC("vpcId %q is invalid", id)
			}
			now := s.timestamp()
			_, err := s.vpcs(t).Update(ctx, id, func(v *VPC) error {
				next, err := fn(v.Tags)
				if err != nil {
					return err
				}
				v.Tags = next
				v.UpdatedAt = now
				return nil
			})
			if errors.Is(err, store.ErrNotFound) {
				return errVPCNotFound(id)
			}
			return err
		},
		listResources: func(ctx context.Context, t Tenant) ([]taggedItem, error) {
			vpcs, err := s.vpcs(t).List(ctx, nil)
			if err != nil {
				return nil, err
			}
			out := make([]taggedItem, 0, len(vpcs))
			for _, v := range vpcs {
				out = append(out, taggedItem{id: v.ID, name: v.Name, tags: v.Tags})
			}
			return out, nil
		},
	}
}

func (s *Service) subnetTags() tagFamily {
	return tagFamily{
		resourceType:   "subnet",
		createAction:   "vpc:subnets:createTags",
		deleteAction:   "vpc:subnets:deleteTags",
		batchDeleteOp:  "BatchDeleteSubnetTags",
		maxPerResource: maxTagsPerSubnet,
		show: func(ctx context.Context, t Tenant, id string) ([]Tag, error) {
			if !isUUID(id) {
				return nil, errInvalidSubnet("subnetId %q is invalid", id)
			}
			rec, err := s.subnets(t).Get(ctx, id)
			if errors.Is(err, store.ErrNotFound) {
				return nil, errSubnetNotFound(id)
			}
			if err != nil {
				return nil, err
			}
			return cloneTags(rec.Tags), nil
		},
		mutate: func(ctx context.Context, t Tenant, id string, fn func([]Tag) ([]Tag, error)) error {
			if !isUUID(id) {
				return errInvalidSubnet("subnetId %q is invalid", id)
			}
			now := s.timestamp()
			_, err := s.subnets(t).Update(ctx, id, func(rec *subnetRecord) error {
				next, err := fn(rec.Tags)
				if err != nil {
					return err
				}
				rec.Tags = next
				rec.UpdatedAt = now
				return nil
			})
			if errors.Is(err, store.ErrNotFound) {
				return errSubnetNotFound(id)
			}
			return err
		},
		listResources: func(ctx context.Context, t Tenant) ([]taggedItem, error) {
			recs, err := s.subnets(t).List(ctx, nil)
			if err != nil {
				return nil, err
			}
			out := make([]taggedItem, 0, len(recs))
			for _, rec := range recs {
				out = append(out, taggedItem{id: rec.ID, name: rec.Name, tags: rec.Tags})
			}
			return out, nil
		},
	}
}

func (s *Service) secGroupTags() tagFamily {
	return tagFamily{
		resourceType:   "securityGroup",
		createAction:   "vpc:securityGroups:createTags",
		deleteAction:   "vpc:securityGroups:deleteTags",
		batchDeleteOp:  "BatchDeleteSecurityGroupTags",
		maxPerResource: maxTags,
		show: func(ctx context.Context, t Tenant, id string) ([]Tag, error) {
			g, err := s.GetSecurityGroup(ctx, t, id)
			if err != nil {
				return nil, v1Error(err)
			}
			return cloneTags(g.Tags), nil
		},
		mutate: func(ctx context.Context, t Tenant, id string, fn func([]Tag) ([]Tag, error)) error {
			now := TimeZ(s.timestamp())
			_, err := s.secGroups(t).Update(ctx, id, func(g *SecurityGroup) error {
				next, err := fn(g.Tags)
				if err != nil {
					return err
				}
				if len(next) == 0 {
					next = []Tag{}
				}
				g.Tags = next
				g.UpdatedAt = now
				return nil
			})
			if errors.Is(err, store.ErrNotFound) {
				return v1Error(errSecGroupNotFound(id))
			}
			return err
		},
		listResources: func(ctx context.Context, t Tenant) ([]taggedItem, error) {
			groups, err := s.secGroups(t).List(ctx, nil)
			if err != nil {
				return nil, err
			}
			out := make([]taggedItem, 0, len(groups))
			for _, g := range groups {
				out = append(out, taggedItem{id: g.ID, name: g.Name, tags: g.Tags})
			}
			return out, nil
		},
	}
}

func (s *Service) handleCreateTag(fam tagFamily, w http.ResponseWriter, r *http.Request, t Tenant) error {
	id := chi.URLParam(r, "id")
	var req createTagRequest
	if err := decode(r, &req, errInvalidTag); err != nil {
		if denied := checkPathOnly(r, fam, id, fam.createAction); denied != nil {
			return denied
		}
		return err
	}
	var add []Tag
	if req.Tag != nil {
		add = []Tag{*req.Tag}
	}
	if err := s.tagWrite(r, fam, t, id, fam.createAction,
		func(stored []Tag) []authz.RequestTag { return upsertRequestTags(stored, add) },
		func() error {
			if req.Tag == nil {
				return errInvalidTag("Tag can not be null.")
			}
			return validateTag(*req.Tag)
		},
		func(cur []Tag) ([]Tag, error) { return upsertTags(cur, add, fam.maxPerResource) },
	); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Service) handleShowTags(fam tagFamily, w http.ResponseWriter, r *http.Request, t Tenant) error {
	tags, err := fam.show(r.Context(), t, chi.URLParam(r, "id"))
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, tagsResponse{Tags: tags})
}

func (s *Service) handleDeleteTag(fam tagFamily, w http.ResponseWriter, r *http.Request, t Tenant) error {
	id := chi.URLParam(r, "id")
	key := chi.URLParam(r, "key")
	if unescaped, err := url.PathUnescape(key); err == nil {
		key = unescaped
	}
	keys := []string{key}
	if err := s.tagWrite(r, fam, t, id, fam.deleteAction,
		func(stored []Tag) []authz.RequestTag { return deleteRequestTags(stored, keys) },
		func() error { return nil },
		func(cur []Tag) ([]Tag, error) { return deleteTags(cur, keys), nil },
	); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Service) handleBatchTags(fam tagFamily, w http.ResponseWriter, r *http.Request, t Tenant) error {
	id := chi.URLParam(r, "id")
	var req batchTagsRequest
	decErr := decode(r, &req, errInvalidTag)
	action := fam.createAction
	if req.Action == "delete" {
		reqctx.From(r.Context()).SetOperation(fam.batchDeleteOp)
		action = fam.deleteAction
	}
	// A body that cannot be decoded, names no known action or exceeds
	// the count limit is checked with the path's resource alone.
	switch {
	case decErr != nil:
		if denied := checkPathOnly(r, fam, id, action); denied != nil {
			return denied
		}
		return decErr
	case req.Action != "create" && req.Action != "delete":
		if denied := checkPathOnly(r, fam, id, action); denied != nil {
			return denied
		}
		return errInvalidTag("action is invalid.")
	case len(req.Tags) > maxBatchTags:
		if denied := checkPathOnly(r, fam, id, action); denied != nil {
			return denied
		}
		return errInvalidTag("number of tags exceeds max num of %d.", maxBatchTags)
	}
	tags := make([]Tag, 0, len(req.Tags))
	for _, tp := range req.Tags {
		if tp != nil {
			tags = append(tags, *tp)
		}
	}
	validate := func() error {
		if len(req.Tags) == 0 {
			return errInvalidTag("Tag can not be null.")
		}
		if len(tags) != len(req.Tags) {
			return errInvalidTag("Tag can not be null.")
		}
		if req.Action == "delete" {
			for _, tg := range tags {
				if tg.Key == "" {
					return errInvalidTag("Tag length is invalid. The key length must be in range [1,%d] and value in range [0,%d].", maxTagKeyLen, maxTagValueLen)
				}
			}
			return nil
		}
		seen := make(map[string]bool, len(tags))
		for _, tg := range tags {
			if err := validateTag(tg); err != nil {
				return err
			}
			if seen[tg.Key] {
				return errInvalidTag("Tag key is repeated.")
			}
			seen[tg.Key] = true
		}
		return nil
	}

	var err error
	if req.Action == "create" {
		err = s.tagWrite(r, fam, t, id, action,
			func(stored []Tag) []authz.RequestTag { return upsertRequestTags(stored, tags) },
			validate,
			func(cur []Tag) ([]Tag, error) { return upsertTags(cur, tags, fam.maxPerResource) })
	} else {
		keys := make([]string, 0, len(tags))
		for _, tg := range tags {
			keys = append(keys, tg.Key)
		}
		err = s.tagWrite(r, fam, t, id, action,
			func(stored []Tag) []authz.RequestTag { return deleteRequestTags(stored, keys) },
			validate,
			func(cur []Tag) ([]Tag, error) { return deleteTags(cur, keys), nil })
	}
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Service) handleListByTags(fam tagFamily, w http.ResponseWriter, r *http.Request, t Tenant) error {
	var req listByTagsRequest
	if err := decode(r, &req, errInvalidTag); err != nil {
		return err
	}
	if req.Action != "filter" && req.Action != "count" {
		return errInvalidTag("action is invalid.")
	}
	if err := validateTagFilters(req.Tags); err != nil {
		return err
	}
	if err := validateTagMatches(req.Matches); err != nil {
		return err
	}

	limit := defaultTagFilterPage
	offset := 0
	if req.Action == "filter" {
		if req.Limit != nil {
			n, ok := parseTagInt(req.Limit)
			if !ok || n < 1 || n > maxTagFilterPage {
				return errInvalidTag("Limit in resourceInstancesReq is invalid.")
			}
			limit = n
		}
		if req.Offset != nil {
			n, ok := parseTagInt(req.Offset)
			if !ok || n < 0 {
				return errInvalidTag("Offset in resourceInstancesReq is invalid.")
			}
			offset = n
		}
	}

	items, err := fam.listResources(r.Context(), t)
	if err != nil {
		return err
	}
	var matched []taggedItem
	for _, item := range items {
		if matchesTagFilters(item.tags, req.Tags) && matchesResourceMatches(item.name, req.Matches) {
			matched = append(matched, item)
		}
	}
	if req.Action == "count" {
		return httpx.WriteJSON(w, http.StatusOK, listByTagsCountResponse{TotalCount: len(matched)})
	}

	resources := []taggedResource{}
	if offset < len(matched) {
		end := min(offset+limit, len(matched))
		for _, item := range matched[offset:end] {
			resources = append(resources, taggedResource{
				ResourceDetail: nil,
				ResourceID:     item.id,
				ResourceName:   item.name,
				Tags:           cloneTags(item.tags),
			})
		}
	}
	return httpx.WriteJSON(w, http.StatusOK, listByTagsFilterResponse{
		Resources:  resources,
		TotalCount: len(matched),
	})
}

func (s *Service) handleListProjectTags(fam tagFamily, w http.ResponseWriter, r *http.Request, t Tenant) error {
	items, err := fam.listResources(r.Context(), t)
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, listProjectTagsResponse{Tags: aggregateProjectTags(items)})
}

func (s *Service) handleCreateVPCTag(w http.ResponseWriter, r *http.Request, t Tenant) error {
	return s.handleCreateTag(s.vpcTags(), w, r, t)
}

func (s *Service) handleShowVPCTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	return s.handleShowTags(s.vpcTags(), w, r, t)
}

func (s *Service) handleDeleteVPCTag(w http.ResponseWriter, r *http.Request, t Tenant) error {
	return s.handleDeleteTag(s.vpcTags(), w, r, t)
}

func (s *Service) handleBatchVPCTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	return s.handleBatchTags(s.vpcTags(), w, r, t)
}

func (s *Service) handleListVPCsByTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	return s.handleListByTags(s.vpcTags(), w, r, t)
}

func (s *Service) handleListVPCTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	return s.handleListProjectTags(s.vpcTags(), w, r, t)
}

func (s *Service) handleCreateSubnetTag(w http.ResponseWriter, r *http.Request, t Tenant) error {
	return s.handleCreateTag(s.subnetTags(), w, r, t)
}

func (s *Service) handleShowSubnetTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	return s.handleShowTags(s.subnetTags(), w, r, t)
}

func (s *Service) handleDeleteSubnetTag(w http.ResponseWriter, r *http.Request, t Tenant) error {
	return s.handleDeleteTag(s.subnetTags(), w, r, t)
}

func (s *Service) handleBatchSubnetTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	return s.handleBatchTags(s.subnetTags(), w, r, t)
}

func (s *Service) handleListSubnetsByTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	return s.handleListByTags(s.subnetTags(), w, r, t)
}

func (s *Service) handleListSubnetTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	return s.handleListProjectTags(s.subnetTags(), w, r, t)
}

func (s *Service) handleCreateSecurityGroupTag(w http.ResponseWriter, r *http.Request, t Tenant) error {
	return s.handleCreateTag(s.secGroupTags(), w, r, t)
}

func (s *Service) handleShowSecurityGroupTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	return s.handleShowTags(s.secGroupTags(), w, r, t)
}

func (s *Service) handleDeleteSecurityGroupTag(w http.ResponseWriter, r *http.Request, t Tenant) error {
	return s.handleDeleteTag(s.secGroupTags(), w, r, t)
}

func (s *Service) handleBatchSecurityGroupTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	return s.handleBatchTags(s.secGroupTags(), w, r, t)
}

func (s *Service) handleListSecurityGroupsByTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	return s.handleListByTags(s.secGroupTags(), w, r, t)
}

func (s *Service) handleListSecurityGroupTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	return s.handleListProjectTags(s.secGroupTags(), w, r, t)
}
