package evs

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Tag condition keys (#178). EVS registers the lookups of its tagged
// resources (volumes, and snapshots which exist without tags), and the
// routes whose actions supply g:RequestTag or g:TagKeys, or
// g:ResourceTag for a resource the body names, check in their handler
// (Rule H): after decoding the body and applying count limits, before
// validating fields and before any side effect. A tag write checks
// inside the store's compare-and-swap update, on the version it writes.

var (
	tagSourceVolume   = authz.TagSource{Service: "evs", Type: "volume"}
	tagSourceSnapshot = authz.TagSource{Service: "evs", Type: "snapshot"}
)

// TagLookups implements authz.TagLookuper for EVS volumes and snapshots.
// Each resolves the resource from the URN alone and only reads.
func (s *Service) TagLookups() map[authz.TagSource]authz.TagLookup {
	return map[authz.TagSource]authz.TagLookup{
		tagSourceVolume: func(ctx context.Context, u authz.URN) ([]authz.Tag, bool, error) {
			if u.Path == "" {
				return nil, false, nil
			}
			v, err := s.volumes(urnTenant(u)).Get(ctx, u.Path)
			return foundTags(v.Tags, err)
		},
		tagSourceSnapshot: func(ctx context.Context, u authz.URN) ([]authz.Tag, bool, error) {
			if u.Path == "" {
				return nil, false, nil
			}
			_, err := s.snapshots(urnTenant(u)).Get(ctx, u.Path)
			if errors.Is(err, store.ErrNotFound) {
				return nil, false, nil
			}
			if err != nil {
				return nil, false, err
			}
			return nil, true, nil
		},
	}
}

func urnTenant(u authz.URN) Tenant {
	return Tenant{Region: u.Region, ProjectID: u.ProjectID}
}

func foundTags(tags map[string]string, err error) ([]authz.Tag, bool, error) {
	if errors.Is(err, store.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return toAuthzTags(tags), true, nil
}

func toAuthzTags(tags map[string]string) []authz.Tag {
	if len(tags) == 0 {
		return nil
	}
	keys := make([]string, 0, len(tags))
	for k := range tags {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]authz.Tag, len(keys))
	for i, k := range keys {
		out[i] = authz.Tag{Key: k, Value: tags[k]}
	}
	return out
}

func createRequestTags(tags map[string]string) []authz.RequestTag {
	if len(tags) == 0 {
		return nil
	}
	keys := make([]string, 0, len(tags))
	for k := range tags {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]authz.RequestTag, len(keys))
	for i, k := range keys {
		out[i] = authz.RequestTag{Key: k, Value: tags[k], HasValue: true}
	}
	return out
}

// upsertRequestTags presents tags an upsert writes over stored: each new
// value, and the stored value it replaces when that differs (R3-2).
func upsertRequestTags(stored map[string]string, add []volumeTag) []authz.RequestTag {
	out := make([]authz.RequestTag, 0, 2*len(add))
	for _, t := range add {
		out = append(out, authz.RequestTag{Key: t.Key, Value: t.Value, HasValue: true})
		if v, ok := stored[t.Key]; ok && v != t.Value {
			out = append(out, authz.RequestTag{Key: t.Key, Value: v, HasValue: true})
		}
	}
	return out
}

// deleteRequestTags presents the keys a delete removes, with the value
// stored, whatever value the request sent (Q7); a key not stored is
// presented by key only.
func deleteRequestTags(stored map[string]string, tags []volumeTag) []authz.RequestTag {
	out := make([]authz.RequestTag, 0, len(tags))
	for _, t := range tags {
		if v, ok := stored[t.Key]; ok {
			out = append(out, authz.RequestTag{Key: t.Key, Value: v, HasValue: true})
		} else {
			out = append(out, authz.RequestTag{Key: t.Key})
		}
	}
	return out
}

// tagWrite authorizes and applies a tag write on volume id (Rule H).
// The check runs inside the store's update, with the tags of the
// version being written, so a concurrent write makes it run again on
// the new version (R3-5).
func (s *Service) tagWrite(r *http.Request, t Tenant, id, action string,
	reqTags func(stored map[string]string) []authz.RequestTag, validate func() error, apply func(cur map[string]string) (map[string]string, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	checked := false
	_, err := s.volumes(t).Update(r.Context(), id, func(v *volume) error {
		checked = true
		if err := authz.CheckRequest(r, action, authz.Request{
			Resources: []authz.Resource{{Type: "volume", Path: id, Tags: toAuthzTags(v.Tags), HasTags: true}},
			Tags:      reqTags(v.Tags),
		}); err != nil {
			return err
		}
		if err := validate(); err != nil {
			return err
		}
		next, err := apply(v.Tags)
		if err != nil {
			return err
		}
		v.Tags = next
		return nil
	})
	if checked {
		return err
	}
	if denied := authz.CheckRequest(r, action, authz.Request{
		Resources: []authz.Resource{{Type: "volume", Path: id, Missing: true}},
		Tags:      reqTags(nil),
	}); denied != nil {
		return denied
	}
	if verr := validate(); verr != nil {
		return verr
	}
	if errors.Is(err, store.ErrNotFound) {
		return errVolumeNotFound
	}
	return err
}

func checkPathOnly(r *http.Request, typ, id, action string) error {
	return authz.CheckRequest(r, action, authz.Request{Resources: []authz.Resource{{Type: typ, Path: id}}})
}

func parentResource[T any](ctx context.Context, col store.Collection[T], typ, id string, valid bool, tags func(T) map[string]string) (authz.Resource, error) {
	if !valid {
		return authz.Resource{Type: typ, Path: id, Missing: true}, nil
	}
	v, err := col.Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return authz.Resource{Type: typ, Path: id, Missing: true}, nil
	}
	if err != nil {
		return authz.Resource{}, err
	}
	return authz.Resource{Type: typ, Path: id, Tags: toAuthzTags(tags(v)), HasTags: true}, nil
}

func (s *Service) checkVolumeCreate(r *http.Request, t Tenant, opt *createVolumeOption) error {
	keys, err := s.createDiskKeys(r, t, opt)
	if err != nil {
		return err
	}
	var rt []authz.RequestTag
	if opt != nil && len(opt.Tags) <= maxTagsPerVolume {
		rt = createRequestTags(opt.Tags)
	}
	return authz.CheckRequest(r, "evs:volumes:create", authz.Request{
		Resources: []authz.Resource{{Type: "volume", Path: "*"}},
		Tags:      rt,
		Keys:      keys,
	})
}

func (s *Service) checkSnapshotCreate(r *http.Request, t Tenant, opt *createSnapshotOption) error {
	var res []authz.Resource
	if opt != nil {
		parent, err := parentResource(r.Context(), s.volumes(t), "volume", opt.VolumeID, opt.VolumeID != "",
			func(v volume) map[string]string { return v.Tags })
		if err != nil {
			return err
		}
		res = append(res, parent)
	}
	res = append(res, authz.Resource{Type: "snapshot", Path: "*"})
	return authz.CheckRequest(r, "evs:snapshots:create", authz.Request{Resources: res})
}

func (s *Service) checkSnapshotRollback(r *http.Request, t Tenant, snapID string, opt *rollbackSnapshotOption) error {
	if opt == nil {
		return checkPathOnly(r, "snapshot", snapID, "evs:snapshots:rollback")
	}
	snapRes, err := parentResource(r.Context(), s.snapshots(t), "snapshot", snapID, snapID != "",
		func(snapshot) map[string]string { return nil })
	if err != nil {
		return err
	}
	volRes, err := parentResource(r.Context(), s.volumes(t), "volume", opt.VolumeID, opt.VolumeID != "",
		func(v volume) map[string]string { return v.Tags })
	if err != nil {
		return err
	}
	return authz.CheckRequest(r, "evs:snapshots:rollback", authz.Request{
		Resources: []authz.Resource{snapRes, volRes},
	})
}
