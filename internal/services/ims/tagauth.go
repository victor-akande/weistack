package ims

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Tag condition keys (#178). IMS registers the lookup of its images,
// and the routes whose actions supply g:RequestTag or g:TagKeys check
// in their handler (Rule H): after decoding the body, before validating
// fields and before any side effect. A tag write checks inside the
// store's compare-and-swap update, on the version it writes.

var tagSourceImage = authz.TagSource{Service: "ims", Type: "image"}

// TagLookups implements authz.TagLookuper for IMS images. It resolves
// the image from the URN alone and only reads.
func (s *Service) TagLookups() map[authz.TagSource]authz.TagLookup {
	return map[authz.TagSource]authz.TagLookup{
		tagSourceImage: func(ctx context.Context, u authz.URN) ([]authz.Tag, bool, error) {
			if !uuidRE.MatchString(u.Path) {
				return nil, false, nil
			}
			img, err := s.privateImages(urnTenant(u)).Get(ctx, u.Path)
			if errors.Is(err, store.ErrNotFound) {
				img, err = s.publicImages(u.Region).Get(ctx, u.Path)
			}
			if errors.Is(err, store.ErrNotFound) {
				return nil, false, nil
			}
			if err != nil {
				return nil, false, err
			}
			return toAuthzTags(img.Tags), true, nil
		},
	}
}

func urnTenant(u authz.URN) Tenant {
	return Tenant{Region: u.Region, ProjectID: u.ProjectID}
}

func toAuthzTags(raw []string) []authz.Tag {
	if len(raw) == 0 {
		return nil
	}
	out := make([]authz.Tag, len(raw))
	for i, s := range raw {
		k, v, _ := strings.Cut(s, "=")
		out[i] = authz.Tag{Key: k, Value: v}
	}
	return out
}

// storedValue returns the value stored under key, matched by tagKey.
func storedValue(stored []string, key string) (string, bool) {
	for _, s := range stored {
		k, v, _ := strings.Cut(s, "=")
		if k == key {
			return v, true
		}
	}
	return "", false
}

// createImageRequestTags presents the tags of a CreateImageOption as
// imageTags will store them.
func createImageRequestTags(opt CreateImageOption) []authz.RequestTag {
	if len(opt.Tags) > 0 && len(opt.ImageTags) > 0 {
		return nil
	}
	if len(opt.Tags) > 0 {
		out := make([]authz.RequestTag, 0, len(opt.Tags))
		for _, s := range opt.Tags {
			if s == "" {
				continue
			}
			k, v, _ := strings.Cut(s, "=")
			out = append(out, authz.RequestTag{Key: k, Value: v, HasValue: true})
		}
		return out
	}
	if len(opt.ImageTags) > 0 {
		out := make([]authz.RequestTag, 0, len(opt.ImageTags))
		for _, kv := range opt.ImageTags {
			if kv.Key == "" {
				continue
			}
			out = append(out, authz.RequestTag{Key: kv.Key, Value: kv.Value, HasValue: true})
		}
		return out
	}
	return nil
}

// upsertRequestTags presents tags an upsert writes over stored: each new
// value, and the stored value it replaces when that differs (R3-2).
func upsertRequestTags(stored []string, add []TagKeyValue) []authz.RequestTag {
	out := make([]authz.RequestTag, 0, 2*len(add))
	for _, kv := range add {
		out = append(out, authz.RequestTag{Key: kv.Key, Value: kv.Value, HasValue: true})
		if v, ok := storedValue(stored, kv.Key); ok && v != kv.Value {
			out = append(out, authz.RequestTag{Key: kv.Key, Value: v, HasValue: true})
		}
	}
	return out
}

// deleteRequestTags presents the keys a delete removes, with the value
// stored, whatever value the request sent (Q7); a key not stored is
// presented by key only.
func deleteRequestTags(stored []string, keys []string) []authz.RequestTag {
	out := make([]authz.RequestTag, 0, len(keys))
	for _, k := range keys {
		if v, ok := storedValue(stored, k); ok {
			out = append(out, authz.RequestTag{Key: k, Value: v, HasValue: true})
		} else {
			out = append(out, authz.RequestTag{Key: k})
		}
	}
	return out
}

// tagWrite authorizes and applies a tag write on image id (Rule H). The
// check runs inside the store's update, with the tags of the version
// being written, so a concurrent write makes it run again on the new
// version (R3-5). When the private image does not exist, it is checked
// as missing (R3-3): a denial hides the 404 or 403 IMG.0047.
func (s *Service) tagWrite(r *http.Request, t Tenant, id, action string,
	reqTags func(stored []string) []authz.RequestTag, validate func() error, apply func(cur []string) ([]string, error)) error {
	checked := false
	err := s.updatePrivateImageTags(r.Context(), t, id, func(cur []string) ([]string, error) {
		checked = true
		if err := authz.CheckRequest(r, action, authz.Request{
			Resources: []authz.Resource{{Type: "image", Path: id, Tags: toAuthzTags(cur), HasTags: true}},
			Tags:      reqTags(cur),
		}); err != nil {
			return nil, err
		}
		if err := validate(); err != nil {
			return nil, err
		}
		return apply(cur)
	})
	if checked {
		return err
	}
	if denied := authz.CheckRequest(r, action, authz.Request{
		Resources: []authz.Resource{{Type: "image", Path: id, Missing: true}},
		Tags:      reqTags(nil),
	}); denied != nil {
		return denied
	}
	if verr := validate(); verr != nil {
		return verr
	}
	return err
}

func checkImagePathOnly(r *http.Request, id, action string) error {
	return authz.CheckRequest(r, action, authz.Request{
		Resources: []authz.Resource{{Type: "image", Path: id}},
	})
}
