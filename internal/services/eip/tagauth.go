package eip

import (
	"context"
	"errors"
	"net/http"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Tag condition keys (#178). EIP registers the lookups of its tagged
// resources under the "vpc" URN service (shared with VPC), and tag
// writes check in their handler (Rule H) inside the store's
// compare-and-swap update, on the version written.

var (
	tagSourcePublicIP  = authz.TagSource{Service: "vpc", Type: "publicip"}
	tagSourceBandwidth = authz.TagSource{Service: "vpc", Type: "bandwidth"}
)

// TagLookups implements authz.TagLookuper for EIP's publicip and
// bandwidth resources (whose URN service is "vpc"). Each resolves from
// the URN alone and only reads.
func (s *Service) TagLookups() map[authz.TagSource]authz.TagLookup {
	return map[authz.TagSource]authz.TagLookup{
		tagSourcePublicIP: func(ctx context.Context, u authz.URN) ([]authz.Tag, bool, error) {
			if !isUUID(u.Path) {
				return nil, false, nil
			}
			pip, err := s.publicips(urnTenant(u)).Get(ctx, u.Path)
			return foundTags(pip.Tags, err)
		},
		tagSourceBandwidth: func(ctx context.Context, u authz.URN) ([]authz.Tag, bool, error) {
			if !isUUID(u.Path) {
				return nil, false, nil
			}
			_, err := s.bandwidths(urnTenant(u)).Get(ctx, u.Path)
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

func foundTags(tags []tag, err error) ([]authz.Tag, bool, error) {
	if errors.Is(err, store.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return toAuthzTags(tags), true, nil
}

func toAuthzTags(tags []tag) []authz.Tag {
	if len(tags) == 0 {
		return nil
	}
	out := make([]authz.Tag, len(tags))
	for i, t := range tags {
		out[i] = authz.Tag{Key: t.Key, Value: t.Value}
	}
	return out
}

func storedValue(stored []tag, key string) (string, bool) {
	for _, t := range stored {
		if t.Key == key {
			return t.Value, true
		}
	}
	return "", false
}

// upsertRequestTags presents tags an upsert writes over stored: each
// new value, and the stored value it replaces when that differs (R3-2).
func upsertRequestTags(stored, add []tag) []authz.RequestTag {
	out := make([]authz.RequestTag, 0, 2*len(add))
	for _, t := range add {
		out = append(out, authz.RequestTag{Key: t.Key, Value: t.Value, HasValue: true})
		if v, ok := storedValue(stored, t.Key); ok && v != t.Value {
			out = append(out, authz.RequestTag{Key: t.Key, Value: v, HasValue: true})
		}
	}
	return out
}

// deleteRequestTags presents the keys a delete removes, with the value
// stored, whatever value the request sent (Q7); a key not stored is
// presented by key only.
func deleteRequestTags(stored []tag, keys []string) []authz.RequestTag {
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

// tagWrite authorizes and applies a tag write on publicip id (Rule H).
// The check runs inside the store's compare-and-swap update, on the
// version being written (R3-5). When the publicip does not exist, it is
// checked as missing (R3-3) so a denial hides the 404 or 400.
func (s *Service) tagWrite(r *http.Request, t Tenant, id, action string,
	reqTags func(stored []tag) []authz.RequestTag, validate func() error, apply func(pip *publicIP) error) error {
	checked := false
	_, err := s.publicips(t).Update(r.Context(), id, func(pip *publicIP) error {
		checked = true
		if err := authz.CheckRequest(r, action, authz.Request{
			Resources: []authz.Resource{{Type: "publicip", Path: id, Tags: toAuthzTags(pip.Tags), HasTags: true}},
			Tags:      reqTags(pip.Tags),
		}); err != nil {
			return err
		}
		if err := validate(); err != nil {
			return err
		}
		if err := apply(pip); err != nil {
			return err
		}
		pip.UpdatedAt = s.nowUTC()
		return nil
	})
	if checked {
		return err
	}
	if denied := authz.CheckRequest(r, action, authz.Request{
		Resources: []authz.Resource{{Type: "publicip", Path: id, Missing: true}},
		Tags:      reqTags(nil),
	}); denied != nil {
		return denied
	}
	if verr := validate(); verr != nil {
		return verr
	}
	if errors.Is(err, store.ErrNotFound) {
		return errPublicIPNotFound()
	}
	return err
}

// checkPathOnly checks action on the path's publicip with no request
// tags, for a body that cannot be decoded or names an invalid action.
func checkPathOnly(r *http.Request, id, action string) error {
	return authz.CheckRequest(r, action, authz.Request{Resources: []authz.Resource{{Type: "publicip", Path: id}}})
}
