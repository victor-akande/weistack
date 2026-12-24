package ecs

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Tag condition keys (#178). ECS registers the lookup of its servers,
// and the routes whose actions supply g:RequestTag or g:TagKeys check
// in their handler (Rule H): after decoding the body and applying count
// limits, before validating fields and before any side effect. A tag
// write checks inside the store's compare-and-swap update, on the
// version it writes.

var tagSourceInstance = authz.TagSource{Service: "ecs", Type: "instance"}

// TagLookups implements authz.TagLookuper for ECS instances. It
// resolves the server from the URN alone and only reads.
func (s *Service) TagLookups() map[authz.TagSource]authz.TagLookup {
	return map[authz.TagSource]authz.TagLookup{
		tagSourceInstance: func(ctx context.Context, u authz.URN) ([]authz.Tag, bool, error) {
			if u.Path == "" {
				return nil, false, nil
			}
			srv, err := s.servers(Tenant{Region: u.Region, ProjectID: u.ProjectID}).Get(ctx, u.Path)
			if errors.Is(err, store.ErrNotFound) {
				return nil, false, nil
			}
			if err != nil {
				return nil, false, err
			}
			return toAuthzTags(srv.Tags), true, nil
		},
	}
}

func toAuthzTags(raw []string) []authz.Tag {
	if len(raw) == 0 {
		return nil
	}
	out := make([]authz.Tag, len(raw))
	for i, s := range raw {
		t := splitTag(s)
		out[i] = authz.Tag{Key: t.Key, Value: t.Value}
	}
	return out
}

func storedTagValue(stored []string, key string) (string, bool) {
	for _, raw := range stored {
		t := splitTag(raw)
		if t.Key == key {
			return t.Value, true
		}
	}
	return "", false
}

// createRequestTags presents the tags a server create stores, from
// either server_tags or the older "key.value" tags form. Over maxTags,
// the count is refused before anything is checked: it presents none.
func createRequestTags(opt *CreateServerOption) []authz.RequestTag {
	if opt == nil || len(opt.ServerTags)+len(opt.Tags) > maxTags {
		return nil
	}
	out := make([]authz.RequestTag, 0, len(opt.ServerTags)+len(opt.Tags))
	for _, t := range opt.ServerTags {
		out = append(out, authz.RequestTag{Key: t.Key, Value: t.Value, HasValue: true})
	}
	for _, entry := range opt.Tags {
		k, v, _ := strings.Cut(entry, ".")
		out = append(out, authz.RequestTag{Key: k, Value: v, HasValue: true})
	}
	return out
}

// checkServerCreate authorizes ecs:cloudServers:createServers under
// Rule H: the new instance as "*", the body's tags, and its disks'
// encryption.
func (s *Service) checkServerCreate(r *http.Request, t Tenant, opt *CreateServerOption) error {
	keys, err := s.createDiskKeys(r, t, opt)
	if err != nil {
		return err
	}
	return authz.CheckRequest(r, "ecs:cloudServers:createServers", authz.Request{
		Resources: []authz.Resource{{Type: "instance", Path: "*"}},
		Tags:      createRequestTags(opt),
		Keys:      keys,
	})
}

// upsertRequestTags presents tags an upsert writes over stored: each new
// value, and the stored value it replaces when that differs (R3-2).
func upsertRequestTags(stored []string, add []ServerTag) []authz.RequestTag {
	out := make([]authz.RequestTag, 0, 2*len(add))
	for _, t := range add {
		out = append(out, authz.RequestTag{Key: t.Key, Value: t.Value, HasValue: true})
		if v, ok := storedTagValue(stored, t.Key); ok && v != t.Value {
			out = append(out, authz.RequestTag{Key: t.Key, Value: v, HasValue: true})
		}
	}
	return out
}

// deleteRequestTags presents the keys a delete removes, with the value
// stored, whatever value the request sent (Q7); a key not stored is
// presented by key only.
func deleteRequestTags(stored []string, del []ServerTag) []authz.RequestTag {
	out := make([]authz.RequestTag, 0, len(del))
	for _, t := range del {
		if v, ok := storedTagValue(stored, t.Key); ok {
			out = append(out, authz.RequestTag{Key: t.Key, Value: v, HasValue: true})
		} else {
			out = append(out, authz.RequestTag{Key: t.Key})
		}
	}
	return out
}

// checkServerPathOnly checks action on the path's server with no
// request tags, for a body that cannot be decoded or exceeds a limit.
func checkServerPathOnly(r *http.Request, id, action string) error {
	return authz.CheckRequest(r, action, authz.Request{
		Resources: []authz.Resource{{Type: "instance", Path: id}},
	})
}

// tagWrite authorizes and applies a tag write on server id (Rule H).
// The check runs inside the store's compare-and-swap update with
// HasTags: true on the version being written. When the server does not
// exist, it is checked as Missing: true.
func (s *Service) tagWrite(r *http.Request, t Tenant, id, action string,
	reqTags func(stored []string) []authz.RequestTag, validate func() error, apply func(srv *Server) error) error {
	checked := false
	_, err := s.servers(t).Update(r.Context(), id, func(srv *Server) error {
		checked = true
		if err := authz.CheckRequest(r, action, authz.Request{
			Resources: []authz.Resource{{Type: "instance", Path: id, Tags: toAuthzTags(srv.Tags), HasTags: true}},
			Tags:      reqTags(srv.Tags),
		}); err != nil {
			return err
		}
		if err := validate(); err != nil {
			return err
		}
		return apply(srv)
	})
	if checked {
		if errors.Is(err, store.ErrNotFound) {
			return errServerNotFound(id)
		}
		return err
	}
	if denied := authz.CheckRequest(r, action, authz.Request{
		Resources: []authz.Resource{{Type: "instance", Path: id, Missing: true}},
		Tags:      reqTags(nil),
	}); denied != nil {
		return denied
	}
	if verr := validate(); verr != nil {
		return verr
	}
	if errors.Is(err, store.ErrNotFound) {
		return errServerNotFound(id)
	}
	return err
}
