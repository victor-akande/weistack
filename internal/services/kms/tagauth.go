package kms

import (
	"context"
	"errors"
	"fmt"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/cmk"
	"github.com/victor-akande/weistack/internal/core/store"
)

var kmsTagSource = authz.TagSource{Service: "kms", Type: "keyid"}

// TagLookups implements authz.TagLookuper for KMS keys and extensions that
// expose tagged resources on the KMS host.
func (s *Service) TagLookups() map[authz.TagSource]authz.TagLookup {
	out := map[authz.TagSource]authz.TagLookup{kmsTagSource: s.lookupKeyTags}
	for _, ext := range s.exts {
		if l, ok := ext.(authz.TagLookuper); ok {
			for src, fn := range l.TagLookups() {
				if _, exists := out[src]; exists {
					panic(fmt.Sprintf("kms: tag source %v registered twice", src))
				}
				out[src] = fn
			}
		}
	}
	return out
}

func (s *Service) lookupKeyTags(ctx context.Context, u authz.URN) ([]authz.Tag, bool, error) {
	if !keyIDRE.MatchString(u.Path) || u.Region == "" || u.Account == "" || u.ProjectID == "" {
		return nil, false, nil
	}
	k, err := s.keys(u.Region).Get(ctx, u.Path)
	if errors.Is(err, store.ErrNotFound) || err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if k.AccountID != u.Account || k.ProjectID != u.ProjectID || s.gone(k) {
		return nil, false, nil
	}
	tags := make([]authz.Tag, len(k.Tags))
	for i, t := range k.Tags {
		tags[i] = authz.Tag{Key: t.Key, Value: t.Value}
	}
	return tags, true, nil
}

// Resolve implements cmk.Resolver: it finds the key NewDataKey would use,
// in the caller's project, without creating a default key, rotating, or
// removing a key that has passed its deletion date. A service's default
// key that does not exist yet is presented as KeyId:*.
func (s *Service) Resolve(ctx context.Context, region, keyID, service string) (string, error) {
	t := s.projectOf(ctx, region)
	urn := func(id string) string { return "kms:" + region + ":" + t.Account.ID + ":KeyId:" + id }
	if keyID == "" {
		id, err := s.DefaultKeyID(ctx, region, t.ProjectID, service)
		if err != nil {
			return "", err
		}
		if id != "" {
			return urn(id), nil
		}
		return urn("*"), nil
	}
	id := cmk.BareID(keyID)
	if !keyIDRE.MatchString(id) {
		return "", cmk.ErrNotFound
	}
	k, err := s.keys(region).Get(ctx, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return "", cmk.ErrNotFound
	case err != nil:
		return "", err
	case k.AccountID != t.Account.ID || k.ProjectID != t.ProjectID || s.gone(k):
		return "", cmk.ErrNotFound
	}
	return urn(k.ID), nil
}

// DefaultKeyID implements cmk.DefaultFinder: unlike defaultKey it creates
// nothing.
func (s *Service) DefaultKeyID(ctx context.Context, region, projectID, service string) (string, error) {
	account, alias := s.account(ctx).ID, service+"/default"
	keys, err := s.keys(region).List(ctx, func(k key) bool {
		return k.AccountID == account && k.ProjectID == projectID && k.Default && k.Alias == alias
	})
	if err != nil {
		return "", err
	}
	for _, k := range keys {
		if !s.gone(k) {
			return k.ID, nil
		}
	}
	return "", nil
}
