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

// Resolve implements cmk.Resolver without creating a default key or
// mutating scheduled-deletion state.
func (s *Service) Resolve(ctx context.Context, region, keyID string) (string, error) {
	acct := s.account(ctx)
	project := s.defaultProject
	if keyID == "" {
		keyID = "*"
	}
	if keyID == "*" {
		return "kms:" + region + ":" + acct.ID + ":KeyId:*", nil
	}
	k, err := s.keys(region).Get(ctx, keyID)
	if errors.Is(err, store.ErrNotFound) || err != nil {
		return "", cmk.ErrNotFound
	}
	if k.AccountID != acct.ID || k.ProjectID != project || s.gone(k) {
		return "", cmk.ErrNotFound
	}
	return "kms:" + region + ":" + k.AccountID + ":KeyId:" + k.ID, nil
}
