package csms

import (
	"context"
	"errors"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/store"
)

// TagLookups implements authz.TagLookuper for CSMS secrets.
func (s *Service) TagLookups() map[authz.TagSource]authz.TagLookup {
	return map[authz.TagSource]authz.TagLookup{
		{Service: "csms", Type: "secretname"}: s.lookupSecretTags,
	}
}

func (s *Service) lookupSecretTags(ctx context.Context, u authz.URN) ([]authz.Tag, bool, error) {
	if u.Path == "" || u.Region == "" || u.ProjectID == "" {
		return nil, false, nil
	}
	sec, err := s.secrets(Tenant{Region: u.Region, ProjectID: u.ProjectID}).Get(ctx, u.Path)
	if errors.Is(err, store.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	tags := make([]authz.Tag, len(sec.Tags))
	for i, tag := range sec.Tags {
		tags[i] = authz.Tag{Key: tag.Key, Value: tag.Value}
	}
	return tags, true, nil
}
