package rds

import (
	"context"
	"errors"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/store"
)

// TagLookups implements authz.TagLookuper for RDS instances.
func (s *Service) TagLookups() map[authz.TagSource]authz.TagLookup {
	return map[authz.TagSource]authz.TagLookup{
		{Service: "rds", Type: "instance"}: func(ctx context.Context, u authz.URN) ([]authz.Tag, bool, error) {
			if u.Path == "" {
				return nil, false, nil
			}
			inst, err := s.instances(Tenant{Region: u.Region, ProjectID: u.ProjectID}).Get(ctx, u.Path)
			if errors.Is(err, store.ErrNotFound) {
				return nil, false, nil
			}
			if err != nil {
				return nil, false, err
			}
			tags := make([]authz.Tag, len(inst.Tags))
			for i, tag := range inst.Tags {
				tags[i] = authz.Tag{Key: tag.Key, Value: tag.Value}
			}
			return tags, true, nil
		},
	}
}
