package cts

import (
	"context"
	"errors"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/store"
)

// TagLookups implements authz.TagLookuper for CTS trackers.
func (s *Service) TagLookups() map[authz.TagSource]authz.TagLookup {
	return map[authz.TagSource]authz.TagLookup{
		{Service: "cts", Type: "tracker"}: func(ctx context.Context, u authz.URN) ([]authz.Tag, bool, error) {
			if u.Path == "" {
				return nil, false, nil
			}
			trackers, err := s.trackers(tenant{Region: u.Region, ProjectID: u.ProjectID}).List(ctx, func(k tracker) bool { return k.ID == u.Path })
			if errors.Is(err, store.ErrNotFound) {
				return nil, false, nil
			}
			if err != nil {
				return nil, false, err
			}
			if len(trackers) == 0 {
				return nil, false, nil
			}
			tags := make([]authz.Tag, len(trackers[0].Tags))
			for i, tag := range trackers[0].Tags {
				tags[i] = authz.Tag{Key: tag.Key, Value: tag.Value}
			}
			return tags, true, nil
		},
	}
}
