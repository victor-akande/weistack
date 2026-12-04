package smn

import (
	"context"

	"github.com/victor-akande/weistack/internal/core/authz"
)

// TagLookups implements authz.TagLookuper for SMN topics.
func (s *Service) TagLookups() map[authz.TagSource]authz.TagLookup {
	return map[authz.TagSource]authz.TagLookup{
		{Service: "smn", Type: "topic"}: func(ctx context.Context, u authz.URN) ([]authz.Tag, bool, error) {
			if u.Path == "" {
				return nil, false, nil
			}
			topics, err := s.topics(Tenant{Region: u.Region, ProjectID: u.ProjectID}).List(ctx, func(tp Topic) bool { return tp.ID == u.Path })
			if err != nil {
				return nil, false, err
			}
			if len(topics) == 0 {
				return nil, false, nil
			}
			tags := make([]authz.Tag, len(topics[0].Tags))
			for i, tag := range topics[0].Tags {
				tags[i] = authz.Tag{Key: tag.Key, Value: tag.Value}
			}
			return tags, true, nil
		},
	}
}
