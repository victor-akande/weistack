package smn

import (
	"context"
	"time"

	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/store"
)

// ReportResources implements inventory.Reporter for SMN topics. Topic
// attributes (access_policy, introduction) are never reported.
func (s *Service) ReportResources(ctx context.Context, emit func(inventory.Resource) error) error {
	return inventory.Each(ctx, s.store, kindTopic, func(sc store.Scope, tp Topic) error {
		return emit(resourceOf(sc, tp))
	})
}

func resourceOf(sc store.Scope, tp Topic) inventory.Resource {
	return inventory.Resource{
		Type:                inventory.SMNTopics,
		ID:                  tp.ID,
		Name:                tp.Name,
		RegionID:            sc.Region,
		ProjectID:           sc.ProjectID,
		EnterpriseProjectID: tp.EnterpriseProjectID,
		Created:             unixMilli(tp.CreatedAt),
		Updated:             unixMilli(tp.UpdatedAt),
		State:               inventory.Succeeded,
		Tags:                tagMap(tp.Tags),
	}
}

func unixMilli(ms int64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return time.UnixMilli(ms).UTC()
}

func tagMap(tags []Tag) map[string]string {
	if len(tags) == 0 {
		return nil
	}
	m := make(map[string]string, len(tags))
	for _, t := range tags {
		m[t.Key] = t.Value
	}
	return m
}
