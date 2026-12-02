package smn

import (
	"context"

	"github.com/victor-akande/weistack/internal/core/inventory"
)

// ReportResources implements inventory.Reporter for SMN topics.
func (s *Service) ReportResources(_ context.Context, _ func(inventory.Resource) error) error {
	return nil
}
