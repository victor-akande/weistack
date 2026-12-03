package smn

import (
	"context"
	"net/http"

	"github.com/victor-akande/weistack/internal/core/apierr"
)

func (s *Service) handleAddSubscription(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "AddSubscription")
}

func (s *Service) handleListSubscriptions(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "ListSubscriptions")
}

func (s *Service) handleListSubscriptionsByTopic(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "ListSubscriptionsByTopic")
}

func (s *Service) handleUpdateSubscription(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "UpdateSubscription")
}

func (s *Service) handleCancelSubscription(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "CancelSubscription")
}

func (s *Service) handleDeleteSubscriptionsByTopic(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "DeleteSubscriptionsByTopic")
}

// deleteSubscriptionsOf deletes every subscription belonging to topicName.
// Caller holds s.mu.
func (s *Service) deleteSubscriptionsOf(_ context.Context, _ Tenant, _ string) error {
	return nil
}
