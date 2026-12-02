package smn

import (
	"net/http"

	"github.com/victor-akande/weistack/internal/core/apierr"
)

func (s *Service) handleCreateTopic(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "CreateTopic")
}

func (s *Service) handleListTopics(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "ListTopics")
}

func (s *Service) handleListTopicDetails(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "ListTopicDetails")
}

func (s *Service) handleUpdateTopic(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "UpdateTopic")
}

func (s *Service) handleDeleteTopic(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "DeleteTopic")
}
