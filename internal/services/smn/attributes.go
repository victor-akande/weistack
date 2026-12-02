package smn

import (
	"net/http"

	"github.com/victor-akande/weistack/internal/core/apierr"
)

func (s *Service) handleListTopicAttributes(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "ListTopicAttributes")
}

func (s *Service) handleUpdateTopicAttribute(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "UpdateTopicAttribute")
}

func (s *Service) handleDeleteTopicAttributeByName(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "DeleteTopicAttributeByName")
}

func (s *Service) handleDeleteTopicAttributes(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "DeleteTopicAttributes")
}
