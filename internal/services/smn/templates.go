package smn

import (
	"net/http"

	"github.com/victor-akande/weistack/internal/core/apierr"
)

func (s *Service) handleCreateMessageTemplate(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "CreateMessageTemplate")
}

func (s *Service) handleListMessageTemplates(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "ListMessageTemplates")
}

func (s *Service) handleListMessageTemplateDetails(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "ListMessageTemplateDetails")
}

func (s *Service) handleUpdateMessageTemplate(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "UpdateMessageTemplate")
}

func (s *Service) handleDeleteMessageTemplate(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "DeleteMessageTemplate")
}
