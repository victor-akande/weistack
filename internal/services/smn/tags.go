package smn

import (
	"net/http"

	"github.com/victor-akande/weistack/internal/core/apierr"
)

func (s *Service) handleCreateResourceTag(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "CreateResourceTag")
}

func (s *Service) handleDeleteResourceTag(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "DeleteResourceTag")
}

func (s *Service) handleListResourceTags(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "ListResourceTags")
}

func (s *Service) handleBatchCreateOrDeleteResourceTags(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "BatchCreateOrDeleteResourceTags")
}

func (s *Service) handleListProjectTags(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "ListProjectTags")
}
