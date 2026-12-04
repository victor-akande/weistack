package smn

import (
	"net/http"

	"github.com/victor-akande/weistack/internal/core/apierr"
)

func (s *Service) handlePublishMessage(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return apierr.NotImplemented("smn", "PublishMessage")
}
