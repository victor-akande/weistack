package rds

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/authz"
)

func (s *Service) handleBatchTags(_ http.ResponseWriter, r *http.Request, _ Tenant) error {
	if err := authz.Check(r, "rds:instance:createTag", authz.Resource{Type: "instance", Path: chi.URLParam(r, "instance_id")}); err != nil {
		return err
	}
	return errInvalid("not implemented yet")
}

func (s *Service) handleListInstanceTags(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return errInvalid("not implemented yet")
}

func (s *Service) handleListProjectTags(_ http.ResponseWriter, _ *http.Request, _ Tenant) error {
	return errInvalid("not implemented yet")
}
