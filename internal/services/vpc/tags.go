package vpc

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/httpx"
)

// Resource tags, served through the v2.0 tag API for VPCs, subnets and
// security groups.

type tagsResponse struct {
	Tags []Tag `json:"tags"`
}

func (s *Service) handleShowVPCTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	if _, err := s.GetVPC(r.Context(), t, chi.URLParam(r, "id")); err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, tagsResponse{Tags: []Tag{}})
}

func (s *Service) handleShowSubnetTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	if _, err := s.GetSubnet(r.Context(), t, chi.URLParam(r, "id")); err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, tagsResponse{Tags: []Tag{}})
}

func (s *Service) handleShowSecurityGroupTags(w http.ResponseWriter, r *http.Request, t Tenant) error {
	g, err := s.GetSecurityGroup(r.Context(), t, chi.URLParam(r, "id"))
	if err != nil {
		return v1Error(err)
	}
	tags := g.Tags
	if tags == nil {
		tags = []Tag{}
	}
	return httpx.WriteJSON(w, http.StatusOK, tagsResponse{Tags: tags})
}

func (s *Service) handleCreateVPCTag(http.ResponseWriter, *http.Request, Tenant) error {
	return errInvalidTag("not implemented yet")
}

func (s *Service) handleDeleteVPCTag(http.ResponseWriter, *http.Request, Tenant) error {
	return errInvalidTag("not implemented yet")
}

func (s *Service) handleBatchVPCTags(_ http.ResponseWriter, r *http.Request, _ Tenant) error {
	if err := authz.Check(r, "vpc:vpcs:createTags", authz.Resource{Type: "vpc", Path: chi.URLParam(r, "id")}); err != nil {
		return err
	}
	return errInvalidTag("not implemented yet")
}

func (s *Service) handleListVPCsByTags(http.ResponseWriter, *http.Request, Tenant) error {
	return errInvalidTag("not implemented yet")
}

func (s *Service) handleListVPCTags(http.ResponseWriter, *http.Request, Tenant) error {
	return errInvalidTag("not implemented yet")
}

func (s *Service) handleCreateSubnetTag(http.ResponseWriter, *http.Request, Tenant) error {
	return errInvalidTag("not implemented yet")
}

func (s *Service) handleDeleteSubnetTag(http.ResponseWriter, *http.Request, Tenant) error {
	return errInvalidTag("not implemented yet")
}

func (s *Service) handleBatchSubnetTags(_ http.ResponseWriter, r *http.Request, _ Tenant) error {
	if err := authz.Check(r, "vpc:subnets:createTags", authz.Resource{Type: "subnet", Path: chi.URLParam(r, "id")}); err != nil {
		return err
	}
	return errInvalidTag("not implemented yet")
}

func (s *Service) handleListSubnetsByTags(http.ResponseWriter, *http.Request, Tenant) error {
	return errInvalidTag("not implemented yet")
}

func (s *Service) handleListSubnetTags(http.ResponseWriter, *http.Request, Tenant) error {
	return errInvalidTag("not implemented yet")
}

func (s *Service) handleCreateSecurityGroupTag(http.ResponseWriter, *http.Request, Tenant) error {
	return errInvalidTag("not implemented yet")
}

func (s *Service) handleDeleteSecurityGroupTag(http.ResponseWriter, *http.Request, Tenant) error {
	return errInvalidTag("not implemented yet")
}

func (s *Service) handleBatchSecurityGroupTags(_ http.ResponseWriter, r *http.Request, _ Tenant) error {
	if err := authz.Check(r, "vpc:securityGroups:createTags", authz.Resource{Type: "securityGroup", Path: chi.URLParam(r, "id")}); err != nil {
		return err
	}
	return errInvalidTag("not implemented yet")
}

func (s *Service) handleListSecurityGroupsByTags(http.ResponseWriter, *http.Request, Tenant) error {
	return errInvalidTag("not implemented yet")
}

func (s *Service) handleListSecurityGroupTags(http.ResponseWriter, *http.Request, Tenant) error {
	return errInvalidTag("not implemented yet")
}
