package vpc

import (
	"errors"
	"math"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/pagination"
	"github.com/victor-akande/weistack/internal/core/reqbody"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Routes implements server.Service. Paths are those of the real API.
// Each route names the IAM action it needs (usermanual-permissions
// iam_11_0017, checked against each operation's API page); a route's
// resource is the one its path names. Routes whose actions supply tag
// condition keys from the body or the store check in their handler
// (authz.DeferAction, Rule H: tagauth.go).
func (s *Service) Routes(r chi.Router) {
	act, vpc, subnet, group, rule, port := authz.Action, authz.Param("vpc", "vpc_id"), authz.Param("subnet", "subnet_id"),
		authz.Param("securityGroup", "security_group_id"), authz.Param("securityGroupRule", "security_group_rule_id"),
		authz.Param("port", "port_id")
	r.Route("/v2.0/{project_id}", func(r chi.Router) {
		r.Use(authz.Service(authz.ServiceOptions{Name: "vpc", Style: apierr.StyleCodeMessage}))
		r.Use(reqbody.Use(requestBodies))
		r.Use(PathResource)
		vpcID, subnetID, groupID := authz.Param("vpc", "id"), authz.Param("subnet", "id"), authz.Param("securityGroup", "id")

		r.With(reqctx.Op("CreateVpcResourceTag"), authz.DeferAction("vpc:vpcs:createTags")).Post("/vpcs/{id}/tags", s.v1(s.handleCreateVPCTag))
		r.With(reqctx.Op("ShowVpcTags"), act("vpc:vpcs:listTags", vpcID)).Get("/vpcs/{id}/tags", s.v1(s.handleShowVPCTags))
		r.With(reqctx.Op("DeleteVpcTag"), authz.DeferAction("vpc:vpcs:deleteTags")).Delete("/vpcs/{id}/tags/{key}", s.v1(s.handleDeleteVPCTag))
		r.With(reqctx.Op("BatchCreateVpcTags"), authz.DeferActions("vpc:vpcs:createTags", "vpc:vpcs:deleteTags")).Post("/vpcs/{id}/tags/action", s.v1(s.handleBatchVPCTags))
		r.With(reqctx.Op("ListVpcsByTags"), act("vpc:vpcs:listTags")).Post("/vpcs/resource_instances/action", s.v1(s.handleListVPCsByTags))
		r.With(reqctx.Op("ListVpcTags"), act("vpc:vpcs:listTags")).Get("/vpcs/tags", s.v1(s.handleListVPCTags))

		r.With(reqctx.Op("CreateSubnetTag"), authz.DeferAction("vpc:subnets:createTags")).Post("/subnets/{id}/tags", s.v1(s.handleCreateSubnetTag))
		r.With(reqctx.Op("ShowSubnetTags"), act("vpc:subnets:listTags", subnetID)).Get("/subnets/{id}/tags", s.v1(s.handleShowSubnetTags))
		r.With(reqctx.Op("DeleteSubnetTag"), authz.DeferAction("vpc:subnets:deleteTags")).Delete("/subnets/{id}/tags/{key}", s.v1(s.handleDeleteSubnetTag))
		r.With(reqctx.Op("BatchCreateSubnetTags"), authz.DeferActions("vpc:subnets:createTags", "vpc:subnets:deleteTags")).Post("/subnets/{id}/tags/action", s.v1(s.handleBatchSubnetTags))
		r.With(reqctx.Op("ListSubnetsByTags"), act("vpc:subnets:listTags")).Post("/subnets/resource_instances/action", s.v1(s.handleListSubnetsByTags))
		r.With(reqctx.Op("ListSubnetTags"), act("vpc:subnets:listTags")).Get("/subnets/tags", s.v1(s.handleListSubnetTags))

		r.With(reqctx.Op("CreateSecurityGroupTag"), authz.DeferAction("vpc:securityGroups:createTags")).Post("/security-groups/{id}/tags", s.v1(s.handleCreateSecurityGroupTag))
		r.With(reqctx.Op("ShowSecurityGroupTags"), act("vpc:securityGroups:listTags", groupID)).Get("/security-groups/{id}/tags", s.v1(s.handleShowSecurityGroupTags))
		r.With(reqctx.Op("DeleteSecurityGroupTag"), authz.DeferAction("vpc:securityGroups:deleteTags")).Delete("/security-groups/{id}/tags/{key}", s.v1(s.handleDeleteSecurityGroupTag))
		r.With(reqctx.Op("BatchCreateSecurityGroupTags"), authz.DeferActions("vpc:securityGroups:createTags", "vpc:securityGroups:deleteTags")).Post("/security-groups/{id}/tags/action", s.v1(s.handleBatchSecurityGroupTags))
		r.With(reqctx.Op("ListSecurityGroupsByTags"), act("vpc:securityGroups:listTags")).Post("/security-groups/resource_instances/action", s.v1(s.handleListSecurityGroupsByTags))
		r.With(reqctx.Op("ListSecurityGroupTags"), act("vpc:securityGroups:listTags")).Get("/security-groups/tags", s.v1(s.handleListSecurityGroupTags))

		for _, ext := range s.exts {
			ext.RoutesV20(r)
		}
	})
	r.Route("/v1/{project_id}", func(r chi.Router) {
		r.Use(authz.Service(authz.ServiceOptions{Name: "vpc", Style: apierr.StyleCodeMessage}))
		r.Use(reqbody.Use(requestBodies))
		r.Use(PathResource)
		r.With(reqctx.Op("CreateVpc"), authz.DeferAction("vpc:vpcs:create")).Post("/vpcs", s.v1(s.handleCreateVPC))
		r.With(reqctx.Op("ListVpcs"), act("vpc:vpcs:list")).Get("/vpcs", s.v1(s.handleListVPCs))
		r.With(reqctx.Op("ShowVpc"), act("vpc:vpcs:get", vpc)).Get("/vpcs/{vpc_id}", s.v1(s.handleShowVPC))
		r.With(reqctx.Op("UpdateVpc"), act("vpc:vpcs:update", vpc)).Put("/vpcs/{vpc_id}", s.v1(s.handleUpdateVPC))
		r.With(reqctx.Op("DeleteVpc"), act("vpc:vpcs:delete", vpc)).Delete("/vpcs/{vpc_id}", s.v1(s.handleDeleteVPC))

		r.With(reqctx.Op("CreateSubnet"), authz.DeferAction("vpc:subnets:create")).Post("/subnets", s.v1(s.handleCreateSubnet))
		r.With(reqctx.Op("ListSubnets"), act("vpc:subnets:list")).Get("/subnets", s.v1(s.handleListSubnets))
		r.With(reqctx.Op("ShowSubnet"), act("vpc:subnets:get", subnet)).Get("/subnets/{subnet_id}", s.v1(s.handleShowSubnet))
		r.With(reqctx.Op("UpdateSubnet"), act("vpc:subnets:update", subnet)).Put("/vpcs/{vpc_id}/subnets/{subnet_id}", s.v1(s.handleUpdateSubnet))
		r.With(reqctx.Op("DeleteSubnet"), act("vpc:subnets:delete", subnet)).Delete("/vpcs/{vpc_id}/subnets/{subnet_id}", s.v1(s.handleDeleteSubnet))

		// Ports, the NICs of ECS servers, read only.
		r.With(reqctx.Op("ListPorts"), act("vpc:ports:list")).Get("/ports", s.v1(s.handleListPorts))
		r.With(reqctx.Op("ShowPort"), act("vpc:ports:get", port)).Get("/ports/{port_id}", s.v1(s.handleShowPort))

		// The v1 security group API, a view of the v3 records.
		r.With(reqctx.Op("CreateSecurityGroupV1"), authz.DeferAction("vpc:securityGroups:create")).Post("/security-groups", s.v1(s.handleCreateGroupV1))
		r.With(reqctx.Op("ListSecurityGroupsV1"), act("vpc:securityGroups:list")).Get("/security-groups", s.v1(s.handleListGroupsV1))
		r.With(reqctx.Op("ShowSecurityGroupV1"), act("vpc:securityGroups:get", group)).Get("/security-groups/{security_group_id}", s.v1(s.handleShowGroupV1))
		r.With(reqctx.Op("DeleteSecurityGroupV1"), act("vpc:securityGroups:delete", group)).Delete("/security-groups/{security_group_id}", s.v1(s.handleDeleteGroupV1))
		r.With(reqctx.Op("CreateSecurityGroupRuleV1"), authz.DeferAction("vpc:securityGroupRules:create")).Post("/security-group-rules", s.v1(s.handleCreateRuleV1))
		r.With(reqctx.Op("ListSecurityGroupRulesV1"), act("vpc:securityGroupRules:list")).Get("/security-group-rules", s.v1(s.handleListRulesV1))
		r.With(reqctx.Op("ShowSecurityGroupRuleV1"), act("vpc:securityGroupRules:get", rule)).Get("/security-group-rules/{security_group_rule_id}", s.v1(s.handleShowRuleV1))
		r.With(reqctx.Op("DeleteSecurityGroupRuleV1"), act("vpc:securityGroupRules:delete", rule)).Delete("/security-group-rules/{security_group_rule_id}", s.v1(s.handleDeleteRuleV1))

		r.With(reqctx.Op("ShowQuota"), act("vpc:quotas:list")).Get("/quotas", s.v1(s.handleShowQuotaV1))
		for _, ext := range s.exts {
			ext.RoutesV1(r)
		}
	})
	r.Route("/v3/{project_id}/vpc", func(r chi.Router) {
		r.Use(authz.Service(authz.ServiceOptions{Name: "vpc", Style: apierr.StyleFlatRequestID}))
		r.Use(reqbody.Use(requestBodies))
		r.Use(PathResource)
		r.With(reqctx.Op("CreateSecurityGroup"), authz.DeferAction("vpc:securityGroups:create")).Post("/security-groups", s.v3(s.handleCreateSecurityGroup))
		r.With(reqctx.Op("ListSecurityGroups"), act("vpc:securityGroups:list")).Get("/security-groups", s.v3(s.handleListSecurityGroups))
		r.With(reqctx.Op("ShowSecurityGroup"), act("vpc:securityGroups:get", group)).Get("/security-groups/{security_group_id}", s.v3(s.handleShowSecurityGroup))
		r.With(reqctx.Op("UpdateSecurityGroup"), act("vpc:securityGroups:update", group)).Put("/security-groups/{security_group_id}", s.v3(s.handleUpdateSecurityGroup))
		r.With(reqctx.Op("DeleteSecurityGroup"), act("vpc:securityGroups:delete", group)).Delete("/security-groups/{security_group_id}", s.v3(s.handleDeleteSecurityGroup))

		r.With(reqctx.Op("CreateSecurityGroupRule"), authz.DeferAction("vpc:securityGroupRules:create")).Post("/security-group-rules", s.v3(s.handleCreateSecurityGroupRule))
		r.With(reqctx.Op("ListSecurityGroupRules"), act("vpc:securityGroupRules:list")).Get("/security-group-rules", s.v3(s.handleListSecurityGroupRules))
		r.With(reqctx.Op("ShowSecurityGroupRule"), act("vpc:securityGroupRules:get", rule)).Get("/security-group-rules/{security_group_rule_id}", s.v3(s.handleShowSecurityGroupRule))
		r.With(reqctx.Op("DeleteSecurityGroupRule"), act("vpc:securityGroupRules:delete", rule)).Delete("/security-group-rules/{security_group_rule_id}", s.v3(s.handleDeleteSecurityGroupRule))

		r.With(reqctx.Op("ListVpcsV3"), act("vpc:vpcs:list")).Get("/vpcs", s.v3(s.handleListVPCsV3))
		r.With(reqctx.Op("ShowVpcV3"), act("vpc:vpcs:get", vpc)).Get("/vpcs/{vpc_id}", s.v3(s.handleShowVPCv3))

		r.With(reqctx.Op("ShowQuotaV3"), act("vpc:quotas:list")).Get("/quotas", s.v3(s.handleShowQuotaV3))
	})
	for _, ext := range s.exts {
		ext.Routes(r)
	}
}

// v1ListLimits bounds "limit" on v1 list operations: 0 to the maximum
// 32-bit integer, 2000 when omitted.
var v1ListLimits = pagination.Limits{Default: 2000, Min: 0, Max: math.MaxInt32}

type handler func(w http.ResponseWriter, r *http.Request, t Tenant) error

// v1 adapts a handler of the v1 API: it resolves the tenant, renders
// errors in the v1 envelope and logs failures under the operation the
// route named (reqctx.Op).
func (s *Service) v1(fn handler) http.HandlerFunc {
	return s.adapt(apierr.StyleCodeMessage, fn)
}

// v3 adapts a handler of the v3 API.
func (s *Service) v3(fn handler) http.HandlerFunc {
	return s.adapt(apierr.StyleFlatRequestID, fn)
}

func (s *Service) adapt(style apierr.Style, fn handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		info := reqctx.From(r.Context())
		// The route named the operation (reqctx.Op) before authorizing it.
		op := info.Operation()
		t := Tenant{Region: info.Region, ProjectID: chi.URLParam(r, "project_id")}

		err := fn(w, r, t)
		if err == nil {
			return
		}
		var apiErr *apierr.Error
		if !errors.As(err, &apiErr) && !errors.Is(err, store.ErrInvalidScope) {
			s.log.ErrorContext(r.Context(), "vpc operation failed", "operation", op, "error", err)
		}
		apierr.Write(w, r, style, err)
	}
}

// decode reads a JSON body, mapping every failure to an invalid-parameter
// error built by invalid.
func decode(r *http.Request, dst any, invalid func(string, ...any) *apierr.Error) error {
	if err := httpx.DecodeJSON(r, dst); err != nil {
		return invalid("%s", err)
	}
	return nil
}

// v1VPC returns a copy of v without Tags: the v1 VPC wire model has no tags field.
func v1VPC(v VPC) VPC {
	v.Tags = nil
	return v
}

func (s *Service) handleCreateVPC(w http.ResponseWriter, r *http.Request, t Tenant) error {
	var req createVPCRequest
	decErr := decode(r, &req, errInvalidVPC)
	var tags []authz.RequestTag
	if decErr == nil && req.VPC != nil {
		tags = v1CreateRequestTags(req.VPC.Tags, maxTagsPerVPC)
	}
	if err := authz.CheckRequest(r, "vpc:vpcs:create", authz.Request{
		Resources: []authz.Resource{{Type: "vpc", Path: "*"}}, Tags: tags,
	}); err != nil {
		return err
	}
	if decErr != nil {
		return decErr
	}
	if req.VPC == nil {
		return errInvalidVPC("the request body must contain a vpc object")
	}
	v, err := s.CreateVPC(r.Context(), t, *req.VPC)
	if err != nil {
		return err
	}
	reqctx.From(r.Context()).SetResource(v.ID, v.Name)
	return httpx.WriteJSON(w, http.StatusOK, vpcResponse{VPC: v1VPC(v)})
}

func (s *Service) handleShowVPC(w http.ResponseWriter, r *http.Request, t Tenant) error {
	v, err := s.GetVPC(r.Context(), t, chi.URLParam(r, "vpc_id"))
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, vpcResponse{VPC: v1VPC(v)})
}

func (s *Service) handleListVPCs(w http.ResponseWriter, r *http.Request, t Tenant) error {
	q := r.URL.Query()
	page, err := pagination.ParseMarker(q, v1ListLimits)
	if err != nil {
		return errInvalidVPC("%s", err)
	}
	all, err := s.ListVPCs(r.Context(), t, ListVPCsFilter{
		ID:                  q.Get("id"),
		EnterpriseProjectID: q.Get("enterprise_project_id"),
	})
	if err != nil {
		return err
	}
	out, err := pagination.ByMarker(all, func(v VPC) string { return v.ID }, page)
	if err != nil {
		return errInvalidVPC("%s", err)
	}
	for i := range out {
		out[i].Tags = nil
	}
	return httpx.WriteJSON(w, http.StatusOK, listVPCsResponse{VPCs: out})
}

func (s *Service) handleUpdateVPC(w http.ResponseWriter, r *http.Request, t Tenant) error {
	var req updateVPCRequest
	if err := decode(r, &req, errInvalidVPC); err != nil {
		return err
	}
	if req.VPC == nil {
		return errInvalidVPC("the request body must contain a vpc object")
	}
	v, err := s.UpdateVPC(r.Context(), t, chi.URLParam(r, "vpc_id"), *req.VPC)
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, vpcResponse{VPC: v1VPC(v)})
}

func (s *Service) handleDeleteVPC(w http.ResponseWriter, r *http.Request, t Tenant) error {
	if err := s.DeleteVPC(r.Context(), t, chi.URLParam(r, "vpc_id")); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Service) handleCreateSubnet(w http.ResponseWriter, r *http.Request, t Tenant) error {
	var req createSubnetRequest
	if err := decode(r, &req, errInvalidSubnet); err != nil {
		if denied := s.checkSubnetCreate(r, t, nil); denied != nil {
			return denied
		}
		return err
	}
	if err := s.checkSubnetCreate(r, t, req.Subnet); err != nil {
		return err
	}
	if req.Subnet == nil {
		return errInvalidSubnet("the request body must contain a subnet object")
	}
	sn, err := s.CreateSubnet(r.Context(), t, *req.Subnet)
	if err != nil {
		return err
	}
	reqctx.From(r.Context()).SetResource(sn.ID, sn.Name)
	return httpx.WriteJSON(w, http.StatusOK, subnetResponse{Subnet: sn})
}

func (s *Service) handleShowSubnet(w http.ResponseWriter, r *http.Request, t Tenant) error {
	sn, err := s.GetSubnet(r.Context(), t, chi.URLParam(r, "subnet_id"))
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, subnetResponse{Subnet: sn})
}

func (s *Service) handleListSubnets(w http.ResponseWriter, r *http.Request, t Tenant) error {
	q := r.URL.Query()
	page, err := pagination.ParseMarker(q, v1ListLimits)
	if err != nil {
		return errInvalidSubnet("%s", err)
	}
	all, err := s.ListSubnets(r.Context(), t, ListSubnetsFilter{VPCID: q.Get("vpc_id")})
	if err != nil {
		return err
	}
	out, err := pagination.ByMarker(all, func(sn Subnet) string { return sn.ID }, page)
	if err != nil {
		return errInvalidSubnet("%s", err)
	}
	return httpx.WriteJSON(w, http.StatusOK, listSubnetsResponse{Subnets: out})
}

func (s *Service) handleUpdateSubnet(w http.ResponseWriter, r *http.Request, t Tenant) error {
	var req updateSubnetRequest
	if err := decode(r, &req, errInvalidSubnet); err != nil {
		return err
	}
	if req.Subnet == nil {
		return errInvalidSubnet("the request body must contain a subnet object")
	}
	sn, err := s.UpdateSubnet(r.Context(), t, chi.URLParam(r, "vpc_id"), chi.URLParam(r, "subnet_id"), *req.Subnet)
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, updateSubnetResponse{Subnet: subnetResult{ID: sn.ID, Status: sn.Status}})
}

func (s *Service) handleDeleteSubnet(w http.ResponseWriter, r *http.Request, t Tenant) error {
	if err := s.DeleteSubnet(r.Context(), t, chi.URLParam(r, "vpc_id"), chi.URLParam(r, "subnet_id")); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
