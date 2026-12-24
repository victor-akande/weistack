package eip

import (
	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/reqbody"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/services/vpc"
)

// RoutesV1 mounts EIP and bandwidth v1 routes inside /v1/{project_id}.
func (s *Service) RoutesV1(r chi.Router) {
	act := authz.Action
	pip := authz.Param("publicip", "publicip_id")
	bw := authz.Param("bandwidth", "bandwidth_id")

	r.Group(func(r chi.Router) {
		r.Use(authz.Service(authz.ServiceOptions{Name: "vpc", Style: apierr.StyleCodeMessage}))
		r.Use(reqbody.Use(requestBodies))
		r.Use(vpc.PathResource)

		r.With(reqctx.Op("CreatePublicip"), act("eip:publicIps:create")).Post("/publicips", s.v1(s.handleCreatePublicIP))
		r.With(reqctx.Op("ListPublicips"), act("eip:publicIps:list")).Get("/publicips", s.v1(s.handleListPublicIPs))
		r.With(reqctx.Op("ShowPublicip"), act("eip:publicIps:get", pip)).Get("/publicips/{publicip_id}", s.v1(s.handleShowPublicIP))
		r.With(reqctx.Op("UpdatePublicip"), act("eip:publicIps:update", pip)).Put("/publicips/{publicip_id}", s.v1(s.handleUpdatePublicIP))
		r.With(reqctx.Op("DeletePublicip"), act("eip:publicIps:delete", pip)).Delete("/publicips/{publicip_id}", s.v1(s.handleDeletePublicIP))

		r.With(reqctx.Op("ListBandwidths"), act("eip:bandwidths:list")).Get("/bandwidths", s.v1(s.handleListBandwidths))
		r.With(reqctx.Op("ShowBandwidth"), act("eip:bandwidths:get", bw)).Get("/bandwidths/{bandwidth_id}", s.v1(s.handleShowBandwidth))
		r.With(reqctx.Op("UpdateBandwidth"), act("eip:bandwidths:update", bw)).Put("/bandwidths/{bandwidth_id}", s.v1(s.handleUpdateBandwidth))
	})
}

// RoutesV20 mounts shared bandwidth and EIP tag v2.0 routes inside /v2.0/{project_id}.
func (s *Service) RoutesV20(r chi.Router) {
	act := authz.Action
	pip := authz.Param("publicip", "publicip_id")
	bw := authz.Param("bandwidth", "bandwidth_id")

	r.Group(func(r chi.Router) {
		r.Use(authz.Service(authz.ServiceOptions{Name: "vpc", Style: apierr.StyleCodeMessage}))
		r.Use(reqbody.Use(requestBodies))
		r.Use(vpc.PathResource)

		r.With(reqctx.Op("CreateSharedBandwidth"), act("eip:bandwidths:create")).Post("/bandwidths", s.v1(s.handleCreateSharedBandwidth))
		r.With(reqctx.Op("UpdatePrePaidBandwidth"), act("eip:bandwidths:update", bw)).Put("/bandwidths/{bandwidth_id}", s.v1(s.handleUpdatePrePaidBandwidth))
		r.With(reqctx.Op("DeleteSharedBandwidth"), act("eip:bandwidths:delete", bw)).Delete("/bandwidths/{bandwidth_id}", s.v1(s.handleDeleteSharedBandwidth))
		r.With(reqctx.Op("AddPublicipsIntoSharedBandwidth"), act("eip:bandwidths:insertPublicIps", bw)).Post("/bandwidths/{bandwidth_id}/insert", s.v1(s.handleAddPublicIPsIntoSharedBandwidth))
		r.With(reqctx.Op("RemovePublicipsFromSharedBandwidth"), act("eip:bandwidths:removePublicIps", bw)).Post("/bandwidths/{bandwidth_id}/remove", s.v1(s.handleRemovePublicIPsFromSharedBandwidth))

		r.With(reqctx.Op("CreatePublicipTag"), authz.DeferAction("eip:publicIps:createTags")).Post("/publicips/{publicip_id}/tags", s.v1(s.handleCreatePublicIPTag))
		r.With(reqctx.Op("ShowPublicipTags"), act("eip:publicIps:listTags", pip)).Get("/publicips/{publicip_id}/tags", s.v1(s.handleShowPublicIPTags))
		r.With(reqctx.Op("DeletePublicipTag"), authz.DeferAction("eip:publicIps:deleteTags")).Delete("/publicips/{publicip_id}/tags/{key}", s.v1(s.handleDeletePublicIPTag))
		r.With(reqctx.Op("BatchCreatePublicipTags"), authz.DeferActions("eip:publicIps:createTags", "eip:publicIps:deleteTags")).Post("/publicips/{publicip_id}/tags/action", s.v1(s.handleBatchPublicIPTags))
		r.With(reqctx.Op("ListPublicipsByTags"), act("eip:publicIps:listTags")).Post("/publicips/resource_instances/action", s.v1(s.handleListPublicIPsByTags))
		r.With(reqctx.Op("ListPublicipTags"), act("eip:publicIps:listTags")).Get("/publicips/tags", s.v1(s.handleListPublicIPTags))
	})
}

// Routes mounts EIP v3 routes at /v3/{project_id}/eip.
func (s *Service) Routes(r chi.Router) {
	act := authz.Action
	pip := authz.Param("publicip", "publicip_id")

	r.Route("/v3/{project_id}/eip", func(r chi.Router) {
		r.Group(func(r chi.Router) {
			r.Use(authz.Service(authz.ServiceOptions{Name: "vpc", Style: apierr.StyleFlatRequestID}))
			r.Use(reqbody.Use(requestBodies))
			r.Use(vpc.PathResource)

			r.With(reqctx.Op("ListPublicipsV3"), act("eip:publicIps:list")).Get("/publicips", s.v3(s.handleListPublicIPsV3))
			r.With(reqctx.Op("ShowPublicipV3"), act("eip:publicIps:get", pip)).Get("/publicips/{publicip_id}", s.v3(s.handleShowPublicIPV3))
			r.With(reqctx.Op("UpdatePublicipV3"), act("eip:publicIps:update", pip)).Put("/publicips/{publicip_id}", s.v3(s.handleUpdatePublicIPV3))
			r.With(reqctx.Op("AssociatePublicips"), act("eip:publicIps:associateInstance", pip)).Post("/publicips/{publicip_id}/associate-instance", s.v3(s.handleAssociatePublicIPs))
			r.With(reqctx.Op("DisassociatePublicips"), act("eip:publicIps:disassociateInstance", pip)).Post("/publicips/{publicip_id}/disassociate-instance", s.v3(s.handleDisassociatePublicIPs))
		})
	})
}
