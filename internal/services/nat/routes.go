package nat

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/reqbody"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/services/vpc"
)

// Routes implements server.Service.
func (s *Service) Routes(r chi.Router) {
	act := authz.Action
	gw := authz.Param("gateway", "nat_gateway_id")
	pgw := authz.Param("privateGateway", "gateway_id")
	pgwTag := authz.Param("privateGateway", "resource_id")
	tip := authz.Param("privateTransitIp", "transit_ip_id")
	tipTag := authz.Param("privateTransitIp", "resource_id")
	tsn := authz.Param("transitSubnet", "transit_subnet_id")
	tsnTag := authz.Param("transitSubnet", "resource_id")

	r.Group(func(r chi.Router) {
		r.Use(authz.Service(authz.ServiceOptions{
			Name:  "nat",
			Style: apierr.StyleFlatRequestID,
			Deny:  denied,
		}))
		r.Use(reqbody.Use(requestBodies))
		r.Use(vpc.PathResource)

		// §3.1 Public NAT gateways, §3.2 SNAT rules, §3.3 DNAT rules.
		r.Route("/v2/{project_id}", func(r chi.Router) {
			r.With(reqctx.Op("CreateNatGateway"), authz.DeferAction("nat:natGateways:create")).Post("/nat_gateways", s.handle(s.handleCreateNatGateway))
			r.With(reqctx.Op("ListNatGateways"), act("nat:natGateways:list")).Get("/nat_gateways", s.handle(s.handleListNatGateways))
			r.With(reqctx.Op("ShowNatGateway"), act("nat:natGateways:get", gw)).Get("/nat_gateways/{nat_gateway_id}", s.handle(s.handleShowNatGateway))
			r.With(reqctx.Op("UpdateNatGateway"), act("nat:natGateways:update", gw)).Put("/nat_gateways/{nat_gateway_id}", s.handle(s.handleUpdateNatGateway))
			r.With(reqctx.Op("DeleteNatGateway"), act("nat:natGateways:delete", gw)).Delete("/nat_gateways/{nat_gateway_id}", s.handle(s.handleDeleteNatGateway))
			r.With(reqctx.Op("ListNatGatewaySpecs"), authz.Public()).Get("/nat_gateway_specs", s.handle(s.handleListNatGatewaySpecs))

			r.With(reqctx.Op("CreateNatGatewaySnatRule"), authz.DeferAction("nat:snatRules:create")).Post("/snat_rules", s.handle(s.handleCreateSnatRule))
			r.With(reqctx.Op("ListNatGatewaySnatRules"), act("nat:snatRules:list")).Get("/snat_rules", s.handle(s.handleListSnatRules))
			r.With(reqctx.Op("ShowNatGatewaySnatRule"), authz.DeferAction("nat:snatRules:get")).Get("/snat_rules/{snat_rule_id}", s.handle(s.handleShowSnatRule))
			r.With(reqctx.Op("UpdateNatGatewaySnatRule"), authz.DeferAction("nat:snatRules:update")).Put("/snat_rules/{snat_rule_id}", s.handle(s.handleUpdateSnatRule))
			r.With(reqctx.Op("DeleteNatGatewaySnatRule"), act("nat:snatRules:delete", gw, authz.Param("snatRule", "snat_rule_id"))).Delete("/nat_gateways/{nat_gateway_id}/snat_rules/{snat_rule_id}", s.handle(s.handleDeleteSnatRule))

			r.With(reqctx.Op("CreateNatGatewayDnatRule"), authz.DeferAction("nat:dnatRules:create")).Post("/dnat_rules", s.handle(s.handleCreateDnatRule))
			r.With(reqctx.Op("BatchCreateNatGatewayDnatRules"), authz.DeferAction("nat:dnatRules:create")).Post("/dnat_rules/batch", s.handle(s.handleBatchCreateDnatRules))
			r.With(reqctx.Op("ListNatGatewayDnatRules"), act("nat:dnatRules:list")).Get("/dnat_rules", s.handle(s.handleListDnatRules))
			r.With(reqctx.Op("ShowNatGatewayDnatRule"), authz.DeferAction("nat:dnatRules:get")).Get("/dnat_rules/{dnat_rule_id}", s.handle(s.handleShowDnatRule))
			r.With(reqctx.Op("UpdateNatGatewayDnatRule"), authz.DeferAction("nat:dnatRules:update")).Put("/dnat_rules/{dnat_rule_id}", s.handle(s.handleUpdateDnatRule))
			r.With(reqctx.Op("DeleteNatGatewayDnatRule"), act("nat:dnatRules:delete", gw, authz.Param("dnatRule", "dnat_rule_id"))).Delete("/nat_gateways/{nat_gateway_id}/dnat_rules/{dnat_rule_id}", s.handle(s.handleDeleteDnatRule))
		})

		// §3.4 Public gateway tags (v2.0 prefix used by Terraform provider) and quotas.
		r.Route("/v2.0/{project_id}", func(r chi.Router) {
			s.mountPublicTagRoutes(r, act, gw)
			r.With(reqctx.Op("ListNatGatewayQuotas"), authz.Public()).Get("/nat_gateways/quotas", s.handle(s.handleListQuotas))
		})

		// §3.4 Public gateway tags (v3), §3.5–§3.9 Private NAT, §3.10 Private tags.
		r.Route("/v3/{project_id}", func(r chi.Router) {
			s.mountPublicTagRoutes(r, act, gw)

			r.Route("/private-nat", func(r chi.Router) {
				// §3.5 Private NAT gateways and specs.
				r.With(reqctx.Op("CreatePrivateNat"), authz.DeferAction("nat:privateNatGateways:create")).Post("/gateways", s.handle(s.handleCreatePrivateNat))
				r.With(reqctx.Op("ListPrivateNats"), act("nat:privateNatGateways:list")).Get("/gateways", s.handle(s.handleListPrivateNats))
				r.With(reqctx.Op("ShowPrivateNat"), act("nat:privateNatGateways:get", pgw)).Get("/gateways/{gateway_id}", s.handle(s.handleShowPrivateNat))
				r.With(reqctx.Op("UpdatePrivateNat"), act("nat:privateNatGateways:update", pgw)).Put("/gateways/{gateway_id}", s.handle(s.handleUpdatePrivateNat))
				r.With(reqctx.Op("DeletePrivateNat"), act("nat:privateNatGateways:delete", pgw)).Delete("/gateways/{gateway_id}", s.handle(s.handleDeletePrivateNat))
				r.With(reqctx.Op("ListSpecs"), authz.Public()).Get("/specs", s.handle(s.handleListSpecs))

				// §3.6 Transit subnets.
				r.With(reqctx.Op("CreateTransitSubnet"), authz.DeferAction("nat:transitSubnets:create")).Post("/transit-subnets", s.handle(s.handleCreateTransitSubnet))
				r.With(reqctx.Op("ListTransitSubnet"), act("nat:transitSubnets:list")).Get("/transit-subnets", s.handle(s.handleListTransitSubnets))
				r.With(reqctx.Op("ShowTransitSubnet"), act("nat:transitSubnets:get", tsn)).Get("/transit-subnets/{transit_subnet_id}", s.handle(s.handleShowTransitSubnet))
				r.With(reqctx.Op("UpdateTransitSubnet"), act("nat:transitSubnets:update", tsn)).Put("/transit-subnets/{transit_subnet_id}", s.handle(s.handleUpdateTransitSubnet))
				r.With(reqctx.Op("DeleteTransitSubnet"), act("nat:transitSubnets:delete", tsn)).Delete("/transit-subnets/{transit_subnet_id}", s.handle(s.handleDeleteTransitSubnet))

				// §3.7 Transit IPs.
				r.With(reqctx.Op("CreateTransitIp"), authz.DeferAction("nat:privateNatTransitIps:create")).Post("/transit-ips", s.handle(s.handleCreateTransitIP))
				r.With(reqctx.Op("ListTransitIps"), act("nat:privateNatTransitIps:list")).Get("/transit-ips", s.handle(s.handleListTransitIPs))
				r.With(reqctx.Op("ShowTransitIp"), act("nat:privateNatTransitIps:get", tip)).Get("/transit-ips/{transit_ip_id}", s.handle(s.handleShowTransitIP))
				r.With(reqctx.Op("DeleteTransitIp"), act("nat:privateNatTransitIps:delete", tip)).Delete("/transit-ips/{transit_ip_id}", s.handle(s.handleDeleteTransitIP))

				// §3.8 Private SNAT rules.
				r.With(reqctx.Op("CreatePrivateSnat"), authz.DeferAction("nat:privateNatSnatRules:create")).Post("/snat-rules", s.handle(s.handleCreatePrivateSnat))
				r.With(reqctx.Op("ListPrivateSnats"), act("nat:privateNatSnatRules:list")).Get("/snat-rules", s.handle(s.handleListPrivateSnats))
				r.With(reqctx.Op("ShowPrivateSnat"), authz.DeferAction("nat:privateNatSnatRules:get")).Get("/snat-rules/{snat_rule_id}", s.handle(s.handleShowPrivateSnat))
				r.With(reqctx.Op("UpdatePrivateSnat"), authz.DeferAction("nat:privateNatSnatRules:update")).Put("/snat-rules/{snat_rule_id}", s.handle(s.handleUpdatePrivateSnat))
				r.With(reqctx.Op("DeletePrivateSnat"), authz.DeferAction("nat:privateNatSnatRules:delete")).Delete("/snat-rules/{snat_rule_id}", s.handle(s.handleDeletePrivateSnat))

				// §3.9 Private DNAT rules.
				r.With(reqctx.Op("CreatePrivateDnat"), authz.DeferAction("nat:privateNatDnatRules:create")).Post("/dnat-rules", s.handle(s.handleCreatePrivateDnat))
				r.With(reqctx.Op("ListPrivateDnats"), act("nat:privateNatDnatRules:list")).Get("/dnat-rules", s.handle(s.handleListPrivateDnats))
				r.With(reqctx.Op("ShowPrivateDnat"), authz.DeferAction("nat:privateNatDnatRules:get")).Get("/dnat-rules/{dnat_rule_id}", s.handle(s.handleShowPrivateDnat))
				r.With(reqctx.Op("UpdatePrivateDnat"), authz.DeferAction("nat:privateNatDnatRules:update")).Put("/dnat-rules/{dnat_rule_id}", s.handle(s.handleUpdatePrivateDnat))
				r.With(reqctx.Op("DeletePrivateDnat"), authz.DeferAction("nat:privateNatDnatRules:delete")).Delete("/dnat-rules/{dnat_rule_id}", s.handle(s.handleDeletePrivateDnat))
			})

			// §3.10 Private gateway tags.
			r.With(reqctx.Op("ShowPrivateNatTags"), act("nat:privateNatGateways:listTags", pgwTag)).Get("/private-nat-gateways/{resource_id}/tags", s.handle(s.handleShowPrivateNatTags))
			r.With(reqctx.Op("CreatePrivateNatTag"), authz.DeferAction("nat:privateNatGateways:createTags")).Post("/private-nat-gateways/{resource_id}/tags", s.handle(s.handleCreatePrivateNatTag))
			r.With(reqctx.Op("DeletePrivateNatTag"), authz.DeferAction("nat:privateNatGateways:deleteTags")).Delete("/private-nat-gateways/{resource_id}/tags/{key}", s.handle(s.handleDeletePrivateNatTag))
			r.With(reqctx.Op("BatchCreateDeletePrivateNatTags"), authz.DeferActions("nat:privateNatGateways:createTags", "nat:privateNatGateways:deleteTags")).Post("/private-nat-gateways/{resource_id}/tags/action", s.handle(s.handleBatchPrivateNatTags))
			r.With(reqctx.Op("ListPrivateNatTags"), act("nat:privateNatGateways:listTags")).Get("/private-nat-gateways/tags", s.handle(s.handleListPrivateNatTags))
			r.With(reqctx.Op("ListPrivateNatsByTags"), act("nat:privateNatGateways:listTags")).Post("/private-nat-gateways/resource_instances/action", s.handle(s.handleListPrivateNatsByTags))

			// §3.10 Transit IP tags.
			r.With(reqctx.Op("ShowTransitIpTags"), act("nat:privateNatTransitIps:listTags", tipTag)).Get("/transit-ips/{resource_id}/tags", s.handle(s.handleShowTransitIPTags))
			r.With(reqctx.Op("CreateTransitIpTag"), authz.DeferAction("nat:privateNatTransitIps:createTags")).Post("/transit-ips/{resource_id}/tags", s.handle(s.handleCreateTransitIPTag))
			r.With(reqctx.Op("DeleteTransitIpTag"), authz.DeferAction("nat:privateNatTransitIps:deleteTags")).Delete("/transit-ips/{resource_id}/tags/{key}", s.handle(s.handleDeleteTransitIPTag))
			r.With(reqctx.Op("BatchCreateDeleteTransitIpTags"), authz.DeferActions("nat:privateNatTransitIps:createTags", "nat:privateNatTransitIps:deleteTags")).Post("/transit-ips/{resource_id}/tags/action", s.handle(s.handleBatchTransitIPTags))
			r.With(reqctx.Op("ListTransitIpTags"), act("nat:privateNatTransitIps:listTags")).Get("/transit-ips/tags", s.handle(s.handleListTransitIPTags))
			r.With(reqctx.Op("ListTransitIpsByTags"), act("nat:privateNatTransitIps:listTags")).Post("/transit-ips/resource_instances/action", s.handle(s.handleListTransitIPsByTags))

			// §3.10 Transit subnet tags.
			r.With(reqctx.Op("ShowTransitSubnetTags"), act("nat:transitSubnets:listTags", tsnTag)).Get("/transit-subnets/{resource_id}/tags", s.handle(s.handleShowTransitSubnetTags))
			r.With(reqctx.Op("CreateTransitSubnetTag"), authz.DeferAction("nat:transitSubnets:createTags")).Post("/transit-subnets/{resource_id}/tags", s.handle(s.handleCreateTransitSubnetTag))
			r.With(reqctx.Op("DeleteTransitSubnetTag"), authz.DeferAction("nat:transitSubnets:deleteTags")).Delete("/transit-subnets/{resource_id}/tags/{key}", s.handle(s.handleDeleteTransitSubnetTag))
			r.With(reqctx.Op("BatchCreateDeleteTransitSubnetTags"), authz.DeferActions("nat:transitSubnets:createTags", "nat:transitSubnets:deleteTags")).Post("/transit-subnets/{resource_id}/tags/action", s.handle(s.handleBatchTransitSubnetTags))
			r.With(reqctx.Op("ListTransitSubnetTags"), act("nat:transitSubnets:listTags")).Get("/transit-subnets/tags", s.handle(s.handleListTransitSubnetTags))
			r.With(reqctx.Op("ListTransitSubnetsByTags"), act("nat:transitSubnets:listTags")).Post("/transit-subnets/resource_instances/action", s.handle(s.handleListTransitSubnetsByTags))
		})
	})
}

func (s *Service) mountPublicTagRoutes(r chi.Router, act func(string, ...authz.ResourceFunc) func(http.Handler) http.Handler, gw authz.ResourceFunc) {
	r.With(reqctx.Op("ShowNatGatewayTag"), act("nat:natGateways:listTags", gw)).Get("/nat_gateways/{nat_gateway_id}/tags", s.handle(s.handleShowNatGatewayTag))
	r.With(reqctx.Op("CreateNatGatewayTag"), authz.DeferAction("nat:natGateways:createTags")).Post("/nat_gateways/{nat_gateway_id}/tags", s.handle(s.handleCreateNatGatewayTag))
	r.With(reqctx.Op("DeleteNatGatewayTag"), authz.DeferAction("nat:natGateways:deleteTags")).Delete("/nat_gateways/{nat_gateway_id}/tags/{key}", s.handle(s.handleDeleteNatGatewayTag))
	r.With(reqctx.Op("BatchCreateDeleteNatGatewayTag"), authz.DeferActions("nat:natGateways:createTags", "nat:natGateways:deleteTags")).Post("/nat_gateways/{nat_gateway_id}/tags/action", s.handle(s.handleBatchNatGatewayTag))
	r.With(reqctx.Op("ListNatGatewayTag"), act("nat:natGateways:listTags")).Get("/nat_gateways/tags", s.handle(s.handleListNatGatewayTag))
	r.With(reqctx.Op("ListNatGatewayByTag"), act("nat:natGateways:listTags")).Post("/nat_gateways/resource_instances/action", s.handle(s.handleListNatGatewayByTag))
}
