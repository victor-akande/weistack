package elb

import (
	"cmp"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/reqbody"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// Routes implements server.Service.
func (s *Service) Routes(r chi.Router) {
	act := actOn
	lb := authz.Param("loadbalancer", "loadbalancer_id")
	lsn := authz.Param("listener", "listener_id")
	pl := authz.Param("pool", "pool_id")
	mem := child("member", "pool_id", "member_id")
	hm := authz.Param("healthmonitor", "healthmonitor_id")
	cert := authz.Param("certificate", "certificate_id")
	pol := authz.Param("l7policy", "l7policy_id")
	rule := child("l7rule", "l7policy_id", "l7rule_id")
	ipg := authz.Param("ipgroup", "ipgroup_id")
	sp := authz.Param("securityPolicy", "security_policy_id")
	flv := authz.Param("flavor", "flavor_id")

	r.Group(func(r chi.Router) {
		r.Use(authz.Service(authz.ServiceOptions{
			Name:  "elb",
			Style: apierr.StyleFlatRequestID,
		}))
		r.Use(reqbody.Use(requestBodies))

		r.Route("/v3/{project_id}/elb", func(r chi.Router) {
			// §3.1 Load balancers.
			r.With(reqctx.Op("CreateLoadBalancer"), authz.DeferAction("elb:loadbalancers:create")).Post("/loadbalancers", s.handle(s.handleCreateLoadBalancer))
			r.With(reqctx.Op("ListLoadBalancers"), act("elb:loadbalancers:list")).Get("/loadbalancers", s.handle(s.handleListLoadBalancers))
			r.With(reqctx.Op("ShowLoadBalancer"), act("elb:loadbalancers:show", lb)).Get("/loadbalancers/{loadbalancer_id}", s.handle(s.handleShowLoadBalancer))
			r.With(reqctx.Op("UpdateLoadBalancer"), act("elb:loadbalancers:update", lb)).Put("/loadbalancers/{loadbalancer_id}", s.handle(s.handleUpdateLoadBalancer))
			r.With(reqctx.Op("DeleteLoadBalancer"), act("elb:loadbalancers:delete", lb)).Delete("/loadbalancers/{loadbalancer_id}", s.handle(s.handleDeleteLoadBalancer))
			r.With(reqctx.Op("DeleteLoadBalancerForce"), act("elb:loadbalancers:delete", lb)).Delete("/loadbalancers/{loadbalancer_id}/force-elb", s.handle(s.handleDeleteLoadBalancerForce))
			r.With(reqctx.Op("ShowLoadBalancerStatus"), act("elb:loadbalancers:show", lb)).Get("/loadbalancers/{loadbalancer_id}/statuses", s.handle(s.handleShowLoadBalancerStatus))
			r.With(reqctx.Op("BatchAddAvailableZones"), act("elb:loadbalancers:update", lb)).Post("/loadbalancers/{loadbalancer_id}/availability-zone/batch-add", s.handle(s.handleBatchAddAvailableZones))
			r.With(reqctx.Op("BatchRemoveAvailableZones"), act("elb:loadbalancers:update", lb)).Post("/loadbalancers/{loadbalancer_id}/availability-zone/batch-remove", s.handle(s.handleBatchRemoveAvailableZones))

			// §3.2 Listeners.
			r.With(reqctx.Op("CreateListener"), authz.DeferAction("elb:listeners:create")).Post("/listeners", s.handle(s.handleCreateListener))
			r.With(reqctx.Op("ListListeners"), act("elb:listeners:list")).Get("/listeners", s.handle(s.handleListListeners))
			r.With(reqctx.Op("ShowListener"), act("elb:listeners:show", lsn)).Get("/listeners/{listener_id}", s.handle(s.handleShowListener))
			r.With(reqctx.Op("UpdateListener"), act("elb:listeners:update", lsn)).Put("/listeners/{listener_id}", s.handle(s.handleUpdateListener))
			r.With(reqctx.Op("DeleteListener"), act("elb:listeners:delete", lsn)).Delete("/listeners/{listener_id}", s.handle(s.handleDeleteListener))
			r.With(reqctx.Op("DeleteListenerForce"), act("elb:listeners:delete", lsn)).Delete("/listeners/{listener_id}/force", s.handle(s.handleDeleteListenerForce))

			// §3.3 Pools.
			r.With(reqctx.Op("CreatePool"), authz.DeferAction("elb:pools:create")).Post("/pools", s.handle(s.handleCreatePool))
			r.With(reqctx.Op("ListPools"), act("elb:pools:list")).Get("/pools", s.handle(s.handleListPools))
			r.With(reqctx.Op("ShowPool"), act("elb:pools:show", pl)).Get("/pools/{pool_id}", s.handle(s.handleShowPool))
			r.With(reqctx.Op("UpdatePool"), act("elb:pools:update", pl)).Put("/pools/{pool_id}", s.handle(s.handleUpdatePool))
			r.With(reqctx.Op("DeletePool"), act("elb:pools:delete", pl)).Delete("/pools/{pool_id}", s.handle(s.handleDeletePool))
			r.With(reqctx.Op("DeletePoolCascade"), act("elb:pools:delete", pl)).Delete("/pools/{pool_id}/delete-cascade", s.handle(s.handleDeletePoolCascade))

			// §3.4 Members.
			r.With(reqctx.Op("CreateMember"), authz.Action("elb:members:create", pl, mem)).Post("/pools/{pool_id}/members", s.handle(s.handleCreateMember))
			r.With(reqctx.Op("ListMembers"), inPath("pool_id"), act("elb:members:list", mem)).Get("/pools/{pool_id}/members", s.handle(s.handleListMembers))
			r.With(reqctx.Op("ShowMember"), act("elb:members:show", mem)).Get("/pools/{pool_id}/members/{member_id}", s.handle(s.handleShowMember))
			r.With(reqctx.Op("UpdateMember"), act("elb:members:update", mem)).Put("/pools/{pool_id}/members/{member_id}", s.handle(s.handleUpdateMember))
			r.With(reqctx.Op("DeleteMember"), act("elb:members:delete", mem)).Delete("/pools/{pool_id}/members/{member_id}", s.handle(s.handleDeleteMember))
			r.With(reqctx.Op("ListAllMembers"), act("elb:members:list")).Get("/members", s.handle(s.handleListAllMembers))

			// §3.6 Health monitors.
			r.With(reqctx.Op("CreateHealthMonitor"), authz.DeferAction("elb:healthmonitors:create")).Post("/healthmonitors", s.handle(s.handleCreateHealthMonitor))
			r.With(reqctx.Op("ListHealthMonitors"), act("elb:healthmonitors:list")).Get("/healthmonitors", s.handle(s.handleListHealthMonitors))
			r.With(reqctx.Op("ShowHealthMonitor"), act("elb:healthmonitors:show", hm)).Get("/healthmonitors/{healthmonitor_id}", s.handle(s.handleShowHealthMonitor))
			r.With(reqctx.Op("UpdateHealthMonitor"), act("elb:healthmonitors:update", hm)).Put("/healthmonitors/{healthmonitor_id}", s.handle(s.handleUpdateHealthMonitor))
			r.With(reqctx.Op("DeleteHealthMonitor"), act("elb:healthmonitors:delete", hm)).Delete("/healthmonitors/{healthmonitor_id}", s.handle(s.handleDeleteHealthMonitor))

			// §3.7 Certificates.
			r.With(reqctx.Op("CreateCertificate"), act("elb:certificates:create")).Post("/certificates", s.handle(s.handleCreateCertificate))
			r.With(reqctx.Op("ListCertificates"), act("elb:certificates:list")).Get("/certificates", s.handle(s.handleListCertificates))
			r.With(reqctx.Op("ShowCertificate"), act("elb:certificates:show", cert)).Get("/certificates/{certificate_id}", s.handle(s.handleShowCertificate))
			r.With(reqctx.Op("UpdateCertificate"), act("elb:certificates:update", cert)).Put("/certificates/{certificate_id}", s.handle(s.handleUpdateCertificate))
			r.With(reqctx.Op("DeleteCertificate"), act("elb:certificates:delete", cert)).Delete("/certificates/{certificate_id}", s.handle(s.handleDeleteCertificate))

			// §3.8 L7 policies and rules (/l7policies/rules before /l7policies/{l7policy_id}).
			r.With(reqctx.Op("CreateL7Policy"), authz.DeferAction("elb:l7policies:create")).Post("/l7policies", s.handle(s.handleCreateL7Policy))
			r.With(reqctx.Op("ListL7Policies"), act("elb:l7policies:list")).Get("/l7policies", s.handle(s.handleListL7Policies))
			r.With(reqctx.Op("ListAllL7Rules"), act("elb:l7rules:list", authz.Fixed("l7policy", "*"), authz.Fixed("l7rule", "*"))).Get("/l7policies/rules", s.handle(s.handleListAllL7Rules))
			r.With(reqctx.Op("ShowL7Policy"), act("elb:l7policies:show", pol)).Get("/l7policies/{l7policy_id}", s.handle(s.handleShowL7Policy))
			r.With(reqctx.Op("UpdateL7Policy"), inPath("l7policy_id"), authz.DeferAction("elb:l7policies:update")).Put("/l7policies/{l7policy_id}", s.handle(s.handleUpdateL7Policy))
			r.With(reqctx.Op("DeleteL7Policy"), act("elb:l7policies:delete", pol)).Delete("/l7policies/{l7policy_id}", s.handle(s.handleDeleteL7Policy))
			r.With(reqctx.Op("CreateL7Rule"), authz.Action("elb:l7rules:create", pol, rule)).Post("/l7policies/{l7policy_id}/rules", s.handle(s.handleCreateL7Rule))
			r.With(reqctx.Op("ListL7Rules"), act("elb:l7rules:list", pol, rule)).Get("/l7policies/{l7policy_id}/rules", s.handle(s.handleListL7Rules))
			r.With(reqctx.Op("ShowL7Rule"), act("elb:l7rules:show", rule)).Get("/l7policies/{l7policy_id}/rules/{l7rule_id}", s.handle(s.handleShowL7Rule))
			r.With(reqctx.Op("UpdateL7Rule"), act("elb:l7rules:update", rule)).Put("/l7policies/{l7policy_id}/rules/{l7rule_id}", s.handle(s.handleUpdateL7Rule))
			r.With(reqctx.Op("DeleteL7Rule"), act("elb:l7rules:delete", rule)).Delete("/l7policies/{l7policy_id}/rules/{l7rule_id}", s.handle(s.handleDeleteL7Rule))

			// §3.9 IP groups and security policies.
			r.With(reqctx.Op("CreateIpGroup"), act("elb:ipgroups:create")).Post("/ipgroups", s.handle(s.handleCreateIPGroup))
			r.With(reqctx.Op("ListIpGroups"), act("elb:ipgroups:list")).Get("/ipgroups", s.handle(s.handleListIPGroups))
			r.With(reqctx.Op("ShowIpGroup"), act("elb:ipgroups:show", ipg)).Get("/ipgroups/{ipgroup_id}", s.handle(s.handleShowIPGroup))
			r.With(reqctx.Op("UpdateIpGroup"), act("elb:ipgroups:update", ipg)).Put("/ipgroups/{ipgroup_id}", s.handle(s.handleUpdateIPGroup))
			r.With(reqctx.Op("DeleteIpGroup"), act("elb:ipgroups:delete", ipg)).Delete("/ipgroups/{ipgroup_id}", s.handle(s.handleDeleteIPGroup))
			r.With(reqctx.Op("CreateSecurityPolicy"), act("elb:security-policies:create")).Post("/security-policies", s.handle(s.handleCreateSecurityPolicy))
			r.With(reqctx.Op("ListSecurityPolicies"), act("elb:security-policies:list")).Get("/security-policies", s.handle(s.handleListSecurityPolicies))
			r.With(reqctx.Op("ShowSecurityPolicy"), act("elb:security-policies:show", sp)).Get("/security-policies/{security_policy_id}", s.handle(s.handleShowSecurityPolicy))
			r.With(reqctx.Op("UpdateSecurityPolicy"), act("elb:security-policies:update", sp)).Put("/security-policies/{security_policy_id}", s.handle(s.handleUpdateSecurityPolicy))
			r.With(reqctx.Op("DeleteSecurityPolicy"), act("elb:security-policies:delete", sp)).Delete("/security-policies/{security_policy_id}", s.handle(s.handleDeleteSecurityPolicy))
			r.With(reqctx.Op("ListSystemSecurityPolicies"), act("elb:security-policies:list")).Get("/system-security-policies", s.handle(s.handleListSystemSecurityPolicies))

			// §3.10 Flavors and availability zones.
			r.With(reqctx.Op("ListFlavors"), act("elb:flavors:list")).Get("/flavors", s.handle(s.handleListFlavors))
			r.With(reqctx.Op("ShowFlavor"), act("elb:flavors:show", flv)).Get("/flavors/{flavor_id}", s.handle(s.handleShowFlavor))
			r.With(reqctx.Op("ListAvailabilityZones"), act("elb:availability-zones:list")).Get("/availability-zones", s.handle(s.handleListAvailabilityZones))

			// Quotas.
			r.With(reqctx.Op("ShowQuota"), act("elb:quotas:show")).Get("/quotas", s.handle(s.handleShowQuota))
			r.With(reqctx.Op("ListQuotaDetails"), act("elb:quotas:list")).Get("/quotas/details", s.handle(s.handleListQuotaDetails))
		})

		// §3.11 Tags under /v2.0/{project_id} (used by the Terraform provider).
		r.Route("/v2.0/{project_id}", func(r chi.Router) {
			r.With(reqctx.Op("ShowLoadbalancerTags"), act("elb:loadbalancerTags:get", lb)).Get("/loadbalancers/{loadbalancer_id}/tags", s.handle(s.handleShowLoadBalancerTags))
			r.With(reqctx.Op("ChangeLoadbalancerTags"), act("elb:loadbalancerTags:create", lb)).Post("/loadbalancers/{loadbalancer_id}/tags/action", s.handle(s.handleChangeLoadBalancerTags))
			r.With(reqctx.Op("ListLoadbalancerTags"), act("elb:loadbalancerTags:get")).Get("/loadbalancers/tags", s.handle(s.handleListLoadBalancerTags))
			r.With(reqctx.Op("CreateLoadbalancerTag"), act("elb:loadbalancerTags:create", lb)).Post("/loadbalancers/{loadbalancer_id}/tags", s.handle(s.handleCreateLoadBalancerTag))
			r.With(reqctx.Op("DeleteLoadbalancerTag"), act("elb:loadbalancerTags:delete", lb)).Delete("/loadbalancers/{loadbalancer_id}/tags/{key}", s.handle(s.handleDeleteLoadBalancerTag))
			r.With(reqctx.Op("ListLoadbalancersByTags"), act("elb:loadbalancerTags:get")).Post("/loadbalancers/resource_instances/action", s.handle(s.handleListLoadBalancersByTags))

			r.With(reqctx.Op("ShowListenerTags"), act("elb:listenerTags:get", lsn)).Get("/listeners/{listener_id}/tags", s.handle(s.handleShowListenerTags))
			r.With(reqctx.Op("ChangeListenerTags"), act("elb:listenerTags:create", lsn)).Post("/listeners/{listener_id}/tags/action", s.handle(s.handleChangeListenerTags))
			r.With(reqctx.Op("ListListenerTags"), act("elb:listenerTags:get")).Get("/listeners/tags", s.handle(s.handleListListenerTags))
			r.With(reqctx.Op("CreateListenerTag"), act("elb:listenerTags:create", lsn)).Post("/listeners/{listener_id}/tags", s.handle(s.handleCreateListenerTag))
			r.With(reqctx.Op("DeleteListenerTag"), act("elb:listenerTags:delete", lsn)).Delete("/listeners/{listener_id}/tags/{key}", s.handle(s.handleDeleteListenerTag))
			r.With(reqctx.Op("ListListenersByTags"), act("elb:listenerTags:get")).Post("/listeners/resource_instances/action", s.handle(s.handleListListenersByTags))
		})

		// §3.11 Tags under /v3/{project_id}.
		r.Route("/v3/{project_id}", func(r chi.Router) {
			r.With(reqctx.Op("ShowLoadbalancerTags"), act("elb:loadbalancerTags:get", lb)).Get("/loadbalancers/{loadbalancer_id}/tags", s.handle(s.handleShowLoadBalancerTags))
			r.With(reqctx.Op("ChangeLoadbalancerTags"), act("elb:loadbalancerTags:create", lb)).Post("/loadbalancers/{loadbalancer_id}/tags/action", s.handle(s.handleChangeLoadBalancerTags))
			r.With(reqctx.Op("ListLoadbalancerTags"), act("elb:loadbalancerTags:get")).Get("/loadbalancers/tags", s.handle(s.handleListLoadBalancerTags))

			r.With(reqctx.Op("ShowListenerTags"), act("elb:listenerTags:get", lsn)).Get("/listeners/{listener_id}/tags", s.handle(s.handleShowListenerTags))
			r.With(reqctx.Op("ChangeListenerTags"), act("elb:listenerTags:create", lsn)).Post("/listeners/{listener_id}/tags/action", s.handle(s.handleChangeListenerTags))
			r.With(reqctx.Op("ListListenerTags"), act("elb:listenerTags:get")).Get("/listeners/tags", s.handle(s.handleListListenerTags))
		})
	})
}

// child is a resource whose URN names its parent too, as Huawei documents
// for a pool's member (member:<pool-id>/<member-id>) and a forwarding
// policy's rule (l7rule:<l7policy-id>/<l7rule-id>). Without an ID in the
// path, it is every one of the parent's.
func child(typ, parent, id string) authz.ResourceFunc {
	return func(r *http.Request) (authz.Resource, bool) {
		return authz.Resource{Type: typ, Path: chi.URLParam(r, parent) + "/" + cmp.Or(chi.URLParam(r, id), "*")}, true
	}
}

// actOn is authz.Action that first records, on the request's audit event,
// the resource its first resource function names (the ID in the path),
// so a denied request names the resource it was refused on too.
func actOn(name string, resources ...authz.ResourceFunc) func(http.Handler) http.Handler {
	check := authz.Action(name, resources...)
	return func(next http.Handler) http.Handler {
		checked := check(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(resources) > 0 {
				if res, ok := resources[0](r); ok && !strings.HasSuffix(res.Path, "*") {
					reqctx.From(r.Context()).SetResource(res.Path[strings.LastIndex(res.Path, "/")+1:], "")
				}
			}
			checked.ServeHTTP(w, r)
		})
	}
}

// inPath records the path parameter param as the request's resource, for
// routes that name it without authorizing on it (a pool's members).
func inPath(param string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			reqctx.From(r.Context()).SetResource(chi.URLParam(r, param), "")
			next.ServeHTTP(w, r)
		})
	}
}
