package app

import "slices"

// elbTagSteps are tagSteps for ELB, whose 2.0 and 3 APIs differ.
func elbTagSteps(kind, id, res string) []authzStep {
	v2, v3 := "/v2.0/$p/"+kind+"s/"+id+"/tags", "/v3/$p/"+kind+"s/"+id+"/tags"
	add, remove, list := "elb:"+kind+"Tags:create @ "+res, "elb:"+kind+"Tags:delete @ "+res, "elb:"+kind+"Tags:get @ "+res
	return []authzStep{
		{req: "elb POST " + v2, body: addTag, perm: add},
		{req: "elb GET " + v2, perm: list},
		{req: "elb GET " + v3, perm: list},
		{req: "elb DELETE " + v2 + "/k", perm: remove},
		// One action guards both halves of a batch.
		{req: "elb POST " + v2 + "/action", body: addTags, perm: add},
		{req: "elb POST " + v2 + "/action", body: deleteTags, perm: add},
		{req: "elb POST " + v3 + "/action", body: addTags, perm: add},
		{req: "elb POST " + v3 + "/action", body: deleteTags, perm: add},
	}
}

var (
	elbCreate      = authzStep{req: "elb POST /v3/$p/elb/loadbalancers", body: `{"loadbalancer":{"name":"lb-$n","vip_subnet_cidr_id":"$neutron","l4_flavor_id":"$l4","l7_flavor_id":"$l7f","availability_zone_list":["ap-southeast-1a"]}}`, save: "lb=loadbalancer.id", perm: "elb:loadbalancers:create @ elb:loadbalancer:*"}
	listenerCreate = authzStep{req: "elb POST /v3/$p/elb/listeners", body: `{"listener":{"loadbalancer_id":"$lb","name":"l-$n","protocol":"HTTP","protocol_port":80}}`, save: "listener=listener.id", perm: "elb:listeners:create @ elb:loadbalancer:$lb elb:listener:*"}
	poolCreate     = authzStep{req: "elb POST /v3/$p/elb/pools", body: `{"pool":{"name":"p-$n","protocol":"HTTP","lb_algorithm":"ROUND_ROBIN","loadbalancer_id":"$lb"}}`, save: "pool=pool.id", perm: "elb:pools:create @ elb:loadbalancer:$lb elb:pool:*"}
)

// elbFlows use load balancers and what belongs to them.
var elbFlows = []authzFlow{
	{name: "elb", steps: slices.Concat(networkSteps, []authzStep{
		{req: "elb GET /v3/$p/elb/flavors?type=L4", save: "l4=flavors.0.id", perm: "elb:flavors:list @ elb:flavor:*"},
		{req: "elb GET /v3/$p/elb/flavors?type=L7", save: "l7f=flavors.0.id", perm: "elb:flavors:list @ elb:flavor:*"},
		{req: "elb GET /v3/$p/elb/flavors", save: "flavor=flavors.$index.id", perm: "elb:flavors:list @ elb:flavor:*"},
		{req: "elb GET /v3/$p/elb/flavors/$flavor", perm: "elb:flavors:show @ elb:flavor:$flavor"},
		elbCreate,
		{req: "elb GET /v3/$p/elb/loadbalancers/$lb", perm: "elb:loadbalancers:show @ elb:loadbalancer:$lb"},
		{req: "elb GET /v3/$p/elb/loadbalancers/$lb/statuses", perm: "elb:loadbalancers:show @ elb:loadbalancer:$lb"},
		{req: "elb PUT /v3/$p/elb/loadbalancers/$lb", body: `{"loadbalancer":{"name":"renamed-$n"}}`, perm: "elb:loadbalancers:update @ elb:loadbalancer:$lb"},
		{req: "elb POST /v3/$p/elb/loadbalancers/$lb/availability-zone/batch-add", body: `{"availability_zone_list":["ap-southeast-1b"]}`, perm: "elb:loadbalancers:update @ elb:loadbalancer:$lb"},
		{req: "elb POST /v3/$p/elb/loadbalancers/$lb/availability-zone/batch-remove", body: `{"availability_zone_list":["ap-southeast-1b"]}`, perm: "elb:loadbalancers:update @ elb:loadbalancer:$lb"},
	}, elbTagSteps("loadbalancer", "$lb", "elb:loadbalancer:$lb"), []authzStep{
		listenerCreate,
		{req: "elb GET /v3/$p/elb/listeners/$listener", perm: "elb:listeners:show @ elb:listener:$listener"},
		{req: "elb PUT /v3/$p/elb/listeners/$listener", body: `{"listener":{"name":"renamed-$n"}}`, perm: "elb:listeners:update @ elb:listener:$listener"},
	}, elbTagSteps("listener", "$listener", "elb:listener:$listener"), []authzStep{
		poolCreate,
		{req: "elb GET /v3/$p/elb/pools/$pool", perm: "elb:pools:show @ elb:pool:$pool"},
		{req: "elb PUT /v3/$p/elb/pools/$pool", body: `{"pool":{"name":"renamed-$n"}}`, perm: "elb:pools:update @ elb:pool:$pool"},
		{req: "elb POST /v3/$p/elb/healthmonitors", body: `{"healthmonitor":{"pool_id":"$pool","type":"HTTP","delay":5,"timeout":3,"max_retries":3}}`, save: "hm=healthmonitor.id", perm: "elb:healthmonitors:create @ elb:pool:$pool elb:healthmonitor:*"},
		{req: "elb GET /v3/$p/elb/healthmonitors/$hm", perm: "elb:healthmonitors:show @ elb:healthmonitor:$hm"},
		{req: "elb PUT /v3/$p/elb/healthmonitors/$hm", body: `{"healthmonitor":{"delay":6}}`, perm: "elb:healthmonitors:update @ elb:healthmonitor:$hm"},
		{req: "elb DELETE /v3/$p/elb/healthmonitors/$hm", perm: "elb:healthmonitors:delete @ elb:healthmonitor:$hm"},
		{req: "elb POST /v3/$p/elb/pools/$pool/members", body: `{"member":{"address":"192.168.0.20","protocol_port":80,"subnet_cidr_id":"$neutron"}}`, save: "member=member.id", perm: "elb:members:create @ elb:pool:$pool elb:member:$pool/*"},
		{req: "elb GET /v3/$p/elb/pools/$pool/members", perm: "elb:members:list @ elb:member:$pool/*"},
		{req: "elb GET /v3/$p/elb/pools/$pool/members/$member", perm: "elb:members:show @ elb:member:$pool/$member"},
		{req: "elb PUT /v3/$p/elb/pools/$pool/members/$member", body: `{"member":{"weight":2}}`, perm: "elb:members:update @ elb:member:$pool/$member"},
		{req: "elb DELETE /v3/$p/elb/pools/$pool/members/$member", perm: "elb:members:delete @ elb:member:$pool/$member"},
		{req: "elb POST /v3/$p/elb/l7policies", body: `{"l7policy":{"listener_id":"$listener","action":"REDIRECT_TO_POOL","redirect_pool_id":"$pool"}}`, save: "l7=l7policy.id", perm: "elb:l7policies:create @ elb:listener:$listener elb:l7policy:*"},
		{req: "elb GET /v3/$p/elb/l7policies/$l7", perm: "elb:l7policies:show @ elb:l7policy:$l7"},
		{req: "elb PUT /v3/$p/elb/l7policies/$l7", body: `{"l7policy":{"name":"renamed-$n"}}`, perm: "elb:l7policies:update @ elb:listener:$listener elb:l7policy:$l7"},
		{req: "elb POST /v3/$p/elb/l7policies/$l7/rules", body: `{"rule":{"type":"PATH","compare_type":"EQUAL_TO","value":"/a"}}`, save: "rule=rule.id", perm: "elb:l7rules:create @ elb:l7policy:$l7 elb:l7rule:$l7/*"},
		{req: "elb GET /v3/$p/elb/l7policies/$l7/rules", perm: "elb:l7rules:list @ elb:l7policy:$l7 elb:l7rule:$l7/*"},
		{req: "elb GET /v3/$p/elb/l7policies/$l7/rules/$rule", perm: "elb:l7rules:show @ elb:l7rule:$l7/$rule"},
		{req: "elb PUT /v3/$p/elb/l7policies/$l7/rules/$rule", body: `{"rule":{"value":"/b"}}`, perm: "elb:l7rules:update @ elb:l7rule:$l7/$rule"},
		{req: "elb DELETE /v3/$p/elb/l7policies/$l7/rules/$rule", perm: "elb:l7rules:delete @ elb:l7rule:$l7/$rule"},
		{req: "elb DELETE /v3/$p/elb/l7policies/$l7", perm: "elb:l7policies:delete @ elb:l7policy:$l7"},
		{req: "elb DELETE /v3/$p/elb/pools/$pool", perm: "elb:pools:delete @ elb:pool:$pool"},
		poolCreate,
		{req: "elb DELETE /v3/$p/elb/pools/$pool/delete-cascade", perm: "elb:pools:delete @ elb:pool:$pool"},
		{req: "elb DELETE /v3/$p/elb/listeners/$listener", perm: "elb:listeners:delete @ elb:listener:$listener"},
		listenerCreate,
		{req: "elb DELETE /v3/$p/elb/listeners/$listener/force", perm: "elb:listeners:delete @ elb:listener:$listener"},
		{req: "elb DELETE /v3/$p/elb/loadbalancers/$lb", perm: "elb:loadbalancers:delete @ elb:loadbalancer:$lb"},
		elbCreate,
		{req: "elb DELETE /v3/$p/elb/loadbalancers/$lb/force-elb", perm: "elb:loadbalancers:delete @ elb:loadbalancer:$lb"},
		{req: "elb POST /v3/$p/elb/ipgroups", body: `{"ipgroup":{"name":"i-$n","ip_list":[{"ip":"10.0.0.1"}]}}`, save: "ipg=ipgroup.id", perm: "elb:ipgroups:create @ elb:ipgroup:*"},
		{req: "elb GET /v3/$p/elb/ipgroups/$ipg", perm: "elb:ipgroups:show @ elb:ipgroup:$ipg"},
		{req: "elb PUT /v3/$p/elb/ipgroups/$ipg", body: `{"ipgroup":{"name":"renamed-$n"}}`, perm: "elb:ipgroups:update @ elb:ipgroup:$ipg"},
		{req: "elb DELETE /v3/$p/elb/ipgroups/$ipg", perm: "elb:ipgroups:delete @ elb:ipgroup:$ipg"},
		{req: "elb POST /v3/$p/elb/security-policies", body: `{"security_policy":{"name":"sp-$n","protocols":["TLSv1.2"],"ciphers":["ECDHE-RSA-AES256-GCM-SHA384"]}}`, save: "sp=security_policy.id", perm: "elb:security-policies:create @ elb:securityPolicy:*"},
		{req: "elb GET /v3/$p/elb/security-policies/$sp", perm: "elb:security-policies:show @ elb:securityPolicy:$sp"},
		{req: "elb PUT /v3/$p/elb/security-policies/$sp", body: `{"security_policy":{"name":"renamed-$n"}}`, perm: "elb:security-policies:update @ elb:securityPolicy:$sp"},
		{req: "elb DELETE /v3/$p/elb/security-policies/$sp", perm: "elb:security-policies:delete @ elb:securityPolicy:$sp"},
		{req: "elb POST /v3/$p/elb/certificates", body: `{"certificate":{"name":"c-$n","certificate":"$cert","private_key":"$certkey"}}`, save: "c=certificate.id", perm: "elb:certificates:create @ elb:certificate:*"},
		{req: "elb GET /v3/$p/elb/certificates/$c", perm: "elb:certificates:show @ elb:certificate:$c"},
		{req: "elb PUT /v3/$p/elb/certificates/$c", body: `{"certificate":{"name":"renamed-$n"}}`, perm: "elb:certificates:update @ elb:certificate:$c"},
		{req: "elb DELETE /v3/$p/elb/certificates/$c", perm: "elb:certificates:delete @ elb:certificate:$c"},
	})},
}
