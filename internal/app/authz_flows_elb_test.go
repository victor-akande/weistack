package app

import "slices"

// elbTagSteps are tagSteps for ELB, whose 2.0 and 3 APIs differ.
func elbTagSteps(kind, id string) []authzStep {
	v2, v3 := "elb POST /v2.0/$p/"+kind+"/"+id+"/tags", "elb POST /v3/$p/"+kind+"/"+id+"/tags/action"
	return []authzStep{
		{req: v2, body: addTag},
		{req: "elb DELETE /v2.0/$p/" + kind + "/" + id + "/tags/k"},
		{req: v2 + "/action", body: addTags},
		{req: v2 + "/action", body: deleteTags},
		{req: v3, body: addTags},
		{req: v3, body: deleteTags},
	}
}

// elbFlows write load balancers and what belongs to them.
var elbFlows = []authzFlow{
	{name: "elb", steps: slices.Concat([]authzStep{
		{req: "vpc POST /v1/$p/vpcs", body: `{"vpc":{"name":"v","cidr":"10.0.0.0/16"}}`, save: "vpc=vpc.id"},
		{req: "vpc POST /v1/$p/subnets", body: `{"subnet":{"name":"s","cidr":"10.0.1.0/24","gateway_ip":"10.0.1.1","vpc_id":"$vpc"}}`, save: "subnet=subnet.neutron_subnet_id"},
		{req: "elb GET /v3/$p/elb/flavors?type=L4", save: "l4=flavors.0.id"},
		{req: "elb GET /v3/$p/elb/flavors?type=L7", save: "l7f=flavors.0.id"},
		{req: "elb POST /v3/$p/elb/loadbalancers", body: `{"loadbalancer":{"name":"lb","vip_subnet_cidr_id":"$subnet","l4_flavor_id":"$l4","l7_flavor_id":"$l7f","availability_zone_list":["ap-southeast-1a"]}}`, save: "lb=loadbalancer.id"},
		{req: "elb PUT /v3/$p/elb/loadbalancers/$lb", body: `{"loadbalancer":{"name":"renamed"}}`},
		{req: "elb POST /v3/$p/elb/loadbalancers/$lb/availability-zone/batch-add", body: `{"availability_zone_list":["ap-southeast-1b"]}`},
		{req: "elb POST /v3/$p/elb/loadbalancers/$lb/availability-zone/batch-remove", body: `{"availability_zone_list":["ap-southeast-1b"]}`},
	}, elbTagSteps("loadbalancers", "$lb"), []authzStep{
		{req: "elb POST /v3/$p/elb/listeners", body: `{"listener":{"loadbalancer_id":"$lb","name":"l","protocol":"HTTP","protocol_port":80}}`, save: "listener=listener.id"},
		{req: "elb PUT /v3/$p/elb/listeners/$listener", body: `{"listener":{"name":"renamed"}}`},
	}, elbTagSteps("listeners", "$listener"), []authzStep{
		{req: "elb POST /v3/$p/elb/pools", body: `{"pool":{"name":"p","protocol":"HTTP","lb_algorithm":"ROUND_ROBIN","loadbalancer_id":"$lb"}}`, save: "pool=pool.id"},
		{req: "elb PUT /v3/$p/elb/pools/$pool", body: `{"pool":{"name":"renamed"}}`},
		{req: "elb POST /v3/$p/elb/healthmonitors", body: `{"healthmonitor":{"pool_id":"$pool","type":"HTTP","delay":5,"timeout":3,"max_retries":3}}`, save: "hm=healthmonitor.id"},
		{req: "elb PUT /v3/$p/elb/healthmonitors/$hm", body: `{"healthmonitor":{"delay":6}}`},
		{req: "elb DELETE /v3/$p/elb/healthmonitors/$hm"},
		{req: "elb POST /v3/$p/elb/pools/$pool/members", body: `{"member":{"address":"10.0.1.20","protocol_port":80,"subnet_cidr_id":"$subnet"}}`, save: "member=member.id"},
		{req: "elb PUT /v3/$p/elb/pools/$pool/members/$member", body: `{"member":{"weight":2}}`},
		{req: "elb DELETE /v3/$p/elb/pools/$pool/members/$member"},
		{req: "elb POST /v3/$p/elb/l7policies", body: `{"l7policy":{"listener_id":"$listener","action":"REDIRECT_TO_POOL","redirect_pool_id":"$pool"}}`, save: "l7=l7policy.id"},
		{req: "elb PUT /v3/$p/elb/l7policies/$l7", body: `{"l7policy":{"name":"renamed"}}`},
		{req: "elb POST /v3/$p/elb/l7policies/$l7/rules", body: `{"rule":{"type":"PATH","compare_type":"EQUAL_TO","value":"/a"}}`, save: "rule=rule.id"},
		{req: "elb PUT /v3/$p/elb/l7policies/$l7/rules/$rule", body: `{"rule":{"value":"/b"}}`},
		{req: "elb DELETE /v3/$p/elb/l7policies/$l7/rules/$rule"},
		{req: "elb DELETE /v3/$p/elb/l7policies/$l7"},
		{req: "elb DELETE /v3/$p/elb/pools/$pool"},
		{req: "elb POST /v3/$p/elb/pools", body: `{"pool":{"name":"p","protocol":"HTTP","lb_algorithm":"ROUND_ROBIN","loadbalancer_id":"$lb"}}`, save: "pool=pool.id"},
		{req: "elb DELETE /v3/$p/elb/pools/$pool/delete-cascade"},
		{req: "elb DELETE /v3/$p/elb/listeners/$listener"},
		{req: "elb POST /v3/$p/elb/listeners", body: `{"listener":{"loadbalancer_id":"$lb","name":"l","protocol":"HTTP","protocol_port":80}}`, save: "listener=listener.id"},
		{req: "elb DELETE /v3/$p/elb/listeners/$listener/force"},
		{req: "elb DELETE /v3/$p/elb/loadbalancers/$lb"},
		{req: "elb POST /v3/$p/elb/loadbalancers", body: `{"loadbalancer":{"name":"lb","vip_subnet_cidr_id":"$subnet","l4_flavor_id":"$l4","l7_flavor_id":"$l7f","availability_zone_list":["ap-southeast-1a"]}}`, save: "lb=loadbalancer.id"},
		{req: "elb DELETE /v3/$p/elb/loadbalancers/$lb/force-elb"},
		{req: "elb POST /v3/$p/elb/ipgroups", body: `{"ipgroup":{"name":"i","ip_list":[{"ip":"10.0.0.1"}]}}`, save: "ipg=ipgroup.id"},
		{req: "elb PUT /v3/$p/elb/ipgroups/$ipg", body: `{"ipgroup":{"name":"renamed"}}`},
		{req: "elb DELETE /v3/$p/elb/ipgroups/$ipg"},
		{req: "elb POST /v3/$p/elb/security-policies", body: `{"security_policy":{"name":"sp","protocols":["TLSv1.2"],"ciphers":["ECDHE-RSA-AES256-GCM-SHA384"]}}`, save: "sp=security_policy.id"},
		{req: "elb PUT /v3/$p/elb/security-policies/$sp", body: `{"security_policy":{"name":"renamed"}}`},
		{req: "elb DELETE /v3/$p/elb/security-policies/$sp"},
		{req: "elb POST /v3/$p/elb/certificates", body: `{"certificate":{"name":"c","certificate":"$cert","private_key":"$certkey"}}`, save: "c=certificate.id"},
		{req: "elb PUT /v3/$p/elb/certificates/$c", body: `{"certificate":{"name":"renamed"}}`},
		{req: "elb DELETE /v3/$p/elb/certificates/$c"},
	})},
}
