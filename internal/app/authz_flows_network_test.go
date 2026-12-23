package app

import "slices"

// networkFlows write VPC, EIP and NAT resources.
var networkFlows = []authzFlow{
	{name: "vpc", steps: slices.Concat([]authzStep{
		{req: "vpc POST /v1/$p/vpcs", body: `{"vpc":{"name":"v","cidr":"192.168.0.0/16"}}`, save: "vpc=vpc.id"},
		{req: "vpc PUT /v1/$p/vpcs/$vpc", body: `{"vpc":{"name":"renamed"}}`},
	}, tagSteps("vpc", "/v2.0/$p/vpcs/$vpc", "vpc:vpcs:createTags", "vpc:vpcs:deleteTags"), []authzStep{
		{req: "vpc POST /v1/$p/subnets", body: `{"subnet":{"name":"s","cidr":"192.168.0.0/24","gateway_ip":"192.168.0.1","vpc_id":"$vpc"}}`, save: "subnet=subnet.id"},
		{req: "vpc PUT /v1/$p/vpcs/$vpc/subnets/$subnet", body: `{"subnet":{"name":"renamed"}}`},
	}, tagSteps("vpc", "/v2.0/$p/subnets/$subnet", "vpc:subnets:createTags", "vpc:subnets:deleteTags"), []authzStep{
		{req: "vpc DELETE /v1/$p/vpcs/$vpc/subnets/$subnet"},
		{req: "vpc POST /v1/$p/security-groups", body: `{"security_group":{"name":"g"}}`, save: "group=security_group.id"},
	}, tagSteps("vpc", "/v2.0/$p/security-groups/$group", "vpc:securityGroups:createTags", "vpc:securityGroups:deleteTags"), []authzStep{
		{req: "vpc POST /v1/$p/security-group-rules", body: `{"security_group_rule":{"security_group_id":"$group","direction":"ingress","protocol":"tcp","port_range_min":80,"port_range_max":80,"remote_ip_prefix":"10.0.0.0/8"}}`, save: "rule=security_group_rule.id"},
		{req: "vpc DELETE /v1/$p/security-group-rules/$rule"},
		{req: "vpc DELETE /v1/$p/security-groups/$group"},
		{req: "vpc POST /v3/$p/vpc/security-groups", body: `{"security_group":{"name":"g3"}}`, save: "group=security_group.id"},
		{req: "vpc PUT /v3/$p/vpc/security-groups/$group", body: `{"security_group":{"name":"renamed"}}`},
		{req: "vpc POST /v3/$p/vpc/security-group-rules", body: `{"security_group_rule":{"security_group_id":"$group","direction":"ingress","protocol":"tcp","multiport":"443","remote_ip_prefix":"10.0.0.0/8"}}`, save: "rule=security_group_rule.id"},
		{req: "vpc DELETE /v3/$p/vpc/security-group-rules/$rule"},
		{req: "vpc DELETE /v3/$p/vpc/security-groups/$group"},
		{req: "vpc DELETE /v1/$p/vpcs/$vpc"},
	})},
	{name: "eip", steps: slices.Concat([]authzStep{
		{req: "vpc POST /v1/$p/publicips", body: `{"publicip":{"type":"5_bgp"},"bandwidth":{"name":"b","size":5,"share_type":"PER"}}`, save: "eip=publicip.id"},
		{req: "vpc PUT /v1/$p/publicips/$eip", body: `{"publicip":{"alias":"a"}}`},
		{req: "vpc PUT /v3/$p/eip/publicips/$eip", body: `{"publicip":{"alias":"b"}}`},
		{req: "vpc GET /v1/$p/publicips/$eip", save: "bandwidth=publicip.bandwidth_id"},
		{req: "vpc PUT /v1/$p/bandwidths/$bandwidth", body: `{"bandwidth":{"size":6}}`},
	}, tagSteps("vpc", "/v2.0/$p/publicips/$eip", "eip:publicIps:createTags", "eip:publicIps:deleteTags"), []authzStep{
		{req: "vpc POST /v2.0/$p/bandwidths", body: `{"bandwidth":{"name":"shared","size":10}}`, save: "shared=bandwidth.id"},
		{req: "vpc PUT /v2.0/$p/bandwidths/$shared", body: `{"bandwidth":{"size":20}}`},
		{req: "vpc POST /v2.0/$p/bandwidths/$shared/insert", body: `{"bandwidth":{"publicip_info":[{"publicip_id":"$eip"}]}}`},
		{req: "vpc POST /v2.0/$p/bandwidths/$shared/remove", body: `{"bandwidth":{"publicip_info":[{"publicip_id":"$eip"}],"charge_mode":"bandwidth","size":5}}`},
		{req: "vpc DELETE /v2.0/$p/bandwidths/$shared"},
		{req: "vpc DELETE /v1/$p/publicips/$eip"},
	})},
	{name: "nat", steps: slices.Concat([]authzStep{
		{req: "vpc POST /v1/$p/vpcs", body: `{"vpc":{"name":"v","cidr":"192.168.0.0/16"}}`, save: "vpc=vpc.id"},
		{req: "vpc POST /v1/$p/subnets", body: `{"subnet":{"name":"s","cidr":"192.168.0.0/24","gateway_ip":"192.168.0.1","vpc_id":"$vpc"}}`, save: "subnet=subnet.id"},
		{req: "vpc POST /v1/$p/publicips", body: `{"publicip":{"type":"5_bgp"},"bandwidth":{"name":"b","size":5,"share_type":"PER"}}`, save: "eip=publicip.id"},
		{req: "nat POST /v2/$p/nat_gateways", body: `{"nat_gateway":{"name":"n","router_id":"$vpc","internal_network_id":"$subnet","spec":"1"}}`, save: "nat=nat_gateway.id"},
		{req: "nat PUT /v2/$p/nat_gateways/$nat", body: `{"nat_gateway":{"description":"d"}}`},
	}, tagSteps("vpc", "/v2.0/$p/nat_gateways/$nat", "nat:natGateways:createTags", "nat:natGateways:deleteTags"),
		tagSteps("nat", "/v2.0/$p/nat_gateways/$nat", "nat:natGateways:createTags", "nat:natGateways:deleteTags"),
		tagSteps("nat", "/v3/$p/nat_gateways/$nat", "nat:natGateways:createTags", "nat:natGateways:deleteTags"), []authzStep{
			{req: "nat POST /v2/$p/snat_rules", body: `{"snat_rule":{"nat_gateway_id":"$nat","network_id":"$subnet","floating_ip_id":"$eip"}}`, save: "snat=snat_rule.id"},
			{req: "nat PUT /v2/$p/snat_rules/$snat", body: `{"snat_rule":{"nat_gateway_id":"$nat","description":"d"}}`},
			{req: "nat DELETE /v2/$p/nat_gateways/$nat/snat_rules/$snat"},
			{req: "nat POST /v2/$p/dnat_rules", body: `{"dnat_rule":{"nat_gateway_id":"$nat","private_ip":"192.168.0.9","internal_service_port":80,"floating_ip_id":"$eip","external_service_port":80,"protocol":"tcp"}}`, save: "dnat=dnat_rule.id"},
			{req: "nat PUT /v2/$p/dnat_rules/$dnat", body: `{"dnat_rule":{"nat_gateway_id":"$nat","description":"d"}}`},
			{req: "nat POST /v2/$p/dnat_rules/batch", body: `{"dnat_rules":[{"nat_gateway_id":"$nat","private_ip":"192.168.0.9","internal_service_port":81,"floating_ip_id":"$eip","external_service_port":81,"protocol":"tcp"}]}`, save: "dnat2=dnat_rules.0.id"},
			{req: "nat DELETE /v2/$p/nat_gateways/$nat/dnat_rules/$dnat"},
			{req: "nat DELETE /v2/$p/nat_gateways/$nat/dnat_rules/$dnat2"},
			{req: "nat DELETE /v2/$p/nat_gateways/$nat"},
		})},
	{name: "private nat", steps: slices.Concat([]authzStep{
		{req: "vpc POST /v1/$p/vpcs", body: `{"vpc":{"name":"v","cidr":"192.168.0.0/16"}}`, save: "vpc=vpc.id"},
		{req: "vpc POST /v1/$p/subnets", body: `{"subnet":{"name":"s","cidr":"192.168.0.0/24","gateway_ip":"192.168.0.1","vpc_id":"$vpc"}}`, save: "subnet=subnet.id"},
		{req: "vpc POST /v1/$p/vpcs", body: `{"vpc":{"name":"t","cidr":"172.16.0.0/16"}}`, save: "transitvpc=vpc.id"},
		{req: "vpc POST /v1/$p/subnets", body: `{"subnet":{"name":"t","cidr":"172.16.1.0/24","gateway_ip":"172.16.1.1","vpc_id":"$transitvpc"}}`, save: "transit=subnet.id"},
		{req: "nat POST /v3/$p/private-nat/gateways", body: `{"gateway":{"name":"n","downlink_vpcs":[{"virsubnet_id":"$subnet"}]}}`, save: "nat=gateway.id"},
		{req: "nat PUT /v3/$p/private-nat/gateways/$nat", body: `{"gateway":{"description":"d"}}`},
	}, tagSteps("nat", "/v3/$p/private-nat-gateways/$nat", "nat:privateNatGateways:createTags", "nat:privateNatGateways:deleteTags"), []authzStep{
		{req: "nat POST /v3/$p/private-nat/transit-subnets", body: `{"transit_subnet":{"name":"t","virsubnet_id":"$transit","virsubnet_project_id":"$p"}}`, save: "ts=transit_subnet.id"},
		{req: "nat PUT /v3/$p/private-nat/transit-subnets/$ts", body: `{"transit_subnet":{"description":"d"}}`},
	}, tagSteps("nat", "/v3/$p/transit-subnets/$ts", "nat:transitSubnets:createTags", "nat:transitSubnets:deleteTags"), []authzStep{
		{req: "nat POST /v3/$p/private-nat/transit-ips", body: `{"transit_ip":{"virsubnet_id":"$transit"}}`, save: "ip=transit_ip.id"},
	}, tagSteps("nat", "/v3/$p/transit-ips/$ip", "nat:privateNatTransitIps:createTags", "nat:privateNatTransitIps:deleteTags"), []authzStep{
		{req: "nat POST /v3/$p/private-nat/snat-rules", body: `{"snat_rule":{"gateway_id":"$nat","cidr":"192.168.0.0/28","transit_ip_ids":["$ip"]}}`, save: "snat=snat_rule.id"},
		{req: "nat PUT /v3/$p/private-nat/snat-rules/$snat", body: `{"snat_rule":{"description":"d"}}`},
		{req: "nat DELETE /v3/$p/private-nat/snat-rules/$snat"},
		{req: "nat POST /v3/$p/private-nat/dnat-rules", body: `{"dnat_rule":{"gateway_id":"$nat","transit_ip_id":"$ip","private_ip_address":"192.168.0.9","protocol":"tcp","internal_service_port":"80","transit_service_port":"80"}}`, save: "dnat=dnat_rule.id"},
		{req: "nat PUT /v3/$p/private-nat/dnat-rules/$dnat", body: `{"dnat_rule":{"description":"d"}}`},
		{req: "nat DELETE /v3/$p/private-nat/dnat-rules/$dnat"},
		{req: "nat DELETE /v3/$p/private-nat/transit-ips/$ip"},
		{req: "nat DELETE /v3/$p/private-nat/transit-subnets/$ts"},
		{req: "nat DELETE /v3/$p/private-nat/gateways/$nat"},
	})},
}
