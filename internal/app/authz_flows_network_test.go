package app

import "slices"

// dnatBody is a public DNAT rule's, on the given port.
func dnatBody(port string) string {
	return `{"nat_gateway_id":"$nat","private_ip":"192.168.0.9","internal_service_port":` + port +
		`,"floating_ip_id":"$eip","external_service_port":` + port + `,"protocol":"tcp"}`
}

// networkSteps create a VPC and a subnet in it.
var networkSteps = []authzStep{
	{req: "vpc POST /v1/$p/vpcs", body: `{"vpc":{"name":"v-$n","cidr":"192.168.0.0/16"}}`, save: "vpc=vpc.id", perm: "vpc:vpcs:create @ vpc:vpc:*"},
	{req: "vpc POST /v1/$p/subnets", body: `{"subnet":{"name":"s-$n","cidr":"192.168.0.0/24","gateway_ip":"192.168.0.1","vpc_id":"$vpc"}}`, save: "subnet=subnet.id neutron=subnet.neutron_subnet_id", perm: "vpc:subnets:create @ vpc:vpc:$vpc vpc:subnet:*"},
}

// eipStep creates an elastic IP.
var eipStep = authzStep{req: "vpc POST /v1/$p/publicips", body: `{"publicip":{"type":"5_bgp"},"bandwidth":{"name":"b-$n","size":5,"share_type":"PER"}}`, save: "eip=publicip.id", perm: "eip:publicIps:create @ vpc:publicip:*"}

// networkFlows use VPC, EIP and NAT resources.
var networkFlows = []authzFlow{
	{name: "vpc", steps: slices.Concat(networkSteps, []authzStep{
		{req: "vpc GET /v1/$p/vpcs/$vpc", perm: "vpc:vpcs:get @ vpc:vpc:$vpc"},
		{req: "vpc GET /v3/$p/vpc/vpcs/$vpc", perm: "vpc:vpcs:get @ vpc:vpc:$vpc"},
		{req: "vpc PUT /v1/$p/vpcs/$vpc", body: `{"vpc":{"name":"renamed-$n"}}`, perm: "vpc:vpcs:update @ vpc:vpc:$vpc"},
	}, tagSteps("vpc", "/v2.0/$p/vpcs/$vpc", "vpc:vpc:$vpc", tagsOf("vpc:vpcs")), []authzStep{
		{req: "vpc GET /v1/$p/subnets/$subnet", perm: "vpc:subnets:get @ vpc:subnet:$subnet"},
		{req: "vpc PUT /v1/$p/vpcs/$vpc/subnets/$subnet", body: `{"subnet":{"name":"renamed-$n"}}`, perm: "vpc:subnets:update @ vpc:subnet:$subnet"},
	}, tagSteps("vpc", "/v2.0/$p/subnets/$subnet", "vpc:subnet:$subnet", tagsOf("vpc:subnets")), []authzStep{
		{req: "vpc DELETE /v1/$p/vpcs/$vpc/subnets/$subnet", perm: "vpc:subnets:delete @ vpc:subnet:$subnet"},
		{req: "vpc POST /v1/$p/security-groups", body: `{"security_group":{"name":"g-$n"}}`, save: "group=security_group.id", perm: "vpc:securityGroups:create @ vpc:securityGroup:*"},
		{req: "vpc GET /v1/$p/security-groups/$group", perm: "vpc:securityGroups:get @ vpc:securityGroup:$group"},
	}, tagSteps("vpc", "/v2.0/$p/security-groups/$group", "vpc:securityGroup:$group", tagsOf("vpc:securityGroups")), []authzStep{
		{req: "vpc POST /v1/$p/security-group-rules", body: `{"security_group_rule":{"security_group_id":"$group","direction":"ingress","protocol":"tcp","port_range_min":80,"port_range_max":80,"remote_ip_prefix":"10.0.0.0/8"}}`, save: "rule=security_group_rule.id", perm: "vpc:securityGroupRules:create @ vpc:securityGroup:$group vpc:securityGroupRule:*"},
		{req: "vpc GET /v1/$p/security-group-rules/$rule", perm: "vpc:securityGroupRules:get @ vpc:securityGroupRule:$rule"},
		{req: "vpc DELETE /v1/$p/security-group-rules/$rule", perm: "vpc:securityGroupRules:delete @ vpc:securityGroupRule:$rule"},
		{req: "vpc DELETE /v1/$p/security-groups/$group", perm: "vpc:securityGroups:delete @ vpc:securityGroup:$group"},
		{req: "vpc POST /v3/$p/vpc/security-groups", body: `{"security_group":{"name":"g3-$n"}}`, save: "group=security_group.id", perm: "vpc:securityGroups:create @ vpc:securityGroup:*"},
		{req: "vpc GET /v3/$p/vpc/security-groups/$group", perm: "vpc:securityGroups:get @ vpc:securityGroup:$group"},
		{req: "vpc PUT /v3/$p/vpc/security-groups/$group", body: `{"security_group":{"name":"renamed-$n"}}`, perm: "vpc:securityGroups:update @ vpc:securityGroup:$group"},
		{req: "vpc POST /v3/$p/vpc/security-group-rules", body: `{"security_group_rule":{"security_group_id":"$group","direction":"ingress","protocol":"tcp","multiport":"443","remote_ip_prefix":"10.0.0.0/8"}}`, save: "rule=security_group_rule.id", perm: "vpc:securityGroupRules:create @ vpc:securityGroup:$group vpc:securityGroupRule:*"},
		{req: "vpc GET /v3/$p/vpc/security-group-rules/$rule", perm: "vpc:securityGroupRules:get @ vpc:securityGroupRule:$rule"},
		{req: "vpc DELETE /v3/$p/vpc/security-group-rules/$rule", perm: "vpc:securityGroupRules:delete @ vpc:securityGroupRule:$rule"},
		{req: "vpc DELETE /v3/$p/vpc/security-groups/$group", perm: "vpc:securityGroups:delete @ vpc:securityGroup:$group"},
		{req: "vpc DELETE /v1/$p/vpcs/$vpc", perm: "vpc:vpcs:delete @ vpc:vpc:$vpc"},
	})},
	{name: "eip", steps: slices.Concat([]authzStep{
		eipStep,
		{req: "vpc PUT /v1/$p/publicips/$eip", body: `{"publicip":{"alias":"a"}}`, perm: "eip:publicIps:update @ vpc:publicip:$eip"},
		{req: "vpc PUT /v3/$p/eip/publicips/$eip", body: `{"publicip":{"alias":"b"}}`, perm: "eip:publicIps:update @ vpc:publicip:$eip"},
		{req: "vpc GET /v3/$p/eip/publicips/$eip", perm: "eip:publicIps:get @ vpc:publicip:$eip"},
		{req: "vpc GET /v1/$p/publicips/$eip", save: "bandwidth=publicip.bandwidth_id", perm: "eip:publicIps:get @ vpc:publicip:$eip"},
		{req: "vpc GET /v1/$p/bandwidths/$bandwidth", perm: "eip:bandwidths:get @ vpc:bandwidth:$bandwidth"},
		{req: "vpc PUT /v1/$p/bandwidths/$bandwidth", body: `{"bandwidth":{"size":6}}`, perm: "eip:bandwidths:update @ vpc:bandwidth:$bandwidth"},
	}, tagSteps("vpc", "/v2.0/$p/publicips/$eip", "vpc:publicip:$eip", tagsOf("eip:publicIps")), []authzStep{
		{req: "vpc POST /v2.0/$p/bandwidths", body: `{"bandwidth":{"name":"shared-$n","size":10}}`, save: "shared=bandwidth.id", perm: "eip:bandwidths:create @ vpc:bandwidth:*"},
		{req: "vpc PUT /v2.0/$p/bandwidths/$shared", body: `{"bandwidth":{"size":20}}`, perm: "eip:bandwidths:update @ vpc:bandwidth:$shared"},
		{req: "vpc POST /v2.0/$p/bandwidths/$shared/insert", body: `{"bandwidth":{"publicip_info":[{"publicip_id":"$eip"}]}}`, perm: "eip:bandwidths:insertPublicIps @ vpc:bandwidth:$shared"},
		{req: "vpc POST /v2.0/$p/bandwidths/$shared/remove", body: `{"bandwidth":{"publicip_info":[{"publicip_id":"$eip"}],"charge_mode":"bandwidth","size":5}}`, perm: "eip:bandwidths:removePublicIps @ vpc:bandwidth:$shared"},
		{req: "vpc DELETE /v2.0/$p/bandwidths/$shared", perm: "eip:bandwidths:delete @ vpc:bandwidth:$shared"},
		{req: "vpc DELETE /v1/$p/publicips/$eip", perm: "eip:publicIps:delete @ vpc:publicip:$eip"},
	})},
	{name: "nat", steps: slices.Concat(networkSteps, []authzStep{
		eipStep,
		{req: "nat POST /v2/$p/nat_gateways", body: `{"nat_gateway":{"name":"n-$n","router_id":"$vpc","internal_network_id":"$subnet","spec":"1"}}`, save: "nat=nat_gateway.id", perm: "nat:natGateways:create @ nat:gateway:* vpc:vpc:$vpc vpc:subnet:$subnet"},
		{req: "nat GET /v2/$p/nat_gateways/$nat", perm: "nat:natGateways:get @ nat:gateway:$nat"},
		{req: "nat PUT /v2/$p/nat_gateways/$nat", body: `{"nat_gateway":{"description":"d"}}`, perm: "nat:natGateways:update @ nat:gateway:$nat"},
	}, tagSteps("vpc", "/v2.0/$p/nat_gateways/$nat", "nat:gateway:$nat", tagsOf("nat:natGateways")),
		tagSteps("nat", "/v2.0/$p/nat_gateways/$nat", "nat:gateway:$nat", tagsOf("nat:natGateways")),
		tagSteps("nat", "/v3/$p/nat_gateways/$nat", "nat:gateway:$nat", tagsOf("nat:natGateways")), []authzStep{
			{req: "nat POST /v2/$p/snat_rules", body: `{"snat_rule":{"nat_gateway_id":"$nat","network_id":"$subnet","floating_ip_id":"$eip"}}`, save: "snat=snat_rule.id", perm: "nat:snatRules:create @ nat:gateway:$nat nat:snatRule:*"},
			{req: "nat GET /v2/$p/snat_rules/$snat", perm: "nat:snatRules:get @ nat:gateway:$nat nat:snatRule:$snat"},
			{req: "nat PUT /v2/$p/snat_rules/$snat", body: `{"snat_rule":{"nat_gateway_id":"$nat","description":"d"}}`, perm: "nat:snatRules:update @ nat:gateway:$nat nat:snatRule:$snat"},
			{req: "nat DELETE /v2/$p/nat_gateways/$nat/snat_rules/$snat", perm: "nat:snatRules:delete @ nat:gateway:$nat nat:snatRule:$snat"},
			{req: "nat POST /v2/$p/dnat_rules", body: `{"dnat_rule":` + dnatBody("80") + `}`, save: "dnat=dnat_rule.id", perm: "nat:dnatRules:create @ nat:gateway:$nat nat:dnatRule:*"},
			{req: "nat GET /v2/$p/dnat_rules/$dnat", perm: "nat:dnatRules:get @ nat:gateway:$nat nat:dnatRule:$dnat"},
			{req: "nat PUT /v2/$p/dnat_rules/$dnat", body: `{"dnat_rule":{"nat_gateway_id":"$nat","description":"d"}}`, perm: "nat:dnatRules:update @ nat:gateway:$nat nat:dnatRule:$dnat"},
			{req: "nat POST /v2/$p/dnat_rules/batch", body: `{"dnat_rules":[` + dnatBody("81") + `]}`, save: "dnat2=dnat_rules.0.id", perm: "nat:dnatRules:create @ nat:gateway:$nat nat:dnatRule:*"},
			{req: "nat DELETE /v2/$p/nat_gateways/$nat/dnat_rules/$dnat", perm: "nat:dnatRules:delete @ nat:gateway:$nat nat:dnatRule:$dnat"},
			{req: "nat DELETE /v2/$p/nat_gateways/$nat/dnat_rules/$dnat2", perm: "nat:dnatRules:delete @ nat:gateway:$nat nat:dnatRule:$dnat2"},
			{req: "nat DELETE /v2/$p/nat_gateways/$nat", perm: "nat:natGateways:delete @ nat:gateway:$nat"},
		})},
	{name: "private nat", steps: slices.Concat(networkSteps, []authzStep{
		{req: "vpc POST /v1/$p/vpcs", body: `{"vpc":{"name":"t-$n","cidr":"172.16.0.0/16"}}`, save: "transitvpc=vpc.id"},
		{req: "vpc POST /v1/$p/subnets", body: `{"subnet":{"name":"t-$n","cidr":"172.16.1.0/24","gateway_ip":"172.16.1.1","vpc_id":"$transitvpc"}}`, save: "transit=subnet.id"},
		{req: "nat POST /v3/$p/private-nat/gateways", body: `{"gateway":{"name":"n-$n","downlink_vpcs":[{"virsubnet_id":"$subnet"}]}}`, save: "nat=gateway.id", perm: "nat:privateNatGateways:create @ nat:privateGateway:* vpc:subnet:$subnet"},
		{req: "nat GET /v3/$p/private-nat/gateways/$nat", perm: "nat:privateNatGateways:get @ nat:privateGateway:$nat"},
		{req: "nat PUT /v3/$p/private-nat/gateways/$nat", body: `{"gateway":{"description":"d"}}`, perm: "nat:privateNatGateways:update @ nat:privateGateway:$nat"},
	}, tagSteps("nat", "/v3/$p/private-nat-gateways/$nat", "nat:privateGateway:$nat", tagsOf("nat:privateNatGateways")), []authzStep{
		{req: "nat POST /v3/$p/private-nat/transit-subnets", body: `{"transit_subnet":{"name":"t-$n","virsubnet_id":"$transit","virsubnet_project_id":"$p"}}`, save: "ts=transit_subnet.id", perm: "nat:transitSubnets:create @ nat:transitSubnet:* vpc:subnet:$transit"},
		{req: "nat GET /v3/$p/private-nat/transit-subnets/$ts", perm: "nat:transitSubnets:get @ nat:transitSubnet:$ts"},
		{req: "nat PUT /v3/$p/private-nat/transit-subnets/$ts", body: `{"transit_subnet":{"description":"d"}}`, perm: "nat:transitSubnets:update @ nat:transitSubnet:$ts"},
	}, tagSteps("nat", "/v3/$p/transit-subnets/$ts", "nat:transitSubnet:$ts", tagsOf("nat:transitSubnets")), []authzStep{
		{req: "nat POST /v3/$p/private-nat/transit-ips", body: `{"transit_ip":{"virsubnet_id":"$transit"}}`, save: "ip=transit_ip.id", perm: "nat:privateNatTransitIps:create @ nat:privateTransitIp:* vpc:subnet:$transit"},
		{req: "nat GET /v3/$p/private-nat/transit-ips/$ip", perm: "nat:privateNatTransitIps:get @ nat:privateTransitIp:$ip"},
	}, tagSteps("nat", "/v3/$p/transit-ips/$ip", "nat:privateTransitIp:$ip", tagsOf("nat:privateNatTransitIps")), []authzStep{
		{req: "nat POST /v3/$p/private-nat/snat-rules", body: `{"snat_rule":{"gateway_id":"$nat","cidr":"192.168.0.0/28","transit_ip_ids":["$ip"]}}`, save: "snat=snat_rule.id", perm: "nat:privateNatSnatRules:create @ nat:privateGateway:$nat nat:privateTransitIp:$ip nat:privateSnatRule:*"},
		{req: "nat GET /v3/$p/private-nat/snat-rules/$snat", perm: "nat:privateNatSnatRules:get @ nat:privateGateway:$nat nat:privateSnatRule:$snat"},
		{req: "nat PUT /v3/$p/private-nat/snat-rules/$snat", body: `{"snat_rule":{"description":"d","transit_ip_ids":["$ip"]}}`, perm: "nat:privateNatSnatRules:update @ nat:privateGateway:$nat nat:privateTransitIp:$ip nat:privateSnatRule:$snat"},
		{req: "nat DELETE /v3/$p/private-nat/snat-rules/$snat", perm: "nat:privateNatSnatRules:delete @ nat:privateGateway:$nat nat:privateSnatRule:$snat"},
		{req: "nat POST /v3/$p/private-nat/dnat-rules", body: `{"dnat_rule":{"gateway_id":"$nat","transit_ip_id":"$ip","private_ip_address":"192.168.0.9","protocol":"tcp","internal_service_port":"80","transit_service_port":"80"}}`, save: "dnat=dnat_rule.id", perm: "nat:privateNatDnatRules:create @ nat:privateGateway:$nat nat:privateTransitIp:$ip nat:privateDnatRule:*"},
		{req: "nat GET /v3/$p/private-nat/dnat-rules/$dnat", perm: "nat:privateNatDnatRules:get @ nat:privateGateway:$nat nat:privateDnatRule:$dnat"},
		{req: "nat PUT /v3/$p/private-nat/dnat-rules/$dnat", body: `{"dnat_rule":{"description":"d","transit_ip_id":"$ip"}}`, perm: "nat:privateNatDnatRules:update @ nat:privateGateway:$nat nat:privateTransitIp:$ip nat:privateDnatRule:$dnat"},
		{req: "nat DELETE /v3/$p/private-nat/dnat-rules/$dnat", perm: "nat:privateNatDnatRules:delete @ nat:privateGateway:$nat nat:privateDnatRule:$dnat"},
		{req: "nat DELETE /v3/$p/private-nat/transit-ips/$ip", perm: "nat:privateNatTransitIps:delete @ nat:privateTransitIp:$ip"},
		{req: "nat DELETE /v3/$p/private-nat/transit-subnets/$ts", perm: "nat:transitSubnets:delete @ nat:transitSubnet:$ts"},
		{req: "nat DELETE /v3/$p/private-nat/gateways/$nat", perm: "nat:privateNatGateways:delete @ nat:privateGateway:$nat"},
	})},
}
