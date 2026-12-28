package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

func approvalTagCases(b *approvalBench, add, del, batch, createAct, delAct string) {
	b.t.Helper()
	if add != "" {
		b.checkOp(add, `{"tag":{"key":"k1","value":"v1"}}`, forActions(createAct))
	}
	if del != "" {
		b.vars["key"] = "k1"
		b.checkOp(del, "", forActions(delAct))
	}
	if batch != "" {
		b.checkOp(batch, `{"action":"create","tags":[{"key":"k2","value":"v2"}]}`, forActions(createAct))
		b.checkOp(batch, `{"action":"delete","tags":[{"key":"k2","value":"v2"}]}`, forActions(delAct))
	}
}

func approvalNetworkCases(b *approvalBench) {
	// VPC, subnets, security groups, rules, tags.
	b.keep("vpc_id", b.checkOp("vpc.CreateVpc", `{"vpc":{"name":"n1","cidr":"192.168.0.0/16"}}`), "vpc.id")
	b.checkOp("vpc.UpdateVpc", `{"vpc":{"name":"n1-u"}}`)
	b.vars["id"] = b.vars["vpc_id"]
	approvalTagCases(b, "vpc.CreateVpcResourceTag", "vpc.DeleteVpcTag", "vpc.BatchCreateVpcTags", "vpc:vpcs:createTags", "vpc:vpcs:deleteTags")

	sub := b.checkOp("vpc.CreateSubnet", `{"subnet":{"name":"s1","cidr":"192.168.1.0/24","gateway_ip":"192.168.1.1","vpc_id":"$vpc_id"}}`)
	b.keep("subnet_id", sub, "subnet.id")
	b.checkOp("vpc.UpdateSubnet", `{"subnet":{"name":"s1-u"}}`)
	b.vars["id"] = b.vars["subnet_id"]
	approvalTagCases(b, "vpc.CreateSubnetTag", "vpc.DeleteSubnetTag", "vpc.BatchCreateSubnetTags", "vpc:subnets:createTags", "vpc:subnets:deleteTags")

	b.keep("security_group_id", b.checkOp("vpc.CreateSecurityGroup", `{"security_group":{"name":"sg1"}}`), "security_group.id")
	b.checkOp("vpc.UpdateSecurityGroup", `{"security_group":{"name":"sg1-u"}}`)
	b.vars["id"] = b.vars["security_group_id"]
	approvalTagCases(b, "vpc.CreateSecurityGroupTag", "vpc.DeleteSecurityGroupTag", "vpc.BatchCreateSecurityGroupTags", "vpc:securityGroups:createTags", "vpc:securityGroups:deleteTags")
	b.keep("security_group_rule_id", b.checkOp("vpc.CreateSecurityGroupRule", `{"security_group_rule":{"security_group_id":"$security_group_id","direction":"ingress"}}`), "security_group_rule.id")
	b.checkOp("vpc.DeleteSecurityGroupRule", "")

	// V1 security group + rule routes.
	b.keep("sg_v1", b.checkOp("vpc.CreateSecurityGroupV1", `{"security_group":{"name":"sgv1"}}`), "security_group.id")
	b.keep("sgr_v1", b.checkOp("vpc.CreateSecurityGroupRuleV1", `{"security_group_rule":{"security_group_id":"$sg_v1","direction":"egress"}}`), "security_group_rule.id")
	b.vars["security_group_rule_id"] = b.vars["sgr_v1"]
	b.checkOp("vpc.DeleteSecurityGroupRuleV1", "")
	b.vars["security_group_id"] = b.vars["sg_v1"]
	b.checkOp("vpc.DeleteSecurityGroupV1", "", withRunAfter0904())

	// EIP and bandwidths.
	b.keep("publicip_id", b.checkOp("vpc.CreatePublicip", `{"publicip":{"type":"5_bgp"},"bandwidth":{"name":"bw1","size":5,"share_type":"PER"}}`), "publicip.id")
	b.checkOp("vpc.UpdatePublicip", `{"publicip":{"alias":"e1"}}`, forActions("eip:publicIps:update"))
	b.checkOp("vpc.UpdatePublicipV3", `{"publicip":{"alias":"e1-v3"}}`, forActions("eip:publicIps:update"))
	approvalTagCases(b, "vpc.CreatePublicipTag", "vpc.DeletePublicipTag", "vpc.BatchCreatePublicipTags", "eip:publicIps:createTags", "eip:publicIps:deleteTags")

	b.keep("bandwidth_id", b.checkOp("vpc.CreateSharedBandwidth", `{"bandwidth":{"name":"shared","size":5}}`), "bandwidth.id")
	b.checkOp("vpc.UpdateBandwidth", `{"bandwidth":{"name":"shared-u"}}`)
	b.checkOp("vpc.UpdatePrePaidBandwidth", `{"bandwidth":{"name":"shared-p"}}`)
	b.checkOp("vpc.AddPublicipsIntoSharedBandwidth", `{"bandwidth":{"publicip_info":[{"publicip_id":"$publicip_id"}]}}`, withRunAfter0904())
	b.checkOp("vpc.RemovePublicipsFromSharedBandwidth", `{"bandwidth":{"charge_mode":"bandwidth","size":5,"publicip_info":[{"publicip_id":"$publicip_id"}]}}`)

	// Associate / disassociate EIP with a server port.
	srv := b.adminOp("ecs.CreatePostPaidServers", `{"server":{"name":"eip-host","imageRef":"`+benchImage+`","flavorRef":"s6.large.2","vpcid":"$vpc_id","nics":[{"subnet_id":"$subnet_id"}],"root_volume":{"volumetype":"GPSSD"}}}`, "")
	b.keep("server_id", srv, "serverIds.0")
	ports := b.adminOp("vpc.ListPorts", "", "?device_id=$server_id")
	b.keep("port_id", ports, "ports.0.id")
	b.checkOp("vpc.AssociatePublicips", `{"publicip":{"associate_instance_type":"PORT","associate_instance_id":"$port_id"}}`)
	b.checkOp("vpc.DisassociatePublicips", "")
	b.adminOp("ecs.DeleteServers", `{"servers":[{"id":"$server_id"}],"delete_volume":true}`, "")

	b.checkOp("vpc.DeletePublicip", "", withRunAfter0904())
	b.checkOp("vpc.DeleteSharedBandwidth", "")
	b.vars["security_group_id"] = b.vars["id"]
	b.checkOp("vpc.DeleteSecurityGroup", "", withRunAfter0904())
	b.checkOp("vpc.DeleteSubnet", "")
	b.checkOp("vpc.DeleteVpc", "")
}

func approvalComputeCases(b *approvalBench) {
	// Set up VPC + subnet + SG for compute services.
	b.keep("vpc_id", b.adminOp("vpc.CreateVpc", `{"vpc":{"name":"comp","cidr":"10.1.0.0/16"}}`, ""), "vpc.id")
	b.keep("subnet_id", b.adminOp("vpc.CreateSubnet", `{"subnet":{"name":"comp-s","cidr":"10.1.0.0/24","gateway_ip":"10.1.0.1","vpc_id":"$vpc_id"}}`, ""), "subnet.id")
	b.keep("sg_id", b.adminOp("vpc.CreateSecurityGroup", `{"security_group":{"name":"comp-sg"}}`, ""), "security_group.id")

	// ECS servers + actions + tags + Nova keypairs.
	serverBody := `{"server":{"name":"web","imageRef":"` + benchImage + `","flavorRef":"s6.large.2","vpcid":"$vpc_id","nics":[{"subnet_id":"$subnet_id"}],"root_volume":{"volumetype":"GPSSD"}}}`
	b.keep("server_id", b.checkOp("ecs.CreatePostPaidServers", serverBody, withRunAfter0904()), "serverIds.0")
	b.checkOp("ecs.CreateServers", serverBody)
	b.checkOp("ecs.UpdateServer", `{"server":{"name":"web-u"}}`)
	b.checkOp("ecs.BatchAction", `{"os-stop":{"servers":[{"id":"$server_id"}]}}`, forActions("ecs:cloudServers:stop"))
	b.checkOp("ecs.ResizePostPaidServer", `{"resize":{"flavorRef":"s6.xlarge.2"}}`)
	b.checkOp("ecs.BatchAction", `{"os-start":{"servers":[{"id":"$server_id"}]}}`, forActions("ecs:cloudServers:start"))
	b.checkOp("ecs.BatchAction", `{"reboot":{"type":"SOFT","servers":[{"id":"$server_id"}]}}`, forActions("ecs:cloudServers:reboot"))
	approvalTagCases(b, "", "", "ecs.BatchServerTags", "ecs:cloudServers:batchCreateServerTags", "ecs:cloudServers:batchDeleteServerTags")

	b.checkOp("ecs.NovaCreateKeypair", `{"keypair":{"name":"nova-kp"}}`, withRunAfter0904())
	b.vars["keypair_name"] = "nova-kp"
	b.checkOp("ecs.NovaDeleteKeypair", "")

	// EVS volumes, snapshots, attach/detach, tags.
	b.keep("volume_id", b.checkOp("evs.CreateVolume", `{"volume":{"name":"d1","availability_zone":"ap-southeast-1a","volume_type":"SSD","size":10}}`), "volume_ids.0")
	b.checkOp("evs.UpdateVolume", `{"volume":{"name":"d1-u"}}`)
	b.checkOp("evs.ResizeVolume", `{"os-extend":{"new_size":20}}`)
	approvalTagCases(b, "", "", "evs.BatchVolumeTags", "evs:volumes:tagResource", "evs:volumes:unTagResource")

	b.adminOp("evs.CreateSnapshot", `{"snapshot":{"name":"older","volume_id":"$volume_id"}}`, "") // must stay
	b.keep("snapshot_id", b.checkOp("evs.CreateSnapshot", `{"snapshot":{"name":"snap1","volume_id":"$volume_id"}}`), "snapshot.id")
	b.checkOp("evs.UpdateSnapshot", `{"snapshot":{"name":"snap1-u"}}`)
	b.checkOp("evs.RollbackSnapshot", `{"rollback":{"volume_id":"$volume_id"}}`)
	b.checkOp("evs.DeleteSnapshot", "")

	b.checkOp("ecs.AttachServerVolume", `{"volumeAttachment":{"volumeId":"$volume_id"}}`)
	b.checkOp("ecs.UpdateServerBlockDevice", `{"block_device":{"delete_on_termination":false}}`)
	b.checkOp("ecs.DetachServerVolume", "")
	b.checkOp("evs.DeleteVolume", "", withRunAfter0904())

	// IMS images + tags.
	b.keep("job_id", b.checkOp("ims.CreateImage", `{"name":"img1","instance_id":"$server_id"}`), "job_id")
	b.keep("image_id", b.adminOp("ims.ShowJob", "", ""), "entities.image_id")
	b.checkOp("ims.UpdateImage", `[{"op":"replace","path":"/name","value":"img1-u"}]`)
	b.checkOp("ims.AddImageTag", `{"tag":{"key":"k1","value":"v1"}}`)
	b.vars["key"] = "k1"
	b.checkOp("ims.DeleteImageTag", "")
	b.checkOp("ims.BatchAddOrDeleteTags", `{"action":"create","tags":[{"key":"k2","value":"v2"}]}`)
	b.checkOp("ims.GlanceDeleteImage", "")

	b.checkOp("ecs.DeleteServers", `{"servers":[{"id":"$server_id"}],"delete_volume":true}`)

	// RDS instance, actions, backups, tags.
	rdsBody := `{"name":"db01","datastore":{"type":"MySQL","version":"8.0"},"flavor_ref":"rds.mysql.n1.large.2",` +
		`"volume":{"type":"CLOUDSSD","size":100},"region":"ap-southeast-1","availability_zone":"ap-southeast-1a",` +
		`"vpc_id":"$vpc_id","subnet_id":"$subnet_id","security_group_id":"$sg_id"}`
	b.keep("instance_id", b.checkOp("rds.CreateInstance", rdsBody), "instance.id")
	b.checkOp("rds.InstanceAction", `{"restart":{}}`, forActions("rds:instance:restart"))
	b.checkOp("rds.InstanceAction", `{"resize_flavor":{"spec_code":"rds.mysql.n1.xlarge.2"}}`, forActions("rds:instance:modifySpec"))
	b.checkOp("rds.InstanceAction", `{"enlarge_volume":{"size":200}}`, forActions("rds:instance:extendSpace"))
	b.keep("backup_id", b.checkOp("rds.CreateManualBackup", `{"instance_id":"$instance_id","name":"bk01"}`), "backup.id")
	b.checkOp("rds.DeleteManualBackup", "")
	approvalTagCases(b, "", "", "rds.BatchTagAddAction", "rds:instance:createTag", "rds:instance:deleteTag")
	b.checkOp("rds.DeleteInstance", "")
}

func approvalNATCases(b *approvalBench) {
	b.keep("vpc_id", b.adminOp("vpc.CreateVpc", `{"vpc":{"name":"nat","cidr":"10.2.0.0/16"}}`, ""), "vpc.id")
	b.keep("subnet_id", b.adminOp("vpc.CreateSubnet", `{"subnet":{"name":"nat-s","cidr":"10.2.1.0/24","gateway_ip":"10.2.1.1","vpc_id":"$vpc_id"}}`, ""), "subnet.id")
	b.keep("shared", b.adminOp("vpc.CreateSharedBandwidth", `{"bandwidth":{"name":"nat-bw","size":5}}`, ""), "bandwidth.id")
	newEIP := func() string {
		out := b.adminOp("vpc.CreatePublicip", `{"publicip":{"type":"5_bgp"},"bandwidth":{"id":"$shared","share_type":"WHOLE"}}`, "")
		return jsonField(b.t, out, "publicip", "id")
	}
	b.vars["eip1"] = newEIP()
	b.vars["eip2"] = newEIP()

	// Public NAT.
	b.keep("nat_gateway_id", b.checkOp("nat.CreateNatGateway", `{"nat_gateway":{"name":"ng1","router_id":"$vpc_id","internal_network_id":"$subnet_id","spec":"1"}}`), "nat_gateway.id")
	b.checkOp("nat.UpdateNatGateway", `{"nat_gateway":{"name":"ng1-u"}}`)
	approvalTagCases(b, "nat.CreateNatGatewayTag", "nat.DeleteNatGatewayTag", "nat.BatchCreateDeleteNatGatewayTag", "nat:natGateways:createTags", "nat:natGateways:deleteTags")
	approvalTagCases(b, "vpc.CreateNatGatewayTag", "vpc.DeleteNatGatewayTag", "vpc.BatchCreateDeleteNatGatewayTag", "nat:natGateways:createTags", "nat:natGateways:deleteTags")

	b.keep("snat_rule_id", b.checkOp("nat.CreateNatGatewaySnatRule", `{"snat_rule":{"nat_gateway_id":"$nat_gateway_id","network_id":"$subnet_id","floating_ip_id":"$eip1"}}`, withRunAfter0904()), "snat_rule.id")
	b.checkOp("nat.UpdateNatGatewaySnatRule", `{"snat_rule":{"nat_gateway_id":"$nat_gateway_id","description":"u"}}`)
	b.checkOp("nat.DeleteNatGatewaySnatRule", "")

	b.keep("dnat_rule_id", b.checkOp("nat.CreateNatGatewayDnatRule", `{"dnat_rule":{"nat_gateway_id":"$nat_gateway_id","private_ip":"10.2.1.20","internal_service_port":80,"floating_ip_id":"$eip2","external_service_port":80,"protocol":"tcp"}}`, withRunAfter0904()), "dnat_rule.id")
	b.checkOp("nat.UpdateNatGatewayDnatRule", `{"dnat_rule":{"nat_gateway_id":"$nat_gateway_id","description":"u"}}`)
	batchDnat := b.checkOp("nat.BatchCreateNatGatewayDnatRules", `{"dnat_rules":[{"nat_gateway_id":"$nat_gateway_id","private_ip":"10.2.1.21","internal_service_port":81,"floating_ip_id":"$eip2","external_service_port":81,"protocol":"tcp"}]}`)
	b.checkOp("nat.DeleteNatGatewayDnatRule", "")
	b.keep("dnat_rule_id", batchDnat, "dnat_rules.0.id")
	b.adminOp("nat.DeleteNatGatewayDnatRule", "", "")
	b.checkOp("nat.DeleteNatGateway", "")

	// Private NAT.
	b.keep("transit_vpc", b.adminOp("vpc.CreateVpc", `{"vpc":{"name":"tv","cidr":"10.3.0.0/16"}}`, ""), "vpc.id")
	b.keep("transit_net", b.adminOp("vpc.CreateSubnet", `{"subnet":{"name":"ts","cidr":"10.3.1.0/24","gateway_ip":"10.3.1.1","vpc_id":"$transit_vpc"}}`, ""), "subnet.id")
	b.keep("gateway_id", b.checkOp("nat.CreatePrivateNat", `{"gateway":{"name":"png1","downlink_vpcs":[{"virsubnet_id":"$subnet_id"}]}}`), "gateway.id")
	b.checkOp("nat.UpdatePrivateNat", `{"gateway":{"name":"png1-u"}}`)
	b.vars["resource_id"] = b.vars["gateway_id"]
	approvalTagCases(b, "nat.CreatePrivateNatTag", "nat.DeletePrivateNatTag", "nat.BatchCreateDeletePrivateNatTags", "nat:privateNatGateways:createTags", "nat:privateNatGateways:deleteTags")

	b.keep("transit_subnet_id", b.checkOp("nat.CreateTransitSubnet", `{"transit_subnet":{"name":"ts1","virsubnet_id":"$transit_net","virsubnet_project_id":"$project_id"}}`), "transit_subnet.id")
	b.checkOp("nat.UpdateTransitSubnet", `{"transit_subnet":{"name":"ts1-u"}}`)
	b.vars["resource_id"] = b.vars["transit_subnet_id"]
	approvalTagCases(b, "nat.CreateTransitSubnetTag", "nat.DeleteTransitSubnetTag", "nat.BatchCreateDeleteTransitSubnetTags", "nat:transitSubnets:createTags", "nat:transitSubnets:deleteTags")

	b.keep("transit_ip_id", b.checkOp("nat.CreateTransitIp", `{"transit_ip":{"virsubnet_id":"$transit_net"}}`), "transit_ip.id")
	b.vars["resource_id"] = b.vars["transit_ip_id"]
	approvalTagCases(b, "nat.CreateTransitIpTag", "nat.DeleteTransitIpTag", "nat.BatchCreateDeleteTransitIpTags", "nat:privateNatTransitIps:createTags", "nat:privateNatTransitIps:deleteTags")

	b.keep("snat_rule_id", b.checkOp("nat.CreatePrivateSnat", `{"snat_rule":{"gateway_id":"$gateway_id","virsubnet_id":"$subnet_id","transit_ip_ids":["$transit_ip_id"]}}`), "snat_rule.id")
	b.checkOp("nat.UpdatePrivateSnat", `{"snat_rule":{"description":"u"}}`)
	b.checkOp("nat.DeletePrivateSnat", "")

	b.keep("dnat_rule_id", b.checkOp("nat.CreatePrivateDnat", `{"dnat_rule":{"gateway_id":"$gateway_id","transit_ip_id":"$transit_ip_id","private_ip_address":"10.2.1.30"}}`), "dnat_rule.id")
	b.checkOp("nat.UpdatePrivateDnat", `{"dnat_rule":{"description":"u"}}`)
	b.checkOp("nat.DeletePrivateDnat", "")

	b.checkOp("nat.DeleteTransitIp", "")
	b.checkOp("nat.DeleteTransitSubnet", "")
	b.checkOp("nat.DeletePrivateNat", "")
}

func approvalELBCases(b *approvalBench) {
	b.keep("vpc_id", b.adminOp("vpc.CreateVpc", `{"vpc":{"name":"elb","cidr":"10.4.0.0/16"}}`, ""), "vpc.id")
	sub := b.adminOp("vpc.CreateSubnet", `{"subnet":{"name":"elb-s","cidr":"10.4.1.0/24","gateway_ip":"10.4.1.1","vpc_id":"$vpc_id"}}`, "")
	b.keep("subnet_cidr_id", sub, "subnet.neutron_subnet_id")

	flavorsMap := parseJSONMap(b.t, b.adminOp("elb.ListFlavors", "", ""))
	for _, f := range flavorsMap["flavors"].([]any) {
		m := f.(map[string]any)
		b.vars["flavor_"+strings.ToLower(fmt.Sprint(m["type"]))] = fmt.Sprint(m["id"])
	}

	b.keep("loadbalancer_id", b.checkOp("elb.CreateLoadBalancer", `{"loadbalancer":{"l7_flavor_id":"$flavor_l7","vip_subnet_cidr_id":"$subnet_cidr_id","availability_zone_list":["ap-southeast-1a"]}}`), "loadbalancer.id")
	b.checkOp("elb.UpdateLoadBalancer", `{"loadbalancer":{"name":"lb1-u"}}`)
	b.checkOp("elb.BatchAddAvailableZones", `{"availability_zone_list":["ap-southeast-1b"]}`)
	b.checkOp("elb.BatchRemoveAvailableZones", `{"availability_zone_list":["ap-southeast-1b"]}`)
	b.checkOp("elb.CreateLoadbalancerTag", `{"tag":{"key":"k1","value":"v1"}}`)
	b.vars["key"] = "k1"
	b.checkOp("elb.DeleteLoadbalancerTag", "")
	b.checkOp("elb.ChangeLoadbalancerTags", `{"action":"create","tags":[{"key":"k2","value":"v2"}]}`)

	b.keep("listener_id", b.checkOp("elb.CreateListener", `{"listener":{"loadbalancer_id":"$loadbalancer_id","protocol":"HTTP","protocol_port":80}}`), "listener.id")
	b.checkOp("elb.UpdateListener", `{"listener":{"name":"l1-u"}}`)
	b.checkOp("elb.CreateListenerTag", `{"tag":{"key":"k1","value":"v1"}}`)
	b.vars["key"] = "k1"
	b.checkOp("elb.DeleteListenerTag", "")
	b.checkOp("elb.ChangeListenerTags", `{"action":"create","tags":[{"key":"k2","value":"v2"}]}`)

	b.keep("pool_id", b.checkOp("elb.CreatePool", `{"pool":{"protocol":"HTTP","lb_algorithm":"ROUND_ROBIN","loadbalancer_id":"$loadbalancer_id"}}`), "pool.id")
	b.checkOp("elb.UpdatePool", `{"pool":{"name":"p1-u"}}`)

	b.keep("member_id", b.checkOp("elb.CreateMember", `{"member":{"address":"10.4.1.40","protocol_port":80,"subnet_cidr_id":"$subnet_cidr_id"}}`), "member.id")
	b.checkOp("elb.UpdateMember", `{"member":{"weight":5}}`)
	b.checkOp("elb.DeleteMember", "")

	b.keep("healthmonitor_id", b.checkOp("elb.CreateHealthMonitor", `{"healthmonitor":{"pool_id":"$pool_id","type":"HTTP","delay":5,"timeout":3,"max_retries":3}}`), "healthmonitor.id")
	b.checkOp("elb.UpdateHealthMonitor", `{"healthmonitor":{"name":"hm1-u"}}`)
	b.checkOp("elb.DeleteHealthMonitor", "")

	b.keep("l7policy_id", b.checkOp("elb.CreateL7Policy", `{"l7policy":{"action":"REDIRECT_TO_POOL","listener_id":"$listener_id","redirect_pool_id":"$pool_id"}}`), "l7policy.id")
	b.checkOp("elb.UpdateL7Policy", `{"l7policy":{"name":"pol1-u"}}`)
	b.keep("l7rule_id", b.checkOp("elb.CreateL7Rule", `{"rule":{"type":"PATH","compare_type":"EQUAL_TO","value":"/a"}}`), "rule.id")
	b.checkOp("elb.UpdateL7Rule", `{"rule":{"value":"/b"}}`)
	b.checkOp("elb.DeleteL7Rule", "")
	b.checkOp("elb.DeleteL7Policy", "", withRunAfter0904())

	certPEM, keyPEM := elbSelfSignedPEM(b.t)
	quote := func(s string) string {
		raw, _ := json.Marshal(s)
		return string(raw)
	}
	b.keep("certificate_id", b.checkOp("elb.CreateCertificate", `{"certificate":{"certificate":`+quote(certPEM)+`,"private_key":`+quote(keyPEM)+`}}`), "certificate.id")
	b.checkOp("elb.UpdateCertificate", `{"certificate":{"name":"c1-u"}}`)
	b.checkOp("elb.DeleteCertificate", "")

	b.keep("ipgroup_id", b.checkOp("elb.CreateIpGroup", `{"ipgroup":{"ip_list":[{"ip":"10.4.0.1"}]}}`), "ipgroup.id")
	b.checkOp("elb.UpdateIpGroup", `{"ipgroup":{"name":"ig1-u"}}`)
	b.checkOp("elb.DeleteIpGroup", "")

	b.keep("security_policy_id", b.checkOp("elb.CreateSecurityPolicy", `{"security_policy":{"protocols":["TLSv1.2"],"ciphers":["ECDHE-RSA-AES256-GCM-SHA384"]}}`), "security_policy.id")
	b.checkOp("elb.UpdateSecurityPolicy", `{"security_policy":{"name":"sp1-u"}}`)
	b.checkOp("elb.DeleteSecurityPolicy", "")

	// Force / cascade deletes and ordinary deletes.
	b.checkOp("elb.DeletePoolCascade", "", withRunAfter0904())
	b.keep("pool_id", b.adminOp("elb.CreatePool", `{"pool":{"protocol":"HTTP","lb_algorithm":"ROUND_ROBIN","loadbalancer_id":"$loadbalancer_id"}}`, ""), "pool.id")
	b.checkOp("elb.DeletePool", "")

	b.checkOp("elb.DeleteListenerForce", "", withRunAfter0904())
	b.keep("listener_id", b.adminOp("elb.CreateListener", `{"listener":{"loadbalancer_id":"$loadbalancer_id","protocol":"HTTP","protocol_port":81}}`, ""), "listener.id")
	b.checkOp("elb.DeleteListener", "")

	b.checkOp("elb.DeleteLoadBalancerForce", "", withRunAfter0904())
	b.keep("loadbalancer_id", b.adminOp("elb.CreateLoadBalancer", `{"loadbalancer":{"l7_flavor_id":"$flavor_l7","vip_subnet_cidr_id":"$subnet_cidr_id","availability_zone_list":["ap-southeast-1a"]}}`, ""), "loadbalancer.id")
	b.checkOp("elb.DeleteLoadBalancer", "")
}

func approvalDEWCases(b *approvalBench) {
	// KMS keys, crypto, rotation, grants, tags.
	b.keep("key_id", b.checkOp("kms.CreateKey", `{"key_alias":"k1"}`), "key_info.key_id")
	b.keep("rsa_id", b.adminOp("kms.CreateKey", `{"key_alias":"k-rsa","key_spec":"RSA_2048","key_usage":"SIGN_VERIFY"}`, ""), "key_info.key_id")
	b.keep("mac_id", b.adminOp("kms.CreateKey", `{"key_alias":"k-mac","key_spec":"HMAC_256","key_usage":"GENERATE_VERIFY_MAC"}`, ""), "key_info.key_id")

	b.checkOp("kms.DisableKey", `{"key_id":"$key_id"}`)
	b.checkOp("kms.EnableKey", `{"key_id":"$key_id"}`)
	b.checkOp("kms.UpdateKeyAlias", `{"key_id":"$key_id","key_alias":"k1-u"}`)
	b.checkOp("kms.UpdateKeyDescription", `{"key_id":"$key_id","key_description":"d"}`)
	b.checkOp("kms.EnableKeyRotation", `{"key_id":"$key_id"}`)
	b.checkOp("kms.UpdateKeyRotationInterval", `{"key_id":"$key_id","rotation_interval":30}`)
	b.checkOp("kms.DisableKeyRotation", `{"key_id":"$key_id"}`)

	b.keep("cipher", b.checkOp("kms.EncryptData", `{"key_id":"$key_id","plain_text":"hello"}`), "cipher_text")
	b.checkOp("kms.DecryptData", `{"cipher_text":"$cipher"}`)
	b.checkOp("kms.CreateDatakey", `{"key_id":"$key_id"}`)
	b.checkOp("kms.CreateDatakeyWithoutPlaintext", `{"key_id":"$key_id"}`)

	rawKey := bytes.Repeat([]byte{0xab}, sha256.Size)
	digest := sha256.Sum256(rawKey)
	b.vars["hash"] = base64.StdEncoding.EncodeToString(digest[:])
	b.vars["datakey"] = hex.EncodeToString(append(rawKey, digest[:]...))
	b.keep("dk_cipher", b.checkOp("kms.EncryptDatakey", `{"key_id":"$key_id","plain_text":"$datakey","datakey_plain_length":"32"}`), "cipher_text")
	b.checkOp("kms.DecryptDatakey", `{"key_id":"$key_id","cipher_text":"$dk_cipher","datakey_cipher_length":"32"}`)
	b.checkOp("kms.CreateRandom", `{"random_data_length":"512"}`)

	b.keep("sig", b.checkOp("kms.CreateSign", `{"key_id":"$rsa_id","message":"$hash","signing_algorithm":"RSASSA_PSS_SHA_256"}`), "signature")
	b.checkOp("kms.ValidateSignature", `{"key_id":"$rsa_id","message":"$hash","signature":"$sig","signing_algorithm":"RSASSA_PSS_SHA_256"}`)
	b.keep("mac_val", b.checkOp("kms.GenerateMac", `{"key_id":"$mac_id","mac_algorithm":"HMAC_SHA_256","message":"aGVsbG8="}`), "mac")
	b.checkOp("kms.VerifyMac", `{"key_id":"$mac_id","mac_algorithm":"HMAC_SHA_256","message":"aGVsbG8=","mac":"$mac_val"}`)

	grantBody := `{"key_id":"$key_id","grantee_principal":"$project_id","operations":["describe-key"]}`
	b.keep("grant_id", b.checkOp("kms.CreateGrant", grantBody), "grant_id")
	b.checkOp("kms.CancelGrant", `{"key_id":"$key_id","grant_id":"$grant_id"}`)
	b.keep("grant_id", b.adminOp("kms.CreateGrant", grantBody, ""), "grant_id")
	b.checkOp("kms.CancelSelfGrant", `{"key_id":"$key_id","grant_id":"$grant_id"}`)

	b.checkOp("kms.CreateKmsTag", `{"tag":{"key":"k1","value":"v1"}}`)
	b.vars["key"] = "k1"
	b.checkOp("kms.DeleteTag", "")
	b.checkOp("kms.BatchCreateKmsTags", `{"action":"create","tags":[{"key":"bk","value":"bv"}]}`, forActions("kms:cmk:createTags"))
	b.checkOp("kms.BatchCreateKmsTags", `{"action":"delete","tags":[{"key":"bk","value":"bv"}]}`, forActions("kms:cmk:deleteTag"))
	b.checkOp("kms.DeleteKey", `{"key_id":"$rsa_id","pending_days":"7"}`)
	b.checkOp("kms.CancelKeyDeletion", `{"key_id":"$rsa_id"}`)

	// CSMS secrets, versions, stages, schedule/restore, tags, backup/restore.
	// CreateSecret checks csms:secret:create and kms:cmk:createDataKey together:
	// test with a rule on each action alone and approve each in one approval.
	b.keep("secret_id", b.checkOp("kms.CreateSecret", `{"name":"sec1","kms_key_id":"$key_id","secret_string":"s1"}`, forActions("csms:secret:create")), "secret.id")
	b.checkOp("kms.CreateSecret", `{"name":"sec1-kms","kms_key_id":"$key_id","secret_string":"s1"}`, forActions("kms:cmk:createDataKey"))
	b.vars["secret_name"] = "sec1"
	b.checkOp("kms.UpdateSecret", `{"description":"d"}`)
	b.keep("version_id", b.checkOp("kms.CreateSecretVersion", `{"secret_string":"s2"}`, forActions("csms:secret:createVersion")), "version_metadata.id")
	b.checkOp("kms.CreateSecretVersion", `{"secret_string":"s3"}`, forActions("kms:cmk:createDataKey"))
	b.checkOp("kms.ShowSecretVersion", "", forActions("csms:secret:getVersion"))
	b.checkOp("kms.ShowSecretVersion", "", forActions("kms:cmk:decryptDataKey"))
	b.checkOp("kms.UpdateVersion", `{"expire_time":4102444800000}`)
	b.vars["stage_name"] = "st1"
	b.checkOp("kms.UpdateSecretStage", `{"version_id":"$version_id"}`)
	b.checkOp("kms.DeleteSecretStage", "")
	b.checkOp("kms.CreateSecretTag", `{"tag":{"key":"k1","value":"v1"}}`)
	b.vars["key"] = "k1"
	b.checkOp("kms.DeleteSecretTag", "")
	b.checkOp("kms.BatchCreateOrDeleteTags", `{"action":"create","tags":[{"key":"bk","value":"bv"}]}`, forActions("csms:secret:batchCreateOrDeleteTags"))
	b.keep("blob", b.checkOp("kms.DownloadSecretBlob", "", forActions("csms:secret:get")), "secret_blob")
	b.checkOp("kms.DownloadSecretBlob", "", forActions("kms:cmk:createDataKey"))
	b.checkOp("kms.DownloadSecretBlob", "", forActions("kms:cmk:decryptDataKey"))
	b.checkOp("kms.DeleteSecretForSchedule", `{}`)
	b.checkOp("kms.RestoreSecret", "")
	b.checkOp("kms.DeleteSecret", "")
	b.checkOp("kms.UploadSecretBlob", `{"secret_blob":"$blob"}`, forActions("csms:secret:create"))
	b.adminOp("kms.DeleteSecret", "", "")
	b.checkOp("kms.UploadSecretBlob", `{"secret_blob":"$blob"}`, forActions("kms:cmk:decryptDataKey"))

	// KPS keypairs, private key import/export/clear, associate/disassociate, tasks.
	b.keep("priv_pem", b.checkOp("kms.CreateKeypair", `{"keypair":{"name":"kp1"}}`), "keypair.private_key")
	b.vars["priv_pem"] = strings.ReplaceAll(b.vars["priv_pem"], "\n", `\n`)
	b.vars["keypair_name"] = "kp1"
	b.checkOp("kms.UpdateKeypairDescription", `{"keypair":{"description":"d"}}`)
	b.checkOp("kms.ImportPrivateKey", `{"keypair":{"name":"kp1","key_protection":{"private_key":"$priv_pem","encryption":{"type":"default"}}}}`)
	b.checkOp("kms.ExportPrivateKey", `{"keypair":{"name":"kp1"}}`)
	b.checkOp("kms.BatchExportPrivateKey", `[{"keypair":{"name":"kp1"}}]`)
	b.checkOp("kms.ClearPrivateKey", "")
	b.checkOp("kms.BatchImportKeypair", `[{"keypair":{"name":"kp2"}}]`)

	// KMS-protected KPS keypairs: create, import, export, batch export, batch import.
	b.checkOp("kms.CreateKeypair", `{"keypair":{"name":"kp-kms1","key_protection":{"encryption":{"type":"kms","kms_key_id":"$key_id"}}}}`, forActions("kps:SSHKeyPair:create"))
	b.checkOp("kms.CreateKeypair", `{"keypair":{"name":"kp-kms2","key_protection":{"encryption":{"type":"kms","kms_key_id":"$key_id"}}}}`, forActions("kms:cmk:createDataKey"))
	b.checkOp("kms.CreateKeypair", `{"keypair":{"name":"kp-kms3","key_protection":{"encryption":{"type":"kms","kms_key_id":"$key_id"}}}}`, forActions("kms:cmk:list"))
	b.checkOp("kms.ImportPrivateKey", `{"keypair":{"name":"kp1","key_protection":{"private_key":"$priv_pem","encryption":{"type":"kms","kms_key_id":"$key_id"}}}}`, forActions("kps:SSHKeyPair:importPrivateKey"))
	b.checkOp("kms.ImportPrivateKey", `{"keypair":{"name":"kp1","key_protection":{"private_key":"$priv_pem","encryption":{"type":"kms","kms_key_id":"$key_id"}}}}`, forActions("kms:cmk:createDataKey"))
	b.checkOp("kms.ImportPrivateKey", `{"keypair":{"name":"kp1","key_protection":{"private_key":"$priv_pem","encryption":{"type":"kms","kms_key_id":"$key_id"}}}}`, forActions("kms:cmk:list"))
	b.checkOp("kms.ExportPrivateKey", `{"keypair":{"name":"kp-kms1"}}`, forActions("kps:SSHKeyPair:exportPrivateKey"))
	b.checkOp("kms.ExportPrivateKey", `{"keypair":{"name":"kp-kms1"}}`, forActions("kms:cmk:decryptDataKey"))
	b.checkOp("kms.BatchExportPrivateKey", `[{"keypair":{"name":"kp-kms1"}}]`, forActions("kps:SSHKeyPair:exportPrivateKey"))
	b.checkOp("kms.BatchExportPrivateKey", `[{"keypair":{"name":"kp-kms1"}}]`, forActions("kms:cmk:decryptDataKey"))
	b.checkOp("kms.BatchImportKeypair", `[{"keypair":{"name":"kp-bkms1","key_protection":{"encryption":{"type":"kms","kms_key_id":"$key_id"}}}}]`, forActions("kps:SSHKeyPair:create"))
	b.checkOp("kms.BatchImportKeypair", `[{"keypair":{"name":"kp-bkms2","key_protection":{"encryption":{"type":"kms","kms_key_id":"$key_id"}}}}]`, forActions("kms:cmk:createDataKey"))
	b.checkOp("kms.BatchImportKeypair", `[{"keypair":{"name":"kp-bkms3","key_protection":{"encryption":{"type":"kms","kms_key_id":"$key_id"}}}}]`, forActions("kms:cmk:list"))

	// Set up a server so associate/disassociate succeed.
	b.keep("vpc_id", b.adminOp("vpc.CreateVpc", `{"vpc":{"name":"kps-v","cidr":"10.5.0.0/16"}}`, ""), "vpc.id")
	b.keep("subnet_id", b.adminOp("vpc.CreateSubnet", `{"subnet":{"name":"kps-s","cidr":"10.5.1.0/24","gateway_ip":"10.5.1.1","vpc_id":"$vpc_id"}}`, ""), "subnet.id")
	b.keep("server_id", b.adminOp("ecs.CreatePostPaidServers", `{"server":{"name":"kps-srv","imageRef":"`+benchImage+`","flavorRef":"s6.large.2","vpcid":"$vpc_id","nics":[{"subnet_id":"$subnet_id"}],"root_volume":{"volumetype":"GPSSD"}}}`, ""), "serverIds.0")
	b.checkOp("kms.AssociateKeypair", `{"keypair_name":"kp1","server":{"id":"$server_id"}}`, withRunAfter0904())
	b.checkOp("kms.BatchAssociateKeypair", `{"batch_keypairs":[{"keypair_name":"kp1","server":{"id":"$server_id"}}]}`)
	b.checkOp("kms.DisassociateKeypair", `{"server":{"id":"$server_id"}}`)

	// Trigger a failed task so DeleteFailedTask has a task ID.
	b.rules.set(b.t)
	_, failedOut := b.do(b.user, http.MethodPost, "/kms/v3/"+approvalProject+"/keypairs/associate", `{"keypair_name":"kp1","server":{"id":"nonexistent-server-id"}}`)
	b.waitIdle()
	b.keep("task_id", failedOut, "task_id")
	b.checkOp("kms.DeleteFailedTask", "")
	b.checkOp("kms.DeleteAllFailedTask", "")
	b.checkOp("kms.DeleteKeypair", "")
}

func approvalIdentityCases(b *approvalBench) {
	// Classic users, groups, keys, roles, grants, agencies.
	b.vars["user_id"] = b.userID
	b.checkOp("iam.UpdateUserInformation", `{"user":{"email":"self@example.com"}}`)
	b.keep("user_id", b.checkOp("iam.CreateUser", `{"user":{"name":"u-os","domain_id":"$domain_id"}}`), "user.id")
	b.checkOp("iam.UpdateUser", `{"user":{"description":"d"}}`)
	b.checkOp("iam.UpdateLoginProtect", `{"login_protect":{"enabled":false,"verification_method":"email"}}`)
	b.keep("user2", b.checkOp("iam.KeystoneCreateUser", `{"user":{"name":"u-ks"}}`), "user.id")
	b.checkOp("iam.KeystoneUpdateUserByAdmin", `{"user":{"description":"d2"}}`)

	b.keep("group_id", b.checkOp("iam.KeystoneCreateGroup", `{"group":{"name":"g1"}}`), "group.id")
	b.checkOp("iam.KeystoneUpdateGroup", `{"group":{"description":"gd"}}`)
	b.checkOp("iam.KeystoneAddUserToGroup", "")
	b.checkOp("iam.KeystoneRemoveUserFromGroup", "")

	b.keep("access_key", b.checkOp("iam.CreatePermanentAccessKey", `{"credential":{"user_id":"$user_id"}}`), "credential.access")
	b.checkOp("iam.UpdatePermanentAccessKey", `{"credential":{"description":"kd"}}`)
	b.checkOp("iam.DeletePermanentAccessKey", "")

	roleBody := `{"role":{"display_name":"Role1","type":"AX","policy":{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["obs:bucket:GetBucketAcl"]}]}}}`
	b.keep("role_id", b.checkOp("iam.CreateCloudServiceCustomPolicy", roleBody), "role.id")
	b.checkOp("iam.UpdateCloudServiceCustomPolicy", `{"role":{"description":"rd"}}`)

	b.checkOp("iam.KeystoneAssociateGroupWithDomainPermission", "")
	b.checkOp("iam.KeystoneRemoveDomainPermissionFromGroup", "")
	b.checkOp("iam.KeystoneAssociateGroupWithProjectPermission", "")
	b.checkOp("iam.KeystoneRemoveProjectPermissionFromGroup", "")
	b.checkOp("iam.UpdateDomainGroupInheritRole", "")
	b.checkOp("iam.DeleteDomainGroupInheritedRole", "")
	b.checkOp("iam.AssociateRoleToGroupOnEnterpriseProject", "")
	b.checkOp("iam.RevokeRoleFromGroupOnEnterpriseProject", "")
	b.checkOp("iam.AssociateRoleToUserOnEnterpriseProject", "")
	b.checkOp("iam.RevokeRoleFromUserOnEnterpriseProject", "")

	b.keep("agency_id", b.checkOp("iam.CreateAgency", `{"agency":{"name":"ag1","domain_id":"$domain_id","trust_domain_id":"$domain_id"}}`), "agency.id")
	b.checkOp("iam.UpdateAgency", `{"agency":{"description":"ad"}}`)
	b.checkOp("iam.CreateTemporaryAccessKey", `{"auth":{"identity":{"methods":["assume_role"],"assume_role":{"agency_name":"ag1","domain_id":"$domain_id"}}}}`, forActions("iam:tokens:assume"))
	b.checkOp("iam.AssociateAgencyWithDomainPermission", "")
	b.checkOp("iam.RemoveDomainPermissionFromAgency", "")
	b.checkOp("iam.AssociateAgencyWithProjectPermission", "")
	b.checkOp("iam.RemoveProjectPermissionFromAgency", "")
	b.checkOp("iam.AssociateAgencyWithAllProjectsPermission", "")
	b.checkOp("iam.RemoveAllProjectsPermissionFromAgency", "")
	b.checkOp("iam.AssociateRoleToAgencyOnEnterpriseProject", `{"role_assignments":[{"agency_id":"$agency_id","enterprise_project_id":"0","role_id":"$role_id"}]}`)
	b.checkOp("iam.RevokeRoleFromAgencyOnEnterpriseProject", `{"role_assignments":[{"agency_id":"$agency_id","enterprise_project_id":"0","role_id":"$role_id"}]}`)
	b.checkOp("iam.DeleteAgency", "")
	b.checkOp("iam.DeleteCustomPolicy", "")
	b.checkOp("iam.KeystoneDeleteGroup", "")
	b.checkOp("iam.KeystoneDeleteUser", "", withRunAfter0904())

	// IAM 5.0 users, keys, groups, policies, agencies, STS.
	b.keep("user_id", b.checkOp("iam.CreateUserV5", `{"name":"u-v5"}`), "user.user_id")
	b.checkOp("iam.UpdateUserV5", `{"description":"d5"}`)
	b.keep("access_key_id", b.checkOp("iam.CreateAccessKeyV5", ""), "access_key.access_key_id")
	b.checkOp("iam.UpdateAccessKeyV5", `{"status":"inactive"}`)
	b.checkOp("iam.DeleteAccessKeyV5", "")

	b.keep("group_id", b.checkOp("iam.CreateGroupV5", `{"group_name":"g-v5"}`), "group.group_id")
	b.checkOp("iam.UpdateGroupV5", `{"description":"gd5"}`)
	b.checkOp("iam.AddUserToGroupV5", `{"user_id":"$user_id"}`)
	b.checkOp("iam.RemoveUserFromGroupV5", `{"user_id":"$user_id"}`)

	const doc5 = `"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"vpc:vpcs:list\"]}]}"`
	b.keep("policy_id", b.checkOp("iam.CreatePolicyV5", `{"policy_name":"p-v5","policy_document":`+doc5+`}`), "policy.policy_id")
	b.checkOp("iam.UpdatePolicyV5", `{"description":"pd5"}`)
	b.keep("version_id", b.checkOp("iam.CreatePolicyVersionV5", `{"policy_document":`+doc5+`}`), "policy_version.version_id")
	b.checkOp("iam.SetDefaultPolicyVersionV5", "")
	b.vars["version_id"] = "v1"
	b.checkOp("iam.DeletePolicyVersionV5", "")

	const trust = `"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"sts:agencies:assume\"],\"Principal\":{\"IAM\":[\"$domain_id\"]}}]}"`
	b.keep("agency_id", b.checkOp("iam.CreateAgencyV5", `{"agency_name":"ag-v5","trust_policy":`+trust+`}`), "agency.agency_id")
	b.checkOp("iam.UpdateAgencyV5", `{"description":"ad5"}`)
	b.checkOp("iam.UpdateTrustPolicyV5", `{"trust_policy":`+trust+`}`)

	b.checkOp("iam.AttachUserPolicyV5", `{"user_id":"$user_id"}`)
	b.checkOp("iam.DetachUserPolicyV5", `{"user_id":"$user_id"}`)
	b.checkOp("iam.AttachGroupPolicyV5", `{"group_id":"$group_id"}`)
	b.checkOp("iam.DetachGroupPolicyV5", `{"group_id":"$group_id"}`)
	b.checkOp("iam.AttachAgencyPolicyV5", `{"agency_id":"$agency_id"}`)
	b.checkOp("iam.DetachAgencyPolicyV5", `{"agency_id":"$agency_id"}`)

	// STS AssumeAgency checks sts:agencies:assume, sts::tagSession, and sts::setSourceIdentity together:
	// test approving with a rule on each action alone.
	assumeBody := `{"agency_urn":"iam::$domain_id:agency:ag-v5","agency_session_name":"sess1","tags":[{"key":"env","value":"dev"}],"source_identity":"alice"}`
	b.checkOp("sts.AssumeAgency", assumeBody, forActions("sts:agencies:assume"))
	b.checkOp("sts.AssumeAgency", assumeBody, forActions("sts::tagSession"))
	b.checkOp("sts.AssumeAgency", assumeBody, forActions("sts::setSourceIdentity"))
	b.checkOp("sts.DecodeAuthorizationMessage", `{"encoded_message":"x"}`)

	b.keep("sla_id", b.checkOp("iam.CreateServiceLinkedAgencyV5", `{"service_principal":"service.RDS"}`), "agency.agency_id")
	b.vars["agency_id"] = b.vars["sla_id"]
	b.checkOp("iam.DeleteServiceLinkedAgencyV5", "")
	b.keep("agency_id", b.adminOp("iam.CreateAgencyV5", `{"agency_name":"ag-del","trust_policy":`+trust+`}`, ""), "agency.agency_id")
	b.checkOp("iam.DeleteAgencyV5", "")
	b.checkOp("iam.DeletePolicyV5", "")
	b.checkOp("iam.DeleteGroupV5", "")
	b.checkOp("iam.DeleteUserV5", "", withRunAfter0904())
}

func approvalOBSCases(b *approvalBench) {
	b.checkOBS("obs.CreateBucket", http.MethodPut, "/obs/cov-bkt", "", []string{"obs:bucket:createBucket"})
	b.checkOBS("obs.CreateBucket", http.MethodPut, "/obs/cov-bkt-enc", "", []string{"obs:bucket:putEncryptionConfiguration"}, withHeaders("x-obs-server-side-encryption", "AES256"))
	b.mustAdmin(http.MethodDelete, "/obs/cov-bkt-enc", "")
	encXML := `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`
	b.checkOBS("obs.PutBucketEncryption", http.MethodPut, "/obs/cov-bkt?encryption", encXML, []string{"obs:bucket:putEncryptionConfiguration"})
	b.checkOBS("obs.DeleteBucketEncryption", http.MethodDelete, "/obs/cov-bkt?encryption", "", []string{"obs:bucket:putEncryptionConfiguration"})

	b.checkOBS("obs.PutObject", http.MethodPut, "/obs/cov-bkt/k1", "hello", []string{"obs:object:putObject"}, withRunAfter0904())
	b.checkOBS("obs.CopyObject", http.MethodPut, "/obs/cov-bkt/k2", "", []string{"obs:object:putObject", "obs:object:getObject"}, withHeaders("x-obs-copy-source", "/cov-bkt/k1"), withRunAfter0904())
	b.checkOBS("obs.DeleteObject", http.MethodDelete, "/obs/cov-bkt/k2", "", []string{"obs:object:deleteObject"}, withRunAfter0904())
	b.checkOBS("obs.DeleteObjects", http.MethodPost, "/obs/cov-bkt?delete", `<Delete><Object><Key>k1</Key></Object></Delete>`, []string{"obs:object:deleteObject"}, withRunAfter0904())

	// Multipart upload: initiate, upload part, complete, and abort.
	initOut := b.checkOBS("obs.InitiateMultipartUpload", http.MethodPost, "/obs/cov-bkt/mp1?uploads", "", []string{"obs:object:putObject"}, withRunAfter0904())
	_, uploadID, _ := strings.Cut(initOut, "<UploadId>")
	uploadID, _, _ = strings.Cut(uploadID, "</UploadId>")
	b.vars["upload_id"] = uploadID
	b.checkOBS("obs.UploadPart", http.MethodPut, "/obs/cov-bkt/mp1?partNumber=1&uploadId=$upload_id", "part1", []string{"obs:object:putObject"}, withRunAfter0904())
	listParts := b.mustAdmin(http.MethodGet, "/obs/cov-bkt/mp1?uploadId="+uploadID, "")
	_, etag, _ := strings.Cut(listParts, "<ETag>")
	etag, _, _ = strings.Cut(etag, "</ETag>")
	b.checkOBS("obs.CompleteMultipartUpload", http.MethodPost, "/obs/cov-bkt/mp1?uploadId=$upload_id",
		`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>`+etag+`</ETag></Part></CompleteMultipartUpload>`,
		[]string{"obs:object:putObject"}, withRunAfter0904())

	// Abort a second multipart upload.
	init2 := b.mustAdmin(http.MethodPost, "/obs/cov-bkt/mp2?uploads", "")
	_, uid2, _ := strings.Cut(init2, "<UploadId>")
	uid2, _, _ = strings.Cut(uid2, "</UploadId>")
	b.vars["upload_id2"] = uid2
	b.checkOBS("obs.AbortMultipartUpload", http.MethodDelete, "/obs/cov-bkt/mp2?uploadId=$upload_id2", "", []string{"obs:object:abortMultipartUpload"}, withRunAfter0904())

	b.mustAdmin(http.MethodDelete, "/obs/cov-bkt/mp1", "")
	b.checkOBS("obs.DeleteBucket", http.MethodDelete, "/obs/cov-bkt", "", []string{"obs:bucket:deleteBucket"})
}

func approvalEventsCases(b *approvalBench) {
	// Bucket for CTS and RMS.
	b.mustAdmin(http.MethodPut, "/obs/events-bkt", "")

	// CTS trackers, notifications, tags.
	b.checkOp("cts.CreateTracker", `{"tracker_type":"data","tracker_name":"tr1","data_bucket":{"data_bucket_name":"events-bkt","data_event":["WRITE"]}}`, withRunAfter0904())
	b.checkOp("cts.UpdateTracker", `{"tracker_type":"data","tracker_name":"tr1"}`)
	trackers := parseJSONMap(b.t, b.adminOp("cts.ListTrackers", "", ""))
	b.vars["resource_id"] = trackers["trackers"].([]any)[0].(map[string]any)["id"].(string)
	b.checkOp("cts.AddResourceTag", `{"tag":{"key":"k1","value":"v1"}}`)
	b.vars["key"] = "k1"
	b.checkOp("cts.DeleteResourceTag", "")
	b.checkOp("cts.BatchCreateResourceTags", `{"tags":[{"key":"k2","value":"v2"}]}`)
	b.checkOp("cts.BatchDeleteResourceTags", `{"tags":[{"key":"k2","value":"v2"}]}`)
	b.checkOp("cts.DeleteTracker", "", withQuery("?tracker_type=data&tracker_name=tr1"), withRunAfter0904())

	b.keep("notif_id", b.checkOp("cts.CreateNotification", `{"notification_name":"n1","operation_type":"complete"}`, withRunAfter0904()), "notification_id")
	b.checkOp("cts.UpdateNotification", `{"notification_id":"$notif_id","notification_name":"n1","operation_type":"complete","status":"disabled"}`)
	b.checkOp("cts.DeleteNotification", "", withQuery("?notification_id=$notif_id"), withRunAfter0904())

	// SMN topics, attributes, subscriptions, templates, publish, tags.
	b.keep("topic_urn", b.checkOp("smn.CreateTopic", `{"name":"top1"}`), "topic_urn")
	b.checkOp("smn.UpdateTopic", `{"display_name":"Top 1"}`)
	b.vars["name"] = "introduction"
	b.checkOp("smn.UpdateTopicAttribute", `{"value":"hi"}`)
	b.checkOp("smn.DeleteTopicAttributeByName", "")
	b.checkOp("smn.DeleteTopicAttributes", "")

	b.keep("subscription_urn", b.checkOp("smn.AddSubscription", `{"protocol":"email","endpoint":"a@example.com"}`), "subscription_urn")
	b.checkOp("smn.UpdateSubscription", `{"remark":"r"}`)
	b.checkOp("smn.CancelSubscription", "")
	b.keep("subscription_urn", b.adminOp("smn.AddSubscription", `{"protocol":"email","endpoint":"b@example.com"}`, ""), "subscription_urn")
	b.checkOp("smn.DeleteSubscriptionsByTopic", "")

	b.keep("message_template_id", b.checkOp("smn.CreateMessageTemplate", `{"message_template_name":"tpl1","content":"hi"}`), "message_template_id")
	b.checkOp("smn.UpdateMessageTemplate", `{"content":"hi2"}`)
	b.checkOp("smn.PublishMessage", `{"message":"hello"}`)
	b.checkOp("smn.DeleteMessageTemplate", "")

	b.vars["resource_type"] = "smn_topic"
	b.keep("resource_id", b.adminOp("smn.ListTopicDetails", "", ""), "topic_id")
	b.checkOp("smn.CreateResourceTag", `{"tag":{"key":"k1","value":"v1"}}`)
	b.vars["key"] = "k1"
	b.checkOp("smn.DeleteResourceTag", "")
	b.checkOp("smn.BatchCreateOrDeleteResourceTags", `{"action":"create","tags":[{"key":"bk","value":"bv"}]}`, forActions("smn:tag:batchModify"))
	b.checkOp("smn.DeleteTopic", "")

	// RMS tracker config.
	b.adminOp("iam.CreateAgency", `{"agency":{"name":"rms-ag","domain_id":"$domain_id","trust_domain_id":"$domain_id"}}`, "")
	b.checkOp("rms.CreateTrackerConfig", `{"channel":{"obs":{"bucket_name":"events-bkt","region_id":"ap-southeast-1"}},"selector":{"all_supported":true,"resource_types":[]},"agency_name":"rms-ag"}`, withRunAfter0904())
	b.checkOp("rms.DeleteTrackerConfig", "", withRunAfter0904())
}
