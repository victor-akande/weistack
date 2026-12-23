package app

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// benchProject is the project the example requests act in.
const benchProject = "0123456789abcdef0123456789abcdef"

// bodyExamples sends at least one request to every operation that takes
// a body. Each has only the fields WeiStack needs, so that the fields it
// lacks are known to be optional; an operation that takes one of several
// fields has an example for each. An object that is optional itself can
// be in an example, named as optional, to learn what it needs.
//
// The order matters: later examples use what earlier ones created.
func bodyExamples(b *bodyBench) {
	networkExamples(b)
	computeExamples(b)
	natExamples(b)
	elbExamples(b)
	kmsExamples(b)
	csmsExamples(b)
	kpsExamples(b)
	iamExamples(b)
	ctsExamples(b)
	smnExamples(b)
}

// tagExamples are the examples of a resource's tag operations: add one,
// add or delete several, and find resources by tag. Each may be "".
func tagExamples(b *bodyBench, add, batch, list string) {
	if add != "" {
		b.example(add, `{"tag":{"key":"k"}}`)
	}
	if batch != "" {
		b.example(batch, `{"action":"create","tags":[{"key":"k"}]}`)
		b.example(batch, `{"action":"delete","tags":[{"key":"k"}]}`)
	}
	if list != "" {
		b.example(list, `{"action":"count"}`)
		match := `{"key":"resource_name"}`
		switch list {
		case "vpc.ListPublicipsByTags":
			match = `{}`
		case "kms.ListKmsByTags", "kms.ListResourceInstances":
			match = `{"key":"resource_name","value":"v"}`
		}
		b.example(list, `{"action":"count","tags":[{"key":"k"}],"matches":[`+match+`]}`, "tags", "matches")
	}
}

func networkExamples(b *bodyBench) {
	b.example("vpc.CreateVpc", `{"vpc":{}}`)
	b.keep("vpc_id", b.must("vpc.CreateVpc", `{"vpc":{"name":"bodies","cidr":"192.168.0.0/16"}}`), "vpc.id")
	b.example("vpc.UpdateVpc", `{"vpc":{}}`)
	sub := b.example("vpc.CreateSubnet", `{"subnet":{"name":"bodies","cidr":"192.168.1.0/24","gateway_ip":"192.168.1.1","vpc_id":"$vpc_id"}}`)
	b.keep("subnet_id", sub, "subnet.id")
	b.keep("subnet_cidr_id", sub, "subnet.neutron_subnet_id")
	b.example("vpc.UpdateSubnet", `{"subnet":{"name":"bodies"}}`)
	b.example("vpc.UpdateSubnet", `{"subnet":{"name":"bodies","extra_dhcp_opts":[{"opt_name":"ntp"}]}}`, "subnet.extra_dhcp_opts")
	b.example("vpc.CreateSubnet", `{"subnet":{"name":"bodies-2","cidr":"192.168.2.0/24","gateway_ip":"192.168.2.1","vpc_id":"$vpc_id","extra_dhcp_opts":[{"opt_name":"ntp"}]}}`, "subnet.extra_dhcp_opts")
	b.keep("group", b.example("vpc.CreateSecurityGroup", `{"security_group":{"name":"bodies"}}`), "security_group.id")
	b.vars["security_group_id"] = b.vars["group"]
	b.example("vpc.CreateSecurityGroup", `{"security_group":{"name":"bodies-tags","tags":[{"key":"k"}]}}`, "security_group.tags")
	b.example("vpc.UpdateSecurityGroup", `{"security_group":{}}`)
	b.example("vpc.CreateSecurityGroupRule", `{"security_group_rule":{"security_group_id":"$group","direction":"ingress"}}`)
	b.example("vpc.CreateSecurityGroupV1", `{"security_group":{"name":"bodies-v1"}}`)
	b.example("vpc.CreateSecurityGroupRuleV1", `{"security_group_rule":{"security_group_id":"$group","direction":"egress"}}`)

	b.vars["id"] = b.vars["vpc_id"]
	tagExamples(b, "vpc.CreateVpcResourceTag", "vpc.BatchCreateVpcTags", "vpc.ListVpcsByTags")
	b.vars["id"] = b.vars["subnet_id"]
	tagExamples(b, "vpc.CreateSubnetTag", "vpc.BatchCreateSubnetTags", "vpc.ListSubnetsByTags")
	b.vars["id"] = b.vars["group"]
	tagExamples(b, "vpc.CreateSecurityGroupTag", "vpc.BatchCreateSecurityGroupTags", "vpc.ListSecurityGroupsByTags")

	b.example("vpc.CreatePublicip", `{"publicip":{"type":"5_bgp"},"bandwidth":{"name":"bodies","size":5,"share_type":"PER"}}`)
	b.keep("shared", b.example("vpc.CreateSharedBandwidth", `{"bandwidth":{"name":"shared","size":5}}`), "bandwidth.id")
	b.keep("publicip_id", b.example("vpc.CreatePublicip", `{"publicip":{"type":"5_bgp"},"bandwidth":{"id":"$shared","share_type":"WHOLE"}}`), "publicip.id")
	b.vars["bandwidth_id"] = b.vars["shared"]
	b.example("vpc.UpdateBandwidth", `{"bandwidth":{}}`)
	b.example("vpc.UpdatePrePaidBandwidth", `{"bandwidth":{}}`)
	b.example("vpc.RemovePublicipsFromSharedBandwidth", `{"bandwidth":{"charge_mode":"bandwidth","size":5,"publicip_info":[{"publicip_id":"$publicip_id"}]}}`)
	b.example("vpc.AddPublicipsIntoSharedBandwidth", `{"bandwidth":{"publicip_info":[{"publicip_id":"$publicip_id"}]}}`)
	b.example("vpc.UpdatePublicip", `{"publicip":{}}`)
	b.example("vpc.UpdatePublicipV3", `{"publicip":{}}`)
	tagExamples(b, "vpc.CreatePublicipTag", "vpc.BatchCreatePublicipTags", "vpc.ListPublicipsByTags")
}

const benchImage = "455b5860-f96d-5d89-baaa-ec6adb758c5b"

func computeExamples(b *bodyBench) {
	server := `{"server":{"name":"bodies","imageRef":"` + benchImage + `","flavorRef":"s6.large.2","vpcid":"$vpc_id","nics":[{"subnet_id":"$subnet_id"}],"root_volume":{"volumetype":"GPSSD"}}}`
	b.example("ecs.CreatePostPaidServers", server)
	b.keep("server_id", b.example("ecs.CreateServers", server), "serverIds.0")
	for _, op := range []string{"ecs.CreatePostPaidServers", "ecs.CreateServers"} {
		b.example(op, strings.TrimSuffix(server, "}}")+`,"data_volumes":[{"volumetype":"SSD","size":10}],"security_groups":[{"id":"$group"}],"server_tags":[{"key":"k"}],"extendparam":{}}}`,
			"server.data_volumes", "server.security_groups", "server.server_tags", "server.extendparam")
	}
	b.example("ecs.UpdateServer", `{"server":{}}`)
	b.example("ecs.BatchAction", `{"os-stop":{"servers":[{"id":"$server_id"}]}}`)
	b.example("ecs.ResizePostPaidServer", `{"resize":{"flavorRef":"s6.xlarge.2"}}`)
	b.example("ecs.BatchAction", `{"os-start":{"servers":[{"id":"$server_id"}]}}`)
	b.example("ecs.BatchAction", `{"reboot":{"type":"SOFT","servers":[{"id":"$server_id"}]}}`)
	tagExamples(b, "", "ecs.BatchServerTags", "")
	b.example("ecs.NovaCreateKeypair", `{"keypair":{"name":"nova"}}`)

	b.keep("volume_id", b.example("evs.CreateVolume", `{"volume":{"availability_zone":"ap-southeast-1a","volume_type":"SSD","size":10}}`), "volume_ids.0")
	b.example("evs.UpdateVolume", `{"volume":{"name":"bodies"}}`)
	b.example("evs.UpdateVolume", `{"volume":{"description":"d"}}`)
	b.example("evs.ResizeVolume", `{"os-extend":{"new_size":20}}`)
	tagExamples(b, "", "evs.BatchVolumeTags", "")
	b.keep("snapshot_id", b.example("evs.CreateSnapshot", `{"snapshot":{"volume_id":"$volume_id"}}`), "snapshot.id")
	b.example("evs.UpdateSnapshot", `{"snapshot":{"name":"bodies"}}`)
	b.example("evs.UpdateSnapshot", `{"snapshot":{"description":"d"}}`)
	b.example("evs.RollbackSnapshot", `{"rollback":{"volume_id":"$volume_id"}}`)
	b.example("ecs.AttachServerVolume", `{"volumeAttachment":{"volumeId":"$volume_id"}}`)
	b.example("ecs.UpdateServerBlockDevice", `{"block_device":{"delete_on_termination":true}}`)

	b.keep("job_id", b.example("ims.CreateImage", `{"name":"bodies","instance_id":"$server_id"}`), "job_id")
	b.keep("image_id", b.must("ims.ShowJob", ""), "entities.image_id")
	b.example("ims.UpdateImage", `[{"op":"replace","path":"/name","value":"bodies-2"}]`)
	b.example("ims.UpdateImage", `[{"op":"remove","path":"/max_ram"}]`)
	tagExamples(b, "ims.AddImageTag", "ims.BatchAddOrDeleteTags", "ims.ListImageByTags")

	b.keep("instance_id", b.example("rds.CreateInstance", `{"name":"bodies","datastore":{"type":"MySQL","version":"8.0"},"flavor_ref":"rds.mysql.n1.large.2",`+
		`"volume":{"type":"CLOUDSSD","size":100},"region":"ap-southeast-1","availability_zone":"ap-southeast-1a",`+
		`"vpc_id":"$vpc_id","subnet_id":"$subnet_id","security_group_id":"$group"}`), "instance.id")
	b.example("rds.CreateInstance", `{"name":"bodies-2","datastore":{"type":"MySQL","version":"8.0"},"flavor_ref":"rds.mysql.n1.large.2",`+
		`"volume":{"type":"CLOUDSSD","size":100},"region":"ap-southeast-1","availability_zone":"ap-southeast-1a",`+
		`"vpc_id":"$vpc_id","subnet_id":"$subnet_id","security_group_id":"$group","backup_strategy":{"start_time":"01:00-02:00"},"charge_info":{}}`,
		"backup_strategy", "charge_info")
	b.example("rds.InstanceAction", `{"restart":{}}`)
	b.example("rds.InstanceAction", `{"resize_flavor":{"spec_code":"rds.mysql.n1.xlarge.2"}}`)
	b.example("rds.InstanceAction", `{"enlarge_volume":{"size":200}}`)
	b.example("rds.CreateManualBackup", `{"instance_id":"$instance_id","name":"bodies"}`)
	tagExamples(b, "", "rds.BatchTagAddAction", "")

	b.keep("port", b.must("vpc.ListPorts", ""), "ports.0.id")
	b.example("vpc.AssociatePublicips", `{"publicip":{"associate_instance_type":"PORT","associate_instance_id":"$port"}}`)
	b.must("vpc.DisassociatePublicips", "")
	b.example("ecs.DeleteServers", `{"servers":[{"id":"$server_id"}]}`)
}

func natExamples(b *bodyBench) {
	eip := `{"publicip":{"type":"5_bgp"},"bandwidth":{"id":"$shared","share_type":"WHOLE"}}`
	b.keep("nat_gateway_id", b.example("nat.CreateNatGateway", `{"nat_gateway":{"name":"bodies","router_id":"$vpc_id","internal_network_id":"$subnet_id","spec":"1"}}`), "nat_gateway.id")
	b.example("nat.UpdateNatGateway", `{"nat_gateway":{}}`)
	b.keep("snat_rule_id", b.example("nat.CreateNatGatewaySnatRule", `{"snat_rule":{"nat_gateway_id":"$nat_gateway_id","network_id":"$subnet_id","floating_ip_id":"$publicip_id"}}`), "snat_rule.id")
	b.keep("eip3", b.must("vpc.CreatePublicip", eip), "publicip.id")
	b.example("nat.CreateNatGatewaySnatRule", `{"snat_rule":{"nat_gateway_id":"$nat_gateway_id","cidr":"10.9.0.0/24","source_type":1,"floating_ip_id":"$eip3"}}`)
	b.example("nat.UpdateNatGatewaySnatRule", `{"snat_rule":{"nat_gateway_id":"$nat_gateway_id"}}`)
	b.keep("eip2", b.must("vpc.CreatePublicip", eip), "publicip.id")
	b.keep("dnat_rule_id", b.example("nat.CreateNatGatewayDnatRule", `{"dnat_rule":{"nat_gateway_id":"$nat_gateway_id","private_ip":"192.168.1.20","internal_service_port":80,"floating_ip_id":"$eip2","external_service_port":80,"protocol":"tcp"}}`), "dnat_rule.id")
	b.keep("port", b.must("vpc.ListPorts", ""), "ports.0.id")
	b.keep("eip4", b.must("vpc.CreatePublicip", eip), "publicip.id")
	b.example("nat.CreateNatGatewayDnatRule", `{"dnat_rule":{"nat_gateway_id":"$nat_gateway_id","port_id":"$port","internal_service_port":80,"floating_ip_id":"$eip4","external_service_port":80,"protocol":"tcp"}}`)
	b.example("nat.BatchCreateNatGatewayDnatRules", `{"dnat_rules":[{"nat_gateway_id":"$nat_gateway_id","port_id":"$port","internal_service_port":81,"floating_ip_id":"$eip4","external_service_port":81,"protocol":"tcp"}]}`)
	b.example("nat.UpdateNatGatewayDnatRule", `{"dnat_rule":{"nat_gateway_id":"$nat_gateway_id"}}`)
	b.example("nat.BatchCreateNatGatewayDnatRules", `{"dnat_rules":[{"nat_gateway_id":"$nat_gateway_id","private_ip":"192.168.1.21","internal_service_port":81,"floating_ip_id":"$eip2","external_service_port":81,"protocol":"tcp"}]}`)

	b.keep("gateway_id", b.example("nat.CreatePrivateNat", `{"gateway":{"name":"bodies","downlink_vpcs":[{"virsubnet_id":"$subnet_id"}]}}`), "gateway.id")
	b.example("nat.UpdatePrivateNat", `{"gateway":{}}`)
	b.keep("transit_vpc", b.must("vpc.CreateVpc", `{"vpc":{"name":"transit","cidr":"10.0.0.0/16"}}`), "vpc.id")
	b.keep("transit_net", b.must("vpc.CreateSubnet", `{"subnet":{"name":"transit","cidr":"10.0.1.0/24","gateway_ip":"10.0.1.1","vpc_id":"$transit_vpc"}}`), "subnet.id")
	b.keep("transit_subnet_id", b.example("nat.CreateTransitSubnet", `{"transit_subnet":{"name":"bodies","virsubnet_id":"$transit_net","virsubnet_project_id":"$project_id"}}`), "transit_subnet.id")
	b.example("nat.UpdateTransitSubnet", `{"transit_subnet":{}}`)
	b.keep("transit_ip_id", b.example("nat.CreateTransitIp", `{"transit_ip":{"virsubnet_id":"$transit_net"}}`), "transit_ip.id")
	b.keep("snat_rule_id", b.example("nat.CreatePrivateSnat", `{"snat_rule":{"gateway_id":"$gateway_id","virsubnet_id":"$subnet_id","transit_ip_ids":["$transit_ip_id"]}}`), "snat_rule.id")
	b.example("nat.UpdatePrivateSnat", `{"snat_rule":{}}`)
	b.keep("transit_ip3", b.must("nat.CreateTransitIp", `{"transit_ip":{"virsubnet_id":"$transit_net"}}`), "transit_ip.id")
	b.example("nat.CreatePrivateSnat", `{"snat_rule":{"gateway_id":"$gateway_id","cidr":"192.168.1.128/28","transit_ip_ids":["$transit_ip3"]}}`)
	b.keep("transit_ip2", b.must("nat.CreateTransitIp", `{"transit_ip":{"virsubnet_id":"$transit_net"}}`), "transit_ip.id")
	b.keep("dnat_rule_id", b.example("nat.CreatePrivateDnat", `{"dnat_rule":{"gateway_id":"$gateway_id","transit_ip_id":"$transit_ip2","private_ip_address":"192.168.1.30"}}`), "dnat_rule.id")
	b.keep("transit_ip4", b.must("nat.CreateTransitIp", `{"transit_ip":{"virsubnet_id":"$transit_net"}}`), "transit_ip.id")
	b.example("nat.CreatePrivateDnat", `{"dnat_rule":{"gateway_id":"$gateway_id","transit_ip_id":"$transit_ip4","network_interface_id":"$port"}}`)
	b.example("nat.UpdatePrivateDnat", `{"dnat_rule":{}}`)

	tagExamples(b, "nat.CreateNatGatewayTag", "nat.BatchCreateDeleteNatGatewayTag", "nat.ListNatGatewayByTag")
	tagExamples(b, "vpc.CreateNatGatewayTag", "vpc.BatchCreateDeleteNatGatewayTag", "vpc.ListNatGatewayByTag")
	b.vars["resource_id"] = b.vars["gateway_id"]
	tagExamples(b, "nat.CreatePrivateNatTag", "nat.BatchCreateDeletePrivateNatTags", "nat.ListPrivateNatsByTags")
	b.vars["resource_id"] = b.vars["transit_ip_id"]
	tagExamples(b, "nat.CreateTransitIpTag", "nat.BatchCreateDeleteTransitIpTags", "nat.ListTransitIpsByTags")
	b.vars["resource_id"] = b.vars["transit_subnet_id"]
	tagExamples(b, "nat.CreateTransitSubnetTag", "nat.BatchCreateDeleteTransitSubnetTags", "nat.ListTransitSubnetsByTags")
}

func elbExamples(b *bodyBench) {
	flavors, _ := b.must("elb.ListFlavors", "")["flavors"].([]any)
	for _, f := range flavors {
		if f, ok := f.(map[string]any); ok {
			b.vars["flavor_"+strings.ToLower(fmt.Sprint(f["type"]))] = fmt.Sprint(f["id"])
		}
	}
	b.example("elb.CreateLoadBalancer", `{"loadbalancer":{"l4_flavor_id":"$flavor_l4","vip_subnet_cidr_id":"$subnet_cidr_id","availability_zone_list":["ap-southeast-1a"]}}`)
	b.keep("loadbalancer_id", b.example("elb.CreateLoadBalancer", `{"loadbalancer":{"l7_flavor_id":"$flavor_l7","vip_subnet_cidr_id":"$subnet_cidr_id","availability_zone_list":["ap-southeast-1a"]}}`), "loadbalancer.id")
	b.example("elb.UpdateLoadBalancer", `{"loadbalancer":{}}`)
	b.example("elb.BatchAddAvailableZones", `{"availability_zone_list":["ap-southeast-1b"]}`)
	b.example("elb.BatchRemoveAvailableZones", `{"availability_zone_list":["ap-southeast-1b"]}`)
	b.keep("listener_id", b.example("elb.CreateListener", `{"listener":{"loadbalancer_id":"$loadbalancer_id","protocol":"HTTP","protocol_port":80}}`), "listener.id")
	b.keep("lb_l4", b.must("elb.CreateLoadBalancer", `{"loadbalancer":{"l4_flavor_id":"$flavor_l4","ip_target_enable":true,"vip_subnet_cidr_id":"$subnet_cidr_id","availability_zone_list":["ap-southeast-1a"]}}`), "loadbalancer.id")
	b.example("elb.CreateListener", `{"listener":{"loadbalancer_id":"$lb_l4","protocol":"TCP","port_ranges":[{"start_port":1000,"end_port":1010}]}}`)
	b.example("elb.UpdateListener", `{"listener":{}}`)
	b.keep("pool_id", b.example("elb.CreatePool", `{"pool":{"protocol":"HTTP","lb_algorithm":"ROUND_ROBIN","loadbalancer_id":"$loadbalancer_id"}}`), "pool.id")
	b.example("elb.CreatePool", `{"pool":{"protocol":"TCP","lb_algorithm":"ROUND_ROBIN","type":"instance","vpc_id":"$vpc_id"}}`)
	b.example("elb.UpdatePool", `{"pool":{}}`)
	b.keep("member_id", b.example("elb.CreateMember", `{"member":{"address":"192.168.1.40","protocol_port":80,"subnet_cidr_id":"$subnet_cidr_id"}}`), "member.id")
	b.vars["http_pool"] = b.vars["pool_id"]
	b.keep("pool_id", b.must("elb.CreatePool", `{"pool":{"protocol":"TCP","lb_algorithm":"ROUND_ROBIN","loadbalancer_id":"$lb_l4"}}`), "pool.id")
	b.example("elb.CreateMember", `{"member":{"address":"192.168.2.50","protocol_port":80}}`)
	b.vars["pool_id"] = b.vars["http_pool"]
	b.example("elb.UpdateMember", `{"member":{}}`)
	b.keep("healthmonitor_id", b.example("elb.CreateHealthMonitor", `{"healthmonitor":{"pool_id":"$pool_id","type":"HTTP","delay":5,"timeout":3,"max_retries":3}}`), "healthmonitor.id")
	b.example("elb.UpdateHealthMonitor", `{"healthmonitor":{}}`)
	certPEM, keyPEM := elbSelfSignedPEM(b.t)
	quote := func(s string) string {
		raw, err := json.Marshal(s)
		if err != nil {
			b.t.Fatal(err)
		}
		return string(raw)
	}
	b.keep("certificate_id", b.example("elb.CreateCertificate", `{"certificate":{"certificate":`+quote(certPEM)+`,"private_key":`+quote(keyPEM)+`}}`), "certificate.id")
	caPEM, _ := elbCertificatePEM(b.t, true)
	b.example("elb.CreateCertificate", `{"certificate":{"type":"client","certificate":`+quote(caPEM)+`}}`)
	b.example("elb.UpdateCertificate", `{"certificate":{}}`)
	b.keep("l7policy_id", b.example("elb.CreateL7Policy", `{"l7policy":{"action":"REDIRECT_TO_POOL","listener_id":"$listener_id","redirect_pool_id":"$pool_id"}}`), "l7policy.id")
	b.keep("listener2", b.must("elb.CreateListener", `{"listener":{"loadbalancer_id":"$loadbalancer_id","protocol":"HTTP","protocol_port":81}}`), "listener.id")
	b.must("elb.UpdateListener", `{"listener":{"enhance_l7policy_enable":true}}`)
	b.example("elb.CreateL7Policy", `{"l7policy":{"action":"FIXED_RESPONSE","listener_id":"$listener_id","fixed_response_config":{"status_code":"200"}}}`)
	b.example("elb.CreateL7Policy", `{"l7policy":{"action":"REDIRECT_TO_URL","listener_id":"$listener_id","redirect_url_config":{"status_code":"301"}}}`)
	b.example("elb.UpdateL7Policy", `{"l7policy":{}}`)
	b.keep("l7rule_id", b.example("elb.CreateL7Rule", `{"rule":{"type":"PATH","compare_type":"EQUAL_TO","value":"/a"}}`), "rule.id")
	b.example("elb.CreateL7Rule", `{"rule":{"type":"HEADER","compare_type":"EQUAL_TO","conditions":[{"key":"X-Env","value":"canary"}]}}`)
	b.example("elb.UpdateL7Rule", `{"rule":{}}`)
	b.keep("ipgroup_id", b.example("elb.CreateIpGroup", `{"ipgroup":{"ip_list":[{"ip":"192.168.0.1"}]}}`), "ipgroup.id")
	b.example("elb.UpdateIpGroup", `{"ipgroup":{}}`)
	b.keep("security_policy_id", b.example("elb.CreateSecurityPolicy", `{"security_policy":{"protocols":["TLSv1.2"],"ciphers":["ECDHE-RSA-AES256-GCM-SHA384"]}}`), "security_policy.id")
	b.example("elb.UpdateSecurityPolicy", `{"security_policy":{}}`)
	tagExamples(b, "elb.CreateLoadbalancerTag", "elb.ChangeLoadbalancerTags", "elb.ListLoadbalancersByTags")
	tagExamples(b, "elb.CreateListenerTag", "elb.ChangeListenerTags", "elb.ListListenersByTags")
}

func kmsExamples(b *bodyBench) {
	b.keep("key_id", b.example("kms.CreateKey", `{"key_alias":"bodies"}`), "key_info.key_id")
	keep := func(name, alias, spec, usage string) {
		b.keep(name, b.must("kms.CreateKey", `{"key_alias":"`+alias+`","key_spec":"`+spec+`","key_usage":"`+usage+`"}`), "key_info.key_id")
	}
	keep("rsa", "bodies-rsa", "RSA_2048", "SIGN_VERIFY")
	keep("mac", "bodies-mac", "HMAC_256", "GENERATE_VERIFY_MAC")
	for _, op := range []string{"ListKeys", "ListRetirableGrants"} {
		b.example("kms."+op, `{}`)
	}
	for _, op := range []string{
		"ListKeyDetail", "DisableKey", "EnableKey", "EnableKeyRotation", "ShowKeyRotationStatus",
		"DisableKeyRotation", "ListGrants",
	} {
		b.example("kms."+op, `{"key_id":"$key_id"}`)
	}
	b.must("kms.EnableKeyRotation", `{"key_id":"$key_id"}`)
	b.example("kms.UpdateKeyRotationInterval", `{"key_id":"$key_id","rotation_interval":30}`)
	b.example("kms.UpdateKeyAlias", `{"key_id":"$key_id","key_alias":"bodies-2"}`)
	b.example("kms.UpdateKeyDescription", `{"key_id":"$key_id","key_description":"d"}`)
	b.keep("cipher", b.example("kms.EncryptData", `{"key_id":"$key_id","plain_text":"hello"}`), "cipher_text")
	b.example("kms.DecryptData", `{"cipher_text":"$cipher"}`)
	b.example("kms.CreateDatakey", `{"key_id":"$key_id"}`)
	b.example("kms.CreateDatakeyWithoutPlaintext", `{"key_id":"$key_id"}`)
	key := bytes.Repeat([]byte{0xab}, sha256.Size)
	digest := sha256.Sum256(key)
	b.vars["hash"] = base64.StdEncoding.EncodeToString(digest[:])
	b.vars["datakey"] = hex.EncodeToString(append(key, digest[:]...))
	b.keep("cipher", b.example("kms.EncryptDatakey", `{"key_id":"$key_id","plain_text":"$datakey","datakey_plain_length":"32"}`), "cipher_text")
	b.example("kms.DecryptDatakey", `{"key_id":"$key_id","cipher_text":"$cipher","datakey_cipher_length":"32"}`)
	b.example("kms.CreateRandom", `{"random_data_length":"512"}`)
	b.keep("signature", b.example("kms.CreateSign", `{"key_id":"$rsa","message":"$hash","signing_algorithm":"RSASSA_PSS_SHA_256"}`), "signature")
	b.example("kms.ValidateSignature", `{"key_id":"$rsa","message":"$hash","signature":"$signature","signing_algorithm":"RSASSA_PSS_SHA_256"}`)
	b.example("kms.ShowPublicKey", `{"key_id":"$rsa"}`)
	b.keep("macvalue", b.example("kms.GenerateMac", `{"key_id":"$mac","mac_algorithm":"HMAC_SHA_256","message":"aGVsbG8="}`), "mac")
	b.example("kms.VerifyMac", `{"key_id":"$mac","mac_algorithm":"HMAC_SHA_256","message":"aGVsbG8=","mac":"$macvalue"}`)
	grant := `{"key_id":"$key_id","grantee_principal":"$project_id","operations":["describe-key"]}`
	b.keep("grant", b.example("kms.CreateGrant", grant), "grant_id")
	b.example("kms.CancelGrant", `{"key_id":"$key_id","grant_id":"$grant"}`)
	b.keep("grant", b.must("kms.CreateGrant", grant), "grant_id")
	b.example("kms.CancelSelfGrant", `{"key_id":"$key_id","grant_id":"$grant"}`)
	tagExamples(b, "kms.CreateKmsTag", "kms.BatchCreateKmsTags", "kms.ListKmsByTags")
	b.example("kms.DeleteKey", `{"key_id":"$rsa","pending_days":"7"}`)
	b.example("kms.CancelKeyDeletion", `{"key_id":"$rsa"}`)
}

func csmsExamples(b *bodyBench) {
	b.keep("secret_id", b.example("kms.CreateSecret", `{"name":"bodies","secret_string":"s"}`), "secret.id")
	b.example("kms.CreateSecret", `{"name":"bodies-binary","secret_binary":"cw=="}`)
	b.vars["secret_name"] = "bodies"
	b.example("kms.UpdateSecret", `{}`)
	b.keep("version_id", b.example("kms.CreateSecretVersion", `{"secret_string":"s2"}`), "version_metadata.id")
	b.example("kms.CreateSecretVersion", `{"secret_binary":"cw=="}`)
	b.example("kms.UpdateVersion", `{"expire_time":4102444800000}`)
	b.vars["stage_name"] = "bodies"
	b.example("kms.UpdateSecretStage", `{"version_id":"$version_id"}`)
	b.example("kms.GenerateRandomPassword", `{}`)
	tagExamples(b, "kms.CreateSecretTag", "kms.BatchCreateOrDeleteTags", "kms.ListResourceInstances")
	b.keep("blob", b.must("kms.DownloadSecretBlob", ""), "secret_blob")
	b.example("kms.DeleteSecretForSchedule", `{}`)
	b.must("kms.DeleteSecret", "")
	b.example("kms.UploadSecretBlob", `{"secret_blob":"$blob"}`)
}

func kpsExamples(b *bodyBench) {
	b.keep("private_key", b.example("kms.CreateKeypair", `{"keypair":{"name":"bodies"}}`), "keypair.private_key")
	b.vars["private_key"] = strings.ReplaceAll(b.vars["private_key"], "\n", `\n`)
	b.vars["keypair_name"] = "bodies"
	b.keep("public_key", b.must("kms.CreateKeypair", `{"keypair":{"name":"bodies-public"}}`), "keypair.public_key")
	b.vars["public_key"] = strings.TrimSpace(b.vars["public_key"])
	b.example("kms.CreateKeypair", `{"keypair":{"name":"bodies-import","public_key":"$public_key"}}`, "keypair.public_key")
	b.example("kms.UpdateKeypairDescription", `{"keypair":{"description":"d"}}`)
	b.example("kms.ImportPrivateKey", `{"keypair":{"name":"bodies","key_protection":{"private_key":"$private_key","encryption":{"type":"default"}}}}`)
	b.example("kms.ExportPrivateKey", `{"keypair":{"name":"bodies"}}`)
	b.example("kms.BatchExportPrivateKey", `[{"keypair":{"name":"bodies"}}]`)
	b.example("kms.BatchImportKeypair", `[{"keypair":{"name":"bodies-batch"}}]`)
	b.example("kms.AssociateKeypair", `{"keypair_name":"bodies","server":{"id":"$server_id"}}`)
	b.example("kms.BatchAssociateKeypair", `{"batch_keypairs":[{"keypair_name":"bodies","server":{"id":"$server_id"}}]}`)
	b.example("kms.DisassociateKeypair", `{"server":{"id":"$server_id"}}`)
}

func iamExamples(b *bodyBench) {
	b.vars["domain_id"] = b.account.ID
	const password = "Bodies-pw-7Q"
	b.example("iam.CreateUser", `{"user":{"name":"bodies-a","domain_id":"$domain_id"}}`)
	b.example("iam.KeystoneCreateUser", `{"user":{"name":"bodies-b"}}`)
	b.keep("user_id", b.must("iam.KeystoneCreateUser", `{"user":{"name":"bodies-c","password":"`+password+`"}}`), "user.id")
	b.example("iam.UpdateUser", `{"user":{}}`)
	b.example("iam.KeystoneUpdateUserByAdmin", `{"user":{}}`)
	b.example("iam.UpdateLoginProtect", `{"login_protect":{"enabled":false,"verification_method":"email"}}`)
	b.principal.UserID, b.principal.UserName = b.vars["user_id"], "bodies-c"
	b.example("iam.UpdateUserInformation", `{"user":{}}`)
	login := func(pw string) string {
		return `{"auth":{"identity":{"methods":["password"],"password":{"user":{"id":"$user_id","password":"` + pw + `"}}}}}`
	}
	b.example("iam.KeystoneCreateUserToken", login(password))
	b.vars["token"] = b.send("iam.KeystoneCreateUserToken", []byte(b.expand(login(password)))).res.Header().Get("X-Subject-Token")
	b.example("iam.KeystoneCreateUserToken", `{"auth":{"identity":{"methods":["token"],"token":{"id":"$token"}}}}`)
	b.example("iam.KeystoneCreateUserToken", `{"auth":{"identity":{"methods":["token"],"token":{"id":"$token"}},"scope":{"project":{"id":"$project_id"}}}}`, "auth.scope", "auth.scope.project")
	b.example("iam.KeystoneUpdateUserPassword", `{"user":{"password":"`+password+`-2","original_password":"`+password+`"}}`)

	b.keep("group_id", b.example("iam.KeystoneCreateGroup", `{"group":{"name":"bodies"}}`), "group.id")
	b.example("iam.KeystoneUpdateGroup", `{"group":{}}`)
	b.keep("access_key", b.example("iam.CreatePermanentAccessKey", `{"credential":{"user_id":"$user_id"}}`), "credential.access")
	b.example("iam.UpdatePermanentAccessKey", `{"credential":{}}`)
	b.example("iam.CreateTemporaryAccessKey", `{"auth":{"identity":{"methods":["token"]}}}`)
	const role = `{"role":{"display_name":"Bodies","type":"AX","policy":{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["obs:bucket:GetBucketAcl"]}]}}}`
	b.keep("role_id", b.example("iam.CreateCloudServiceCustomPolicy", role), "role.id")
	b.example("iam.UpdateCloudServiceCustomPolicy", `{"role":{}}`)
	b.keep("agency_id", b.example("iam.CreateAgency", `{"agency":{"name":"bodies","domain_id":"$domain_id","trust_domain_id":"$domain_id"}}`), "agency.id")
	b.example("iam.CreateAgency", `{"agency":{"name":"bodies-n","domain_id":"$domain_id","trust_domain_name":"`+b.account.Name+`"}}`)
	b.example("iam.UpdateAgency", `{"agency":{}}`)
	b.example("iam.CreateTemporaryAccessKey", `{"auth":{"identity":{"methods":["assume_role"],"assume_role":{"agency_name":"bodies","domain_id":"$domain_id"}}}}`)
	b.example("iam.AssociateRoleToAgencyOnEnterpriseProject", `{"role_assignments":[{"agency_id":"$agency_id","enterprise_project_id":"0","role_id":"$role_id"}]}`)
	b.example("iam.RevokeRoleFromAgencyOnEnterpriseProject", `{"role_assignments":[{"agency_id":"$agency_id","enterprise_project_id":"0","role_id":"$role_id"}]}`)

	b.keep("user_id", b.example("iam.CreateUserV5", `{"name":"bodies-v5"}`), "user.user_id")
	b.example("iam.UpdateUserV5", `{}`)
	b.keep("access_key_id", b.must("iam.CreateAccessKeyV5", ""), "access_key.access_key_id")
	b.example("iam.UpdateAccessKeyV5", `{"status":"inactive"}`)
	b.keep("group_id", b.example("iam.CreateGroupV5", `{"group_name":"bodies-v5"}`), "group.group_id")
	b.example("iam.UpdateGroupV5", `{}`)
	b.example("iam.AddUserToGroupV5", `{"user_id":"$user_id"}`)
	b.example("iam.RemoveUserFromGroupV5", `{"user_id":"$user_id"}`)
	const document = `"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"vpc:vpcs:list\"]}]}"`
	b.keep("policy_id", b.example("iam.CreatePolicyV5", `{"policy_name":"bodies","policy_document":`+document+`}`), "policy.policy_id")
	b.example("iam.UpdatePolicyV5", `{"description":"d"}`)
	b.example("iam.CreatePolicyVersionV5", `{"policy_document":`+document+`}`)
	const trust = `"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"sts:agencies:assume\"],\"Principal\":{\"IAM\":[\"$domain_id\"]}}]}"`
	b.keep("agency_id", b.example("iam.CreateAgencyV5", `{"agency_name":"bodies-v5","trust_policy":`+trust+`}`), "agency.agency_id")
	b.example("iam.UpdateAgencyV5", `{}`)
	b.example("iam.UpdateTrustPolicyV5", `{"trust_policy":`+trust+`}`)
	b.example("iam.CreateServiceLinkedAgencyV5", `{"service_principal":"service.RDS"}`)
	for _, op := range []string{"iam.Attach%PolicyV5", "iam.Detach%PolicyV5"} {
		b.example(strings.Replace(op, "%", "User", 1), `{"user_id":"$user_id"}`)
		b.example(strings.Replace(op, "%", "Group", 1), `{"group_id":"$group_id"}`)
		b.example(strings.Replace(op, "%", "Agency", 1), `{"agency_id":"$agency_id"}`)
	}

	b.example("sts.AssumeAgency", `{"agency_urn":"iam::$domain_id:agency:bodies-v5","agency_session_name":"bodies"}`)
	b.example("sts.AssumeAgency", `{"agency_urn":"iam::$domain_id:agency:bodies-v5","agency_session_name":"bodies","tags":[{}]}`, "tags")
	// A denial has a message to decode.
	b.grants = noGrants{}
	denied := b.send("kms.ListKeys", []byte(`{}`))
	b.grants = allGrants{}
	var denial map[string]any
	if err := json.Unmarshal(denied.res.Body.Bytes(), &denial); err != nil {
		b.t.Fatal(err)
	}
	b.keep("encoded", denial, "encoded_authorization_message")
	b.example("sts.DecodeAuthorizationMessage", `{"encoded_message":"$encoded"}`)
}

func ctsExamples(b *bodyBench) {
	b.bucket("bodies-traced")
	b.example("cts.CreateTracker", `{"tracker_type":"data","tracker_name":"bodies","data_bucket":{"data_bucket_name":"bodies-traced","data_event":["WRITE"]}}`)
	b.example("cts.UpdateTracker", `{"tracker_type":"data","tracker_name":"bodies"}`)
	b.example("cts.UpdateTracker", `{"tracker_type":"system"}`)
	b.example("cts.UpdateTracker", `{"tracker_type":"system","obs_info":{},"management_event_selector":{}}`, "obs_info", "management_event_selector")
	b.example("cts.UpdateTracker", `{"tracker_type":"data","tracker_name":"bodies","data_bucket":{}}`, "data_bucket")
	b.query = "?tracker_type=system"
	b.must("cts.DeleteTracker", "")
	b.query = ""
	b.example("cts.CreateTracker", `{"tracker_type":"system"}`)
	b.query = "?tracker_type=system"
	b.must("cts.DeleteTracker", "")
	b.query = ""
	b.example("cts.CreateTracker", `{"tracker_type":"system","obs_info":{},"management_event_selector":{}}`, "obs_info", "management_event_selector")
	b.example("cts.UpdateConfiguration", `{"is_sync_global_trace":true,"is_support_read_only":false}`)
	b.example("cts.CheckObsBuckets", `{"buckets":[{"bucket_name":"bodies-traced","bucket_location":"ap-southeast-1"}]}`)
	b.keep("notification", b.example("cts.CreateNotification", `{"notification_name":"bodies","operation_type":"complete"}`), "notification_id")
	b.example("cts.CreateNotification", `{"notification_name":"bodies_custom","operation_type":"customized","operations":[{"service_type":"VPC","resource_type":"vpc","trace_names":["createVpc"]}]}`)
	b.example("cts.CreateNotification", `{"notification_name":"bodies_all","operation_type":"complete","notify_user_list":[{"user_group":"g"}],"filter":{"condition":"AND","rule":["code = 200"]}}`, "notify_user_list", "filter")
	b.example("cts.UpdateNotification", `{"notification_id":"$notification","notification_name":"bodies","operation_type":"complete","status":"enabled"}`)
	b.example("cts.UpdateNotification", `{"notification_id":"$notification","notification_name":"bodies","operation_type":"customized","status":"enabled","operations":[{"service_type":"VPC","resource_type":"vpc","trace_names":["createVpc"]}]}`)
	trackers, _ := b.must("cts.ListTrackers", "")["trackers"].([]any)
	b.keep("resource_id", map[string]any{"trackers": trackers}, "trackers.0.id")
	b.example("cts.AddResourceTag", `{"tag":{"key":"k"}}`)
	b.example("cts.BatchCreateResourceTags", `{"tags":[{"key":"k"}]}`)
	b.example("cts.BatchDeleteResourceTags", `{"tags":[{"key":"k"}]}`)
	b.example("cts.ListFilterResources", `{}`)
	b.example("cts.ListFilterResources", `{"tags":[{"key":"k"}],"matches":[{"key":"resource_name"}]}`, "tags", "matches")
	b.example("cts.ListCountResources", `{}`)
	b.example("cts.ListCountResources", `{"tags":[{"key":"k"}],"matches":[{"key":"resource_name"}]}`, "tags", "matches")
}

func smnExamples(b *bodyBench) {
	b.keep("topic_urn", b.example("smn.CreateTopic", `{"name":"bodies"}`), "topic_urn")
	b.example("smn.UpdateTopic", `{}`)
	b.vars["name"] = "introduction"
	b.example("smn.UpdateTopicAttribute", `{}`)
	b.keep("subscription_urn", b.example("smn.AddSubscription", `{"protocol":"email","endpoint":"a@example.com"}`), "subscription_urn")
	b.example("smn.UpdateSubscription", `{}`)
	b.keep("message_template_id", b.example("smn.CreateMessageTemplate", `{"message_template_name":"bodies","content":"c"}`), "message_template_id")
	b.example("smn.UpdateMessageTemplate", `{"content":"c2"}`)
	b.example("smn.PublishMessage", `{"message":"m"}`)
	b.example("smn.PublishMessage", `{"message_structure":"{\"default\":\"m\"}"}`)
	b.example("smn.PublishMessage", `{"message_template_name":"bodies","tags":{"who":"you"}}`)
	b.example("smn.PublishMessage", `{"message":"m","message_attributes":[{"name":"smn_protocol","type":"PROTOCOL","values":["email"]}]}`, "message_attributes")
	b.example("smn.PublishMessage", `{"message":"m","message_attributes":[{"name":"tag","type":"STRING","value":"v"}]}`, "message_attributes")
	b.vars["resource_type"] = "smn_topic"
	b.keep("resource_id", b.must("smn.ListTopicDetails", ""), "topic_id")
	tagExamples(b, "smn.CreateResourceTag", "smn.BatchCreateOrDeleteResourceTags", "")

	tracker := `{"channel":{%},"selector":{"all_supported":true,"resource_types":[]},"agency_name":"bodies"}`
	b.example("rms.CreateTrackerConfig", strings.Replace(tracker, "%", `"obs":{"bucket_name":"bodies-traced","region_id":"ap-southeast-1"}`, 1))
	b.example("rms.CreateTrackerConfig", strings.Replace(tracker, "%", `"smn":{"region_id":"ap-southeast-1","project_id":"$project_id","topic_urn":"$topic_urn"}`, 1))
}
