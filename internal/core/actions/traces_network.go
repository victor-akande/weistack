package actions

// Network traces: VPC, EIP and NAT. Names and resource types are copied
// from Huawei's CTS pages (the VPC page, which also lists EIP and
// bandwidth, and the NAT page), with their irregular spelling:
// createSecurity-group, modifyVpc, listSnatRule. The Chinese pages give
// the resource types (vpc, subnet, eip), which the English ones
// capitalise.
//
// EIP and bandwidth routes are served under authz service "vpc", as is
// the VPC endpoint. NAT's public gateway tag routes, also mounted on the
// VPC endpoint (nat/vpcext.go), are served under "nat" there too, so one
// set of entries covers both endpoints.

func init() {
	vpc, nat := netService("vpc"), netService("nat")
	registerTraces(
		// VPCs and subnets. Huawei lists these reads (in some regions).
		vpc.write("CreateVpc", "createVpc", "vpc"),
		vpc.read("ListVpcs", "listVpcs", "vpc"),
		vpc.read("ShowVpc", "showVpc", "vpc"),
		vpc.write("UpdateVpc", "modifyVpc", "vpc"),
		vpc.write("DeleteVpc", "deleteVpc", "vpc"),
		vpc.read("ListVpcsV3", "listVpcs", "vpc"),
		vpc.read("ShowVpcV3", "showVpc", "vpc"),
		vpc.write("CreateSubnet", "createSubnet", "subnet"),
		vpc.read("ListSubnets", "listSubnets", "subnet"),
		vpc.read("ShowSubnet", "showSubnet", "subnet"),
		vpc.write("UpdateSubnet", "modifySubnet", "subnet"),
		vpc.write("DeleteSubnet", "deleteSubnet", "subnet"),
		vpc.read("ListPorts", "listPorts", "ports"),
		vpc.read("ShowPort", "showPort", "ports"),

		// Security groups and rules: Huawei does not tell v1 from v3.
		vpc.write("CreateSecurityGroupV1", "createSecurity-group", "security_groups"),
		vpc.read("ListSecurityGroupsV1", "listSecurity-groups", "security_groups"),
		vpc.read("ShowSecurityGroupV1", "showSecurity-group", "security_groups"),
		vpc.write("DeleteSecurityGroupV1", "deleteSecurity-group", "security_groups"),
		vpc.write("CreateSecurityGroup", "createSecurity-group", "security_groups"),
		vpc.read("ListSecurityGroups", "listSecurity-groups", "security_groups"),
		vpc.read("ShowSecurityGroup", "showSecurity-group", "security_groups"),
		vpc.write("UpdateSecurityGroup", "updateSecurity-group", "security_groups"),
		vpc.write("DeleteSecurityGroup", "deleteSecurity-group", "security_groups"),
		vpc.write("CreateSecurityGroupRuleV1", "createSecurity-group-rule", "security-group-rules"),
		vpc.read("ListSecurityGroupRulesV1", "listSecurity-group-rules", "security-group-rules"),
		vpc.read("ShowSecurityGroupRuleV1", "showSecurity-group-rule", "security-group-rules"),
		vpc.write("DeleteSecurityGroupRuleV1", "deleteSecurity-group-rule", "security-group-rules"),
		vpc.write("CreateSecurityGroupRule", "createSecurity-group-rule", "security-group-rules"),
		vpc.read("ListSecurityGroupRules", "listSecurity-group-rules", "security-group-rules"),
		vpc.read("ShowSecurityGroupRule", "showSecurity-group-rule", "security-group-rules"),
		vpc.write("DeleteSecurityGroupRule", "deleteSecurity-group-rule", "security-group-rules"),

		// VPC tags and quotas Huawei does not list.
		vpc.derived("CreateVpcResourceTag", "createVpcResourceTag", "vpc"),
		vpc.derivedRead("ShowVpcTags", "showVpcTags", "vpc"),
		vpc.derived("DeleteVpcTag", "deleteVpcTag", "vpc"),
		vpc.derived("BatchCreateVpcTags", "batchCreateVpcTags", "vpc"),
		vpc.derived("BatchDeleteVpcTags", "batchDeleteVpcTags", "vpc"),
		vpc.derivedRead("ListVpcsByTags", "listVpcsByTags", "vpc"),
		vpc.derivedRead("ListVpcTags", "listVpcTags", "vpc"),
		vpc.derived("CreateSubnetTag", "createSubnetTag", "subnet"),
		vpc.derivedRead("ShowSubnetTags", "showSubnetTags", "subnet"),
		vpc.derived("DeleteSubnetTag", "deleteSubnetTag", "subnet"),
		vpc.derived("BatchCreateSubnetTags", "batchCreateSubnetTags", "subnet"),
		vpc.derived("BatchDeleteSubnetTags", "batchDeleteSubnetTags", "subnet"),
		vpc.derivedRead("ListSubnetsByTags", "listSubnetsByTags", "subnet"),
		vpc.derivedRead("ListSubnetTags", "listSubnetTags", "subnet"),
		vpc.derived("CreateSecurityGroupTag", "createSecurityGroupTag", "security_groups"),
		vpc.derivedRead("ShowSecurityGroupTags", "showSecurityGroupTags", "security_groups"),
		vpc.derived("DeleteSecurityGroupTag", "deleteSecurityGroupTag", "security_groups"),
		vpc.derived("BatchCreateSecurityGroupTags", "batchCreateSecurityGroupTags", "security_groups"),
		vpc.derived("BatchDeleteSecurityGroupTags", "batchDeleteSecurityGroupTags", "security_groups"),
		vpc.derivedRead("ListSecurityGroupsByTags", "listSecurityGroupsByTags", "security_groups"),
		vpc.derivedRead("ListSecurityGroupTags", "listSecurityGroupTags", "security_groups"),
		vpc.derivedRead("ShowQuota", "showQuota", "quota"),
		vpc.derivedRead("ShowQuotaV3", "showQuotaV3", "quota"),

		// EIP v1. The update's name depends on its body: setting port_id
		// binds (BindPublicip); clearing it, or an empty publicip,
		// unbinds (UnbindPublicip); an update of the alias or IP version
		// alone keeps UpdatePublicip, which Huawei does not name.
		vpc.write("CreatePublicip", "createEip", "eip"),
		vpc.write("BindPublicip", "bindEip", "eip"),
		vpc.write("UnbindPublicip", "unbindEip", "eip"),
		vpc.derived("UpdatePublicip", "updatePublicip", "eip"),
		vpc.write("DeletePublicip", "deleteEip", "eip"),
		vpc.derivedRead("ListPublicips", "listPublicips", "eip"),
		vpc.derivedRead("ShowPublicip", "showPublicip", "eip"),

		// Bandwidths. Huawei's one "Modifying a bandwidth" trace covers
		// both updates; shared bandwidths are not listed.
		vpc.write("UpdateBandwidth", "modifyBandwidth", "bandwidth"),
		vpc.write("UpdatePrePaidBandwidth", "modifyBandwidth", "bandwidth"),
		vpc.derived("CreateSharedBandwidth", "createSharedBandwidth", "bandwidth"),
		vpc.derived("DeleteSharedBandwidth", "deleteSharedBandwidth", "bandwidth"),
		vpc.derived("AddPublicipsIntoSharedBandwidth", "addPublicipsIntoSharedBandwidth", "bandwidth"),
		vpc.derived("RemovePublicipsFromSharedBandwidth", "removePublicipsFromSharedBandwidth", "bandwidth"),
		vpc.derivedRead("ListBandwidths", "listBandwidths", "bandwidth"),
		vpc.derivedRead("ShowBandwidth", "showBandwidth", "bandwidth"),

		// EIP tags: none listed. The action route's body picks create
		// or delete.
		vpc.derived("CreatePublicipTag", "createPublicipTag", "eip"),
		vpc.derived("DeletePublicipTag", "deletePublicipTag", "eip"),
		vpc.derived("BatchCreatePublicipTags", "batchCreatePublicipTags", "eip"),
		vpc.derived("BatchDeletePublicipTags", "batchDeletePublicipTags", "eip"),
		vpc.derivedRead("ShowPublicipTags", "showPublicipTags", "eip"),
		vpc.derivedRead("ListPublicipTags", "listPublicipTags", "eip"),
		vpc.derivedRead("ListPublicipsByTags", "listPublicipsByTags", "eip"),

		// EIP v3: Huawei lists binding and unbinding; its resource type
		// is publicip.
		vpc.write("AssociatePublicips", "associateInstance", "publicip"),
		vpc.write("DisassociatePublicips", "disassociateInstance", "publicip"),
		vpc.derived("UpdatePublicipV3", "updatePublicip", "publicip"),
		vpc.derivedRead("ListPublicipsV3", "listPublicips", "publicip"),
		vpc.derivedRead("ShowPublicipV3", "showPublicip", "publicip"),

		// Public NAT gateways. Huawei's table gives the gateway list
		// showSnatRule and the SNAT rule details listSnatRule, which look
		// swapped: the list is listNatGateway, as its other lists are
		// named, and the details showSnatRule.
		nat.write("CreateNatGateway", "createNatGateway", "natgateways"),
		nat.derivedRead("ListNatGateways", "listNatGateway", "natgateways"),
		nat.read("ShowNatGateway", "showNatGateway", "natgateways"),
		nat.write("UpdateNatGateway", "updateNatGateway", "natgateways"),
		nat.write("DeleteNatGateway", "deleteNatGateway", "natgateways"),
		nat.derivedRead("ListNatGatewaySpecs", "listNatGatewaySpecs", "natgateways"),
		nat.derivedRead("ListNatGatewayQuotas", "listNatGatewayQuotas", "quota"),

		nat.write("CreateNatGatewaySnatRule", "createSnatRule", "snatrules"),
		nat.read("ListNatGatewaySnatRules", "listSnatRule", "snatrules"),
		nat.derivedRead("ShowNatGatewaySnatRule", "showSnatRule", "snatrules"),
		nat.write("UpdateNatGatewaySnatRule", "updateSnatRule", "snatrules"),
		nat.write("DeleteNatGatewaySnatRule", "deleteSnatRule", "snatrules"),

		nat.write("CreateNatGatewayDnatRule", "createDnatRule", "dnatrules"),
		nat.derived("BatchCreateNatGatewayDnatRules", "batchCreateNatGatewayDnatRules", "dnatrules"),
		nat.read("ListNatGatewayDnatRules", "listDnatRule", "dnatrules"),
		nat.read("ShowNatGatewayDnatRule", "showDnatRule", "dnatrules"),
		nat.write("UpdateNatGatewayDnatRule", "updateDnatRule", "dnatrules"),
		nat.write("DeleteNatGatewayDnatRule", "deleteDnatRule", "dnatrules"),

		// Public gateway tags: one trace for adding, changing or
		// deleting them, on the v2.0 and v3 paths and the VPC endpoint.
		nat.write("CreateNatGatewayTag", "batchUpdateTags", "tag"),
		nat.write("DeleteNatGatewayTag", "batchUpdateTags", "tag"),
		nat.write("BatchCreateDeleteNatGatewayTag", "batchUpdateTags", "tag"),
		nat.derivedRead("ShowNatGatewayTag", "showNatGatewayTag", "natgateways"),
		nat.derivedRead("ListNatGatewayTag", "listNatGatewayTag", "natgateways"),
		nat.derivedRead("ListNatGatewayByTag", "listNatGatewayByTag", "natgateways"),

		// Private NAT gateways.
		nat.write("CreatePrivateNat", "createPrivateNat", "privateNat"),
		nat.read("ListPrivateNats", "listPrivateNat", "privateNat"),
		nat.read("ShowPrivateNat", "showPrivateNat", "privateNat"),
		nat.write("UpdatePrivateNat", "updatePrivateNat", "privateNat"),
		nat.write("DeletePrivateNat", "deletePrivateNat", "privateNat"),
		nat.derivedRead("ListSpecs", "listSpecs", "privateNat"),

		// Transit subnets (on the Chinese page only) and transit IPs.
		nat.write("CreateTransitSubnet", "createTransitSubnet", "transitSubnet"),
		nat.read("ListTransitSubnet", "listTransitSubnet", "transitSubnet"),
		nat.read("ShowTransitSubnet", "showTransitSubnet", "transitSubnet"),
		nat.write("UpdateTransitSubnet", "updateTransitSubnet", "transitSubnet"),
		nat.write("DeleteTransitSubnet", "deleteTransitSubnet", "transitSubnet"),
		nat.write("CreateTransitIp", "createTransitIp", "transitIp"),
		nat.read("ListTransitIps", "listTransitIp", "transitIp"),
		nat.read("ShowTransitIp", "showTransitIp", "transitIp"),
		nat.write("DeleteTransitIp", "deleteTransitIp", "transitIp"),

		// Private SNAT and DNAT rules.
		nat.write("CreatePrivateSnat", "createPrivateSnatRule", "privateSnatRule"),
		nat.read("ListPrivateSnats", "listPrivateSnatRule", "privateSnatRule"),
		nat.read("ShowPrivateSnat", "showPrivateSnatRule", "privateSnatRule"),
		nat.write("UpdatePrivateSnat", "updatePrivateSnatRule", "privateSnatRule"),
		nat.write("DeletePrivateSnat", "deletePrivateSnatRule", "privateSnatRule"),
		nat.write("CreatePrivateDnat", "createPrivateDnatRule", "privateDnatRule"),
		nat.read("ListPrivateDnats", "listPrivateDnatRule", "privateDnatRule"),
		nat.read("ShowPrivateDnat", "showPrivateDnatRule", "privateDnatRule"),
		nat.write("UpdatePrivateDnat", "updatePrivateDnatRule", "privateDnatRule"),
		nat.write("DeletePrivateDnat", "deletePrivateDnatRule", "privateDnatRule"),

		// Private resources' tags: one batchCreateDelete<Res>Tag trace
		// (singular) for adding, changing or deleting them.
		nat.write("CreatePrivateNatTag", "batchCreateDeletePrivateNatTag", "privateNat"),
		nat.write("DeletePrivateNatTag", "batchCreateDeletePrivateNatTag", "privateNat"),
		nat.write("BatchCreateDeletePrivateNatTags", "batchCreateDeletePrivateNatTag", "privateNat"),
		nat.read("ShowPrivateNatTags", "showPrivateNatTag", "privateNat"),
		nat.read("ListPrivateNatTags", "listPrivateNatTag", "privateNat"),
		nat.derivedRead("ListPrivateNatsByTags", "listPrivateNatsByTags", "privateNat"),
		nat.write("CreateTransitIpTag", "batchCreateDeleteTransitIpTag", "transitIp"),
		nat.write("DeleteTransitIpTag", "batchCreateDeleteTransitIpTag", "transitIp"),
		nat.write("BatchCreateDeleteTransitIpTags", "batchCreateDeleteTransitIpTag", "transitIp"),
		nat.read("ShowTransitIpTags", "showTransitIpTag", "transitIp"),
		nat.read("ListTransitIpTags", "listTransitIpTag", "transitIp"),
		nat.derivedRead("ListTransitIpsByTags", "listTransitIpsByTags", "transitIp"),
		nat.write("CreateTransitSubnetTag", "batchCreateDeleteTransitSubnetTag", "transitSubnet"),
		nat.write("DeleteTransitSubnetTag", "batchCreateDeleteTransitSubnetTag", "transitSubnet"),
		nat.write("BatchCreateDeleteTransitSubnetTags", "batchCreateDeleteTransitSubnetTag", "transitSubnet"),
		nat.read("ShowTransitSubnetTags", "showTransitSubnetTag", "transitSubnet"),
		nat.read("ListTransitSubnetTags", "listTransitSubnetTag", "transitSubnet"),
		nat.derivedRead("ListTransitSubnetsByTags", "listTransitSubnetsByTags", "transitSubnet"),
	)
}

// netService builds the network services' entries. None needs secret
// paths: no VPC, EIP or NAT request or response carries a secret.
type netService string

// write is a documented write.
func (s netService) write(op, name, resource string) Trace {
	return Trace{Service: string(s), Operation: op, Name: name, Resource: resource, Source: Documented}
}

// read is a documented read.
func (s netService) read(op, name, resource string) Trace {
	t := s.write(op, name, resource)
	t.ReadOnly = true
	return t
}

// derived is a write Huawei does not list.
func (s netService) derived(op, name, resource string) Trace {
	t := s.write(op, name, resource)
	t.Source = Derived
	return t
}

// derivedRead is a read Huawei does not list.
func (s netService) derivedRead(op, name, resource string) Trace {
	t := s.derived(op, name, resource)
	t.ReadOnly = true
	return t
}
