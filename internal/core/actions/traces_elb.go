package actions

// ELB (dedicated) traces. The documented names are Huawei's CTS list for
// ELB (usermanual-elb elb_ug_sj_0001), copied exactly, odd case included
// (createl7rule beside updateL7rule, createL7policy). Huawei lists one
// delete trace per resource, so the forced and cascading deletes record
// it too.
//
// Huawei lists no read traces for ELB, nor IP groups, custom security
// policies, availability-zone changes, the single member delete or tags;
// those are Derived, named by the SDK operation in lower camel case with
// Huawei's own spelling of the resource ("Loadbalancer", "L7policy",
// "L7rule").
//
// Certificates: "private_key" is hidden by the global list; the SM
// (Chinese cryptography) pair's encryption key, "enc_private_key", is
// hidden here, in requests and in responses. The certificates themselves
// ("certificate", "enc_certificate") are public and kept.

func init() {
	certKey := []string{
		"request.certificate.enc_private_key",
		"response.certificate.enc_private_key",
	}
	registerTraces(
		// Load balancers.
		elbWrite("CreateLoadBalancer", "createLoadbalancer", "loadbalancer"),
		elbRead("ListLoadBalancers", "listLoadbalancers", "loadbalancer"),
		elbRead("ShowLoadBalancer", "showLoadbalancer", "loadbalancer"),
		elbWrite("UpdateLoadBalancer", "updateLoadbalancer", "loadbalancer"),
		elbWrite("DeleteLoadBalancer", "deleteLoadbalancer", "loadbalancer"),
		elbWrite("DeleteLoadBalancerForce", "deleteLoadbalancer", "loadbalancer"),
		elbRead("ShowLoadBalancerStatus", "showLoadbalancerStatus", "loadbalancer"),
		elbDerived("BatchAddAvailableZones", "batchAddAvailableZones", "loadbalancer"),
		elbDerived("BatchRemoveAvailableZones", "batchRemoveAvailableZones", "loadbalancer"),

		// Listeners.
		elbWrite("CreateListener", "createListener", "listener"),
		elbRead("ListListeners", "listListeners", "listener"),
		elbRead("ShowListener", "showListener", "listener"),
		elbWrite("UpdateListener", "updateListener", "listener"),
		elbWrite("DeleteListener", "deleteListener", "listener"),
		elbWrite("DeleteListenerForce", "deleteListener", "listener"),

		// Pools.
		elbWrite("CreatePool", "createPool", "pool"),
		elbRead("ListPools", "listPools", "pool"),
		elbRead("ShowPool", "showPool", "pool"),
		elbWrite("UpdatePool", "updatePool", "pool"),
		elbWrite("DeletePool", "deletePool", "pool"),
		elbWrite("DeletePoolCascade", "deletePool", "pool"),

		// Members. Huawei's removal trace is the console's batch API
		// (batchUpdateMember); the single delete is Derived.
		elbWrite("CreateMember", "createMember", "member"),
		elbRead("ListMembers", "listMembers", "member"),
		elbRead("ShowMember", "showMember", "member"),
		elbWrite("UpdateMember", "updateMember", "member"),
		elbDerived("DeleteMember", "deleteMember", "member"),
		elbRead("ListAllMembers", "listAllMembers", "member"),

		// Health monitors.
		elbWrite("CreateHealthMonitor", "createHealthMonitor", "healthmonitor"),
		elbRead("ListHealthMonitors", "listHealthMonitors", "healthmonitor"),
		elbRead("ShowHealthMonitor", "showHealthMonitor", "healthmonitor"),
		elbWrite("UpdateHealthMonitor", "updateHealthMonitor", "healthmonitor"),
		elbWrite("DeleteHealthMonitor", "deleteHealthMonitor", "healthmonitor"),

		// Certificates.
		elbSecrets(elbWrite("CreateCertificate", "createCertificate", "certificate"), certKey...),
		elbSecrets(elbRead("ListCertificates", "listCertificates", "certificate"),
			"response.certificates[].enc_private_key"),
		elbSecrets(elbRead("ShowCertificate", "showCertificate", "certificate"), certKey...),
		elbSecrets(elbWrite("UpdateCertificate", "updateCertificate", "certificate"), certKey...),
		elbWrite("DeleteCertificate", "deleteCertificate", "certificate"),

		// L7 policies and rules.
		elbWrite("CreateL7Policy", "createL7policy", "l7policy"),
		elbRead("ListL7Policies", "listL7policies", "l7policy"),
		elbRead("ShowL7Policy", "showL7policy", "l7policy"),
		elbWrite("UpdateL7Policy", "updateL7policy", "l7policy"),
		elbWrite("DeleteL7Policy", "deleteL7policy", "l7policy"),
		elbRead("ListAllL7Rules", "listAllL7rules", "l7rule"),
		elbWrite("CreateL7Rule", "createl7rule", "l7rule"),
		elbRead("ListL7Rules", "listL7rules", "l7rule"),
		elbRead("ShowL7Rule", "showL7rule", "l7rule"),
		elbWrite("UpdateL7Rule", "updateL7rule", "l7rule"),
		elbWrite("DeleteL7Rule", "deleteL7rule", "l7rule"),

		// IP groups.
		elbDerived("CreateIpGroup", "createIpGroup", "ipgroup"),
		elbRead("ListIpGroups", "listIpGroups", "ipgroup"),
		elbRead("ShowIpGroup", "showIpGroup", "ipgroup"),
		elbDerived("UpdateIpGroup", "updateIpGroup", "ipgroup"),
		elbDerived("DeleteIpGroup", "deleteIpGroup", "ipgroup"),

		// Security policies.
		elbDerived("CreateSecurityPolicy", "createSecurityPolicy", "securitypolicy"),
		elbRead("ListSecurityPolicies", "listSecurityPolicies", "securitypolicy"),
		elbRead("ShowSecurityPolicy", "showSecurityPolicy", "securitypolicy"),
		elbDerived("UpdateSecurityPolicy", "updateSecurityPolicy", "securitypolicy"),
		elbDerived("DeleteSecurityPolicy", "deleteSecurityPolicy", "securitypolicy"),
		elbRead("ListSystemSecurityPolicies", "listSystemSecurityPolicies", "securitypolicy"),

		// Flavors, availability zones and quotas.
		elbRead("ListFlavors", "listFlavors", "flavor"),
		elbRead("ShowFlavor", "showFlavor", "flavor"),
		elbRead("ListAvailabilityZones", "listAvailabilityZones", "availabilityzone"),
		elbRead("ShowQuota", "showQuota", "quota"),
		elbRead("ListQuotaDetails", "listQuotaDetails", "quota"),

		// Tags, on the v2.0 and v3 paths alike.
		elbRead("ShowLoadbalancerTags", "showLoadbalancerTags", "loadbalancer"),
		elbDerived("ChangeLoadbalancerTags", "changeLoadbalancerTags", "loadbalancer"),
		elbRead("ListLoadbalancerTags", "listLoadbalancerTags", "loadbalancer"),
		elbDerived("CreateLoadbalancerTag", "createLoadbalancerTag", "loadbalancer"),
		elbDerived("DeleteLoadbalancerTag", "deleteLoadbalancerTag", "loadbalancer"),
		elbRead("ListLoadbalancersByTags", "listLoadbalancersByTags", "loadbalancer"),
		elbRead("ShowListenerTags", "showListenerTags", "listener"),
		elbDerived("ChangeListenerTags", "changeListenerTags", "listener"),
		elbRead("ListListenerTags", "listListenerTags", "listener"),
		elbDerived("CreateListenerTag", "createListenerTag", "listener"),
		elbDerived("DeleteListenerTag", "deleteListenerTag", "listener"),
		elbRead("ListListenersByTags", "listListenersByTags", "listener"),
	)
}

// elbWrite is a documented ELB write.
func elbWrite(op, name, resource string) Trace {
	return Trace{Service: "elb", Operation: op, Name: name, Resource: resource, Source: Documented}
}

// elbDerived is an ELB write Huawei does not list.
func elbDerived(op, name, resource string) Trace {
	return Trace{Service: "elb", Operation: op, Name: name, Resource: resource, Source: Derived}
}

// elbRead is an ELB read; Huawei lists none.
func elbRead(op, name, resource string) Trace {
	return Trace{Service: "elb", Operation: op, Name: name, Resource: resource, Source: Derived, ReadOnly: true}
}

// elbSecrets returns t with paths added to its secrets.
func elbSecrets(t Trace, paths ...string) Trace {
	t.Secrets = append(t.Secrets, paths...)
	return t
}
