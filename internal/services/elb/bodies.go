package elb

import "github.com/victor-akande/weistack/internal/core/reqbody"

// requestBodies are the types the operations' handlers decode their
// request bodies into, for the operation catalogue.
var requestBodies = reqbody.Types{
	"BatchAddAvailableZones":    reqbody.Of[batchAvailableZonesRequest](),
	"BatchRemoveAvailableZones": reqbody.Of[batchAvailableZonesRequest](),
	"ChangeListenerTags":        reqbody.Of[tagChangeRequest](),
	"ChangeLoadbalancerTags":    reqbody.Of[tagChangeRequest](),
	"CreateCertificate":         reqbody.Of[certCreateRequest](),
	"CreateHealthMonitor":       reqbody.Of[createHealthMonitorRequest](),
	"CreateIpGroup":             reqbody.Of[ipgCreateRequest](),
	"CreateL7Policy":            reqbody.Of[l7CreatePolicyRequest](),
	"CreateL7Rule":              reqbody.Of[l7CreateRuleRequest](),
	"CreateListener":            reqbody.Of[createListenerRequest](),
	"CreateListenerTag":         reqbody.Of[tagCreateRequest](),
	"CreateLoadBalancer":        reqbody.Of[createLoadBalancerRequest](),
	"CreateLoadbalancerTag":     reqbody.Of[tagCreateRequest](),
	"CreateMember":              reqbody.Of[createMemberRequest](),
	"CreatePool":                reqbody.Of[createPoolRequest](),
	"CreateSecurityPolicy":      reqbody.Of[secpolCreateRequest](),
	"ListListenersByTags":       reqbody.Of[tagListByTagsRequest](),
	"ListLoadbalancersByTags":   reqbody.Of[tagListByTagsRequest](),
	"UpdateCertificate":         reqbody.Of[certUpdateRequest](),
	"UpdateHealthMonitor":       reqbody.Of[updateHealthMonitorRequest](),
	"UpdateIpGroup":             reqbody.Of[ipgUpdateRequest](),
	"UpdateL7Policy":            reqbody.Of[l7UpdatePolicyRequest](),
	"UpdateL7Rule":              reqbody.Of[l7UpdateRuleRequest](),
	"UpdateListener":            reqbody.Of[updateListenerRequest](),
	"UpdateLoadBalancer":        reqbody.Of[updateLoadBalancerRequest](),
	"UpdateMember":              reqbody.Of[updateMemberRequest](),
	"UpdatePool":                reqbody.Of[updatePoolRequest](),
	"UpdateSecurityPolicy":      reqbody.Of[secpolUpdateRequest](),
}
