package elb

import (
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
)

// serviceOptions are what the gate knows of the service, and what its
// resources are named with.
var serviceOptions = authz.ServiceOptions{Name: "elb", Style: apierr.StyleFlatRequestID}

// ListenerURN names a listener, as a check of its own action does.
func ListenerURN(region, account, id string) string {
	return authz.BuildURN(serviceOptions, region, account, "listener", id)
}

// PoolURN names a pool, as a check of its own action does.
func PoolURN(region, account, id string) string {
	return authz.BuildURN(serviceOptions, region, account, "pool", id)
}

// MemberURN names a pool's member, as a check of its own action does.
func MemberURN(region, account, poolID, id string) string {
	return authz.BuildURN(serviceOptions, region, account, "member", poolID+"/"+id)
}

// HealthMonitorURN names a health monitor, as a check of its own action does.
func HealthMonitorURN(region, account, id string) string {
	return authz.BuildURN(serviceOptions, region, account, "healthmonitor", id)
}

// L7PolicyURN names an L7 policy, as a check of its own action does.
func L7PolicyURN(region, account, id string) string {
	return authz.BuildURN(serviceOptions, region, account, "l7policy", id)
}

// L7RuleURN names an L7 policy's rule, as a check of its own action does.
func L7RuleURN(region, account, policyID, id string) string {
	return authz.BuildURN(serviceOptions, region, account, "l7rule", policyID+"/"+id)
}
