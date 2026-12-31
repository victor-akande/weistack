package vpc

import (
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
)

// serviceOptions are what the gate knows of the service, and what its
// resources are named with. v3 answers in another envelope.
var (
	serviceOptions   = authz.ServiceOptions{Name: "vpc", Style: apierr.StyleCodeMessage}
	serviceOptionsV3 = authz.ServiceOptions{Name: "vpc", Style: apierr.StyleFlatRequestID}
)

// SecurityGroupRuleURN names a security group's rule, as a check of its
// own action does.
func SecurityGroupRuleURN(region, account, id string) string {
	return authz.BuildURN(serviceOptions, region, account, "securityGroupRule", id)
}

// SecurityGroupURN names a security group, as a check of its own action does.
func SecurityGroupURN(region, account, id string) string {
	return authz.BuildURN(serviceOptions, region, account, "securityGroup", id)
}
