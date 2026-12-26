package eip

import (
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
)

// serviceOptions are what the gate knows of the service, and what its
// resources are named with. Huawei
// names EIPs as resources of VPC. v3 answers in another envelope.
var (
	serviceOptions   = authz.ServiceOptions{Name: "vpc", Style: apierr.StyleCodeMessage}
	serviceOptionsV3 = authz.ServiceOptions{Name: "vpc", Style: apierr.StyleFlatRequestID}
)

// PublicIPURN names an EIP, as a check of its own action does.
func PublicIPURN(region, account, id string) string {
	return authz.BuildURN(serviceOptions, region, account, "publicip", id)
}

// BandwidthURN names a bandwidth, as a check of its own action does.
func BandwidthURN(region, account, id string) string {
	return authz.BuildURN(serviceOptions, region, account, "bandwidth", id)
}
