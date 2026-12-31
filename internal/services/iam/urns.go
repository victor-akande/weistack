package iam

import (
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
)

// serviceOptions are what the gate knows of the service, and what its
// resources are named with. The classic API and v5 deny in their own words.
var (
	serviceOptions   = authz.ServiceOptions{Name: "iam", Global: true, Style: apierr.StyleFlat, Deny: classicDenied}
	serviceOptionsV5 = authz.ServiceOptions{Name: "iam", Global: true, Style: apierr.StyleFlat, Deny: v5Denied}
)

// UserURN names a user, as a check of a v5 action on the user or on its
// access keys does. The classic actions name no resource. IAM is global,
// so there is no region.
func UserURN(account, name string) string {
	return authz.BuildURN(serviceOptions, "", account, subjectUser, name)
}
