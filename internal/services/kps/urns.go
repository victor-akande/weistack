package kps

import (
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
)

// serviceOptions are what the gate knows of the service, and what its
// resources are named with.
var serviceOptions = authz.ServiceOptions{Name: "kps", Style: apierr.StyleFlat, Deny: denied}

// KeyPairURN names a key pair, as a check of its own action does.
func KeyPairURN(region, account, name string) string {
	return authz.BuildURN(serviceOptions, region, account, "SSHKeyPair", name)
}
