package ecs

import (
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
)

// serviceOptions are what the gate knows of the service, and what its
// resources are named with.
var serviceOptions = authz.ServiceOptions{Name: "ecs", Style: apierr.StyleNested}

// ServerURN names a server, as a check of its own action does.
func ServerURN(region, account, id string) string {
	return authz.BuildURN(serviceOptions, region, account, "instance", id)
}

// KeyPairURN names a key pair, as a check of ECS's own routes for them
// does.
func KeyPairURN(region, account, name string) string {
	return authz.BuildURN(serviceOptions, region, account, "keypair", name)
}
