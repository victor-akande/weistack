package evs

import (
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
)

// serviceOptions are what the gate knows of the service, and what its
// resources are named with.
var serviceOptions = authz.ServiceOptions{Name: "evs", Style: apierr.StyleNested}

// VolumeURN names a disk, as a check of its own action does.
func VolumeURN(region, account, id string) string {
	return authz.BuildURN(serviceOptions, region, account, "volume", id)
}

// SnapshotURN names a snapshot, as a check of its own action does.
func SnapshotURN(region, account, id string) string {
	return authz.BuildURN(serviceOptions, region, account, "snapshot", id)
}
