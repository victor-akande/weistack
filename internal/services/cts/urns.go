package cts

import (
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
)

// serviceOptions are what the gate knows of the service, and what its
// resources are named with.
var serviceOptions = authz.ServiceOptions{Name: "cts", Style: apierr.StyleFlat, Deny: denied}

// The types in CTS's URNs.
const (
	trackerResource      = "tracker"
	notificationResource = "notification"
)

// TrackerURN names a tracker, as a check of its own action does.
func TrackerURN(region, account, id string) string {
	return authz.BuildURN(serviceOptions, region, account, trackerResource, id)
}

// NotificationURN names a notification, as a check of its own action does.
func NotificationURN(region, account, id string) string {
	return authz.BuildURN(serviceOptions, region, account, notificationResource, id)
}
