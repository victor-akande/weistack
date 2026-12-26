package smn

import (
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
)

// serviceOptions are what the gate knows of the service, and what its
// resources are named with.
var serviceOptions = authz.ServiceOptions{Name: "smn", Style: apierr.StyleRequestIDCodeMessage, Deny: denied}

// TopicResourceURN names a topic by its ID, as a check on it or on one of
// its subscriptions does. It is not the topic_urn of the API.
func TopicResourceURN(region, account, id string) string {
	return authz.BuildURN(serviceOptions, region, account, "topic", id)
}
