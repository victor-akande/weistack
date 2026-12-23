package app

import "slices"

// beforeMutationExempt are the writes, by route and action, that no flow
// covers yet, with the reason.
var beforeMutationExempt = map[string]string{}

// actionlessWrites are the writes whose contract names no action, so
// there is none to withhold, with what guards them instead.
var actionlessWrites = map[string]string{
	"iam PUT /v3.0/OS-USER/users/{user_id}/info":              "the caller's own user only",
	"iam POST /v3/users/{user_id}/password":                   "the caller's own user only, with the old password",
	"iam POST /v3/auth/tokens":                                "signing in",
	"cts PUT /v3/{project_id}/configuration":                  "Huawei documents no permission for it",
	"smn GET /rest/v2/notifications/subscription/confirm":     "the token in the link",
	"smn GET /rest/v2/notifications/subscription/unsubscribe": "the token in the link",
	"obs PostObject": "not implemented (501)",
	"obs CopyPart":   "not implemented (501)",
}

// Bodies the tagging routes share.
const (
	addTag     = `{"tag":{"key":"k","value":"v"}}`
	addTags    = `{"action":"create","tags":[{"key":"k","value":"v"}]}`
	deleteTags = `{"action":"delete","tags":[{"key":"k","value":"v"}]}`
)

// tagSteps are the four writes of a resource's tags: one tag, and a
// batch, added and deleted.
func tagSteps(service, resource, create, remove string) []authzStep {
	return []authzStep{
		{req: service + " POST " + resource + "/tags", body: addTag},
		{req: service + " DELETE " + resource + "/tags/k"},
		{req: service + " POST " + resource + "/tags/action", body: addTags, deny: create},
		{req: service + " POST " + resource + "/tags/action", body: deleteTags, deny: remove},
	}
}

// authzFlows are the flows TestAuthorizationBeforeMutation runs.
var authzFlows = slices.Concat(networkFlows, iamFlows, dewFlows, obsFlows,
	elbFlows, computeFlows, managementFlows)
