package app

import "slices"

// unguardedRoutes are the routes other than plain reads that need no
// action, so that there is none to withhold, with the reason.
var unguardedRoutes = map[string]string{
	"kms POST /v1/{project_id}/csms/generate-password":        "Huawei documents no permission for it; it stores nothing",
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

// tagActions are the actions of a resource's tags.
type tagActions struct {
	add, remove, list     string
	batchAdd, batchRemove string
}

// tagsOf are the tag actions of the services that name them alike.
func tagsOf(prefix string) tagActions {
	add, remove := prefix+":createTags", prefix+":deleteTags"
	return tagActions{add: add, remove: remove, list: prefix + ":listTags", batchAdd: add, batchRemove: remove}
}

// tagSteps add, list and delete a resource's tags: one tag, and a batch.
func tagSteps(service, path, resource string, a tagActions) []authzStep {
	on := " @ " + resource
	return []authzStep{
		{req: service + " POST " + path + "/tags", body: addTag, perm: a.add + on},
		{req: service + " GET " + path + "/tags", perm: a.list + on},
		{req: service + " DELETE " + path + "/tags/k", perm: a.remove + on},
		{req: service + " POST " + path + "/tags/action", body: addTags, perm: a.batchAdd + on},
		{req: service + " POST " + path + "/tags/action", body: deleteTags, perm: a.batchRemove + on},
	}
}

// authzFlows are the flows TestAuthorizationBeforeMutation and
// TestResourceScopes run.
var authzFlows = slices.Concat(networkFlows, iamFlows, dewFlows, obsFlows,
	elbFlows, computeFlows, managementFlows, searchFlows)

// searchTags is the body that lists a service's resources by their tags.
const searchTags = `{"action":"filter","tags":[{"key":"k","values":["v"]}]}`

// searchStep searches by tags, which is checked on every resource of the
// type, all.
func searchStep(target, action, all string) authzStep {
	return authzStep{req: target + "/resource_instances/action", body: searchTags, pure: true, perm: action + " @ " + all}
}

// searchFlows are the requests that only search, but are sent with POST.
var searchFlows = []authzFlow{
	{name: "searches", steps: []authzStep{
		searchStep("vpc POST /v2.0/$p/vpcs", "vpc:vpcs:listTags", "vpc:vpc:*"),
		searchStep("vpc POST /v2.0/$p/subnets", "vpc:subnets:listTags", "vpc:subnet:*"),
		searchStep("vpc POST /v2.0/$p/security-groups", "vpc:securityGroups:listTags", "vpc:securityGroup:*"),
		searchStep("vpc POST /v2.0/$p/publicips", "eip:publicIps:listTags", "vpc:publicip:*"),
		searchStep("vpc POST /v2.0/$p/nat_gateways", "nat:natGateways:listTags", "nat:gateway:*"),
		searchStep("nat POST /v2.0/$p/nat_gateways", "nat:natGateways:listTags", "nat:gateway:*"),
		searchStep("nat POST /v3/$p/nat_gateways", "nat:natGateways:listTags", "nat:gateway:*"),
		searchStep("nat POST /v3/$p/private-nat-gateways", "nat:privateNatGateways:listTags", "nat:privateGateway:*"),
		searchStep("nat POST /v3/$p/transit-ips", "nat:privateNatTransitIps:listTags", "nat:privateTransitIp:*"),
		searchStep("nat POST /v3/$p/transit-subnets", "nat:transitSubnets:listTags", "nat:transitSubnet:*"),
		searchStep("elb POST /v2.0/$p/listeners", "elb:listenerTags:get", "elb:listener:*"),
		searchStep("elb POST /v2.0/$p/loadbalancers", "elb:loadbalancerTags:get", "elb:loadbalancer:*"),
		searchStep("ims POST /v2/$p/images", "ims:images:listImagesByTag", ""),
		searchStep("kms POST /v1.0/$p/kms", "kms:cmk:listKeysByTag", "kms:KeyId:*"),
		searchStep("kms POST /v1/$p/csms", "csms:secret:getSecretsByTag", "csms:secretName:*"),
		{req: "kms POST /v1.0/$p/kms/list-keys", body: "{}", pure: true, perm: "kms:cmk:list @ kms:KeyId:*"},
		{req: "kms POST /v1.0/$p/kms/list-retirable-grants", body: "{}", pure: true, perm: "kms::listRetirableGrants"},
		// CTS sets up a project's system tracker when it is first asked.
		{req: "cts GET /v3/$p/trackers"},
		{req: "cts POST /v3/$p/cts-tracker/resource-instances/filter", body: `{"tags":[{"key":"k","values":["v"]}]}`, pure: true, perm: "cts:resource:filter"},
		{req: "cts POST /v3/$p/cts-tracker/resource-instances/count", body: `{"tags":[{"key":"k","values":["v"]}]}`, pure: true, perm: "cts:resource:count"},
		{req: "obs PUT /found-$n"},
		{req: "obs GET /", perm: "obs:bucket:listAllMyBuckets @ obs:bucket:*"},
		{req: "cts POST /v3/$account/checkbucket", body: `{"buckets":[{"bucket_name":"found-$n","bucket_location":"ap-southeast-1"}]}`, pure: true, perm: "cts:tracker:list"},
		{req: "sts POST /v5/decode-authorization-message", body: `{"encoded_message":"$denial"}`, pure: true, perm: "sts::decodeAuthorizationMessage"},
	}},
}
