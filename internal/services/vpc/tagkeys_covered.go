package vpc

// TagKeysCovered lists the actions with tag condition keys
// (actions.TagKeysOf) whose tests cover them (#178).
var TagKeysCovered = []string{
	"vpc:vpcs:create",
	"vpc:vpcs:get",
	"vpc:vpcs:update",
	"vpc:vpcs:delete",
	"vpc:vpcs:createTags",
	"vpc:vpcs:deleteTags",
	"vpc:subnets:create",
	"vpc:subnets:get",
	"vpc:subnets:update",
	"vpc:subnets:delete",
	"vpc:subnets:createTags",
	"vpc:subnets:deleteTags",
	"vpc:securityGroups:create",
	"vpc:securityGroups:get",
	"vpc:securityGroups:update",
	"vpc:securityGroups:delete",
	"vpc:securityGroups:createTags",
	"vpc:securityGroups:deleteTags",
	"vpc:securityGroupRules:create",
}

// TagKeysPending says why the other actions with tag condition keys are
// not covered yet; empty once they all are.
const TagKeysPending = "vpc:ports:get: ports (ECS's NICs) have no tags in WeiStack, so g:ResourceTag is absent for every port"
