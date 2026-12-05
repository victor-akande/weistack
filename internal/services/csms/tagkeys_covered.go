package csms

// TagKeysCovered lists the actions with tag condition keys
// (actions.TagKeysOf) whose tests cover them (#178).
var TagKeysCovered = []string{
	"csms:secret:create",
	"csms:secret:get",
	"csms:secret:update",
	"csms:secret:delete",
	"csms:secret:createVersion",
	"csms:secret:listVersion",
	"csms:secret:getVersion",
	"csms:secret:updateVersion",
	"csms:secret:getStage",
	"csms:secret:updateStage",
	"csms:secret:deleteStage",
	"csms:secret:scheduleDeletion",
	"csms:secret:restoreSecret",
	"csms:secret:createTag",
	"csms:secret:listTags",
	"csms:secret:batchCreateOrDeleteTags",
	"csms:secret:deleteTag",
}

// TagKeysPending says why the other actions with tag condition keys are
// not covered yet; empty once they all are.
const TagKeysPending = ""
