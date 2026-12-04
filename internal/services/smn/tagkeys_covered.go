package smn

// TagKeysCovered lists the actions with tag condition keys
// (actions.TagKeysOf) whose tests cover them (#178).
var TagKeysCovered = []string{
	"smn:topic:create", "smn:topic:updateTopic", "smn:topic:get", "smn:topic:delete",
	"smn:topic:listAttributes", "smn:topic:deleteAttribute", "smn:topic:updateAttribute",
	"smn:topic:subscribe", "smn:topic:listSubscriptionsByTopic", "smn:topic:deleteSubscription",
	"smn:topic:updateSubscription", "smn:topic:publish", "smn:tag:create", "smn:tag:delete",
	"smn:tag:batchModify", "smn:tag:list", "smn:topic:createLogTank", "smn:topic:listLogTank",
	"smn:topic:updateLogTank", "smn:topic:deleteLogTank", "smn:topic:createKmsKey",
	"smn:topic:getKmsKey", "smn:topic:updateKmsKey", "smn:topic:deleteKmsKey",
}

// TagKeysPending says why the other actions with tag condition keys are
// not covered yet; empty once they all are.
const TagKeysPending = ""
