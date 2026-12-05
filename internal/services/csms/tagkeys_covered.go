package csms

// TagKeysCovered lists the actions with tag condition keys
// (actions.TagKeysOf) whose tests cover them (#178).
var TagKeysCovered = []string{
	"csms:secret:createTag",
	"csms:secret:listTags",
	"csms:secret:batchCreateOrDeleteTags",
	"csms:secret:deleteTag",
}

// TagKeysPending says why the other actions with tag condition keys are
// not covered yet; empty once they all are.
const TagKeysPending = "secret lifecycle and version action matrices remain to be exercised through HTTP routes in a follow-up"
