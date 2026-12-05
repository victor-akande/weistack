package rds

// TagKeysCovered lists the actions with tag condition keys
// (actions.TagKeysOf) whose tests cover them (#178).
var TagKeysCovered = []string{
	"rds:instance:deleteInstance",
	"rds:instance:restart",
	"rds:instance:extendSpace",
	"rds:instance:createTag",
	"rds:instance:deleteTag",
	"rds:instance:get",
}

// TagKeysPending says why the other actions with tag condition keys are
// not covered yet; empty once they all are.
const TagKeysPending = ""
