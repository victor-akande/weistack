package eip

// TagKeysCovered lists the actions with tag condition keys
// (actions.TagKeysOf) whose tests cover them (#178).
var TagKeysCovered = []string{
	"eip:publicIps:get",
	"eip:publicIps:update",
	"eip:publicIps:delete",
	"eip:publicIps:associateInstance",
	"eip:publicIps:disassociateInstance",
	"eip:publicIps:createTags",
	"eip:publicIps:deleteTags",
	"eip:bandwidths:get",
	"eip:bandwidths:update",
	"eip:bandwidths:delete",
	"eip:bandwidths:insertPublicIps",
	"eip:bandwidths:removePublicIps",
}

// TagKeysPending says why the other actions with tag condition keys are
// not covered yet; empty once they all are.
const TagKeysPending = ""
