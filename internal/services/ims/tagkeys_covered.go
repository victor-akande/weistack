package ims

// TagKeysCovered lists the actions with tag condition keys
// (actions.TagKeysOf) whose tests cover them (#178).
var TagKeysCovered = []string{
	"ims:images:updateImage",
	"ims:images:deleteImage",
	"ims:serverImages:create",
	"ims:images:setTags",
	"ims:images:setOrDeleteTags",
	"ims:images:deleteTags",
	"ims:images:showImageTags",
}

// TagKeysPending says why the other actions with tag condition keys are
// not covered yet; empty once they all are.
const TagKeysPending = ""
