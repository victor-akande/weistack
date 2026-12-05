package kms

// TagKeysCovered lists the actions with tag condition keys
// (actions.TagKeysOf) whose tests cover them (#178).
var TagKeysCovered = []string{
	"kms:cmk:createTag",
	"kms:cmk:createTags",
	"kms:cmk:deleteTag",
}

// TagKeysPending says why the other actions with tag condition keys are
// not covered yet; empty once they all are.
const TagKeysPending = "key lifecycle and cryptographic action matrices remain to be exercised through HTTP routes in a follow-up"
