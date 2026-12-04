package iam

// TagKeysCovered lists the actions with tag condition keys
// (actions.TagKeysOf) whose tests cover them (#178).
var TagKeysCovered []string

// TagKeysPending says why the other actions with tag condition keys are
// not covered yet; empty once they all are.
const TagKeysPending = "IAM users and agencies have no tags in WeiStack"
