package elb

// TagKeysCovered lists the actions with tag condition keys
// (actions.TagKeysOf) whose tests cover them (#178).
var TagKeysCovered = []string{
	"elb:loadbalancers:create",
	"elb:loadbalancers:show",
	"elb:loadbalancers:update",
	"elb:loadbalancers:delete",
	"elb:listeners:create",
	"elb:listeners:show",
	"elb:listeners:update",
	"elb:listeners:delete",
	"elb:pools:create",
	"elb:l7policies:create",
	"elb:l7policies:update",
}

// TagKeysPending says why the other actions with tag condition keys are
// not covered yet; empty once they all are.
const TagKeysPending = ""
