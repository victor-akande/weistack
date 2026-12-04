package evs

// TagKeysCovered lists the actions with tag condition keys
// (actions.TagKeysOf) whose tests cover them (#178).
var TagKeysCovered = []string{
	"evs:volumes:create",
	"evs:volumes:get",
	"evs:volumes:update",
	"evs:volumes:delete",
	"evs:volumes:resize",
	"evs:volumes:tagResource",
	"evs:volumes:unTagResource",
	"evs:volumes:listTagsForResource",
	"evs:snapshots:create",
	"evs:snapshots:get",
	"evs:snapshots:update",
	"evs:snapshots:delete",
	"evs:snapshots:rollback",
}

// TagKeysPending says why the other actions with tag condition keys are
// not covered yet; empty once they all are.
const TagKeysPending = ""
