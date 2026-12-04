package ecs

// TagKeysCovered lists the actions with tag condition keys
// (actions.TagKeysOf) whose tests cover them (#178).
var TagKeysCovered = []string{
	"ecs:cloudServers:createServers",
	"ecs:cloudServers:showServer",
	"ecs:cloudServers:updateServer",
	"ecs:cloudServers:deleteServers",
	"ecs:cloudServers:start",
	"ecs:cloudServers:stop",
	"ecs:cloudServers:reboot",
	"ecs:cloudServers:resize",
	"ecs:cloudServers:listServerVolumeAttachments",
	"ecs:cloudServers:showServerBlockDevice",
	"ecs:cloudServers:attach",
	"ecs:cloudServers:detachVolume",
	"ecs:cloudServers:updateServerBlockDevice",
	"ecs:cloudServers:batchCreateServerTags",
	"ecs:cloudServers:batchDeleteServerTags",
}

// TagKeysPending says why the other actions with tag condition keys are
// not covered yet; empty once they all are.
const TagKeysPending = ""
