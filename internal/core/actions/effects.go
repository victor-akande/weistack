package actions

import (
	"slices"
	"strings"
)

// Decision says how an effect that comes after its request stays what a
// person approved. An effect can be both Pinned and Rechecked.
type Decision int

const (
	// Fixed says that the request names random IDs, or values, that nothing can
	// change later.
	Fixed Decision = 1 << iota
	// Pinned says that what the effect acts on is worked out when the request is
	// accepted, is part of the approval, and is stored with the work.
	Pinned
	// Rechecked says that the effect compares again, and fails if something differs.
	Rechecked
	// Setting says that the request changes a stored setting, at once, and the
	// approval covers the setting. It takes effect until it is changed.
	Setting
)

func (d Decision) String() string {
	var out []string
	for i, name := range []string{"fixed", "pinned", "rechecked", "setting"} {
		if d&(1<<i) != 0 {
			out = append(out, name)
		}
	}
	return strings.Join(out, " and ")
}

// Effect is work that a request leaves for later.
type Effect struct {
	// Kind is the lifecycle task's kind, or a name for an effect without
	// a task.
	Kind string
	// StartedBy are the operations that may start it. A kind has several
	// entries when that decides differently.
	StartedBy []string
	Decision  Decision
	// Set is what is stored with the work, and Check what the effect
	// compares. Both are set when Decision is Pinned or Rechecked.
	Set, Check string
	// Writes are the store kinds that the effect may write or delete.
	Writes []string
}

// Pins reports whether something can change between the approval and the
// effect, so that the entry says what is done about it.
func (e Effect) Pins() bool { return e.Decision&(Pinned|Rechecked) != 0 }

// Effects returns every effect that comes after its request. Tests keep it
// complete: they read the services' source for work that is started and
// not finished. A Pinned entry says what its service has to do. While it
// does not yet, a call that starts it is refused when a rule names it.
func Effects() []Effect { return slices.Clone(effects) }

var effects = []Effect{
	// The state of what the request just made, by its new ID.
	{Kind: "vpc.vpc.create", StartedBy: []string{"CreateVpc"}, Decision: Fixed, Writes: []string{"vpc.vpc"}},
	{Kind: "vpc.subnet.create", StartedBy: []string{"CreateSubnet"}, Decision: Fixed, Writes: []string{"vpc.subnet"}},
	{
		Kind: "eip.publicip.create", Decision: Fixed, Writes: []string{"eip.publicip"},
		StartedBy: []string{"CreatePublicip", "CreateServers", "CreatePostPaidServers"},
	},
	{Kind: "nat.gateway.create", StartedBy: []string{"CreateNatGateway"}, Decision: Fixed, Writes: []string{"nat.gateway"}},
	{Kind: "nat.snat.create", StartedBy: []string{"CreateNatGatewaySnatRule"}, Decision: Fixed, Writes: []string{"nat.snat"}},
	{
		Kind: "nat.dnat.create", Decision: Fixed, Writes: []string{"nat.dnat"},
		StartedBy: []string{"CreateNatGatewayDnatRule", "BatchCreateNatGatewayDnatRules"},
	},
	{Kind: "ims.image.save", StartedBy: []string{"CreateImage"}, Decision: Fixed, Writes: []string{"ims.image", "ims.job"}},
	{Kind: "ims.image.activate", StartedBy: []string{"CreateImage"}, Decision: Fixed, Writes: []string{"ims.image", "ims.job"}},
	{
		Kind: "ecs.server.build", Decision: Fixed, Writes: []string{"ecs.server", "ecs.job"},
		StartedBy: []string{"CreateServers", "CreatePostPaidServers"},
	},
	{Kind: "rds.instance.create", StartedBy: []string{"CreateInstance"}, Decision: Fixed, Writes: []string{"rds.instance", "rds.job"}},
	{Kind: "evs.snapshot.create", StartedBy: []string{"CreateSnapshot"}, Decision: Fixed, Writes: []string{"evs.snapshot"}},
	// With server_id it then attaches the new disk to that server, whose
	// ID is in the request.
	{
		Kind: "evs.volume.create", StartedBy: []string{"CreateVolume"}, Decision: Fixed,
		Writes: []string{"evs.volume", "evs.job", "ecs.server", "ecs.job"},
	},

	// What the request says, on something that is busy until it is done.
	{Kind: "ecs.server.start", StartedBy: []string{"BatchStartServers"}, Decision: Fixed, Writes: []string{"ecs.server", "ecs.job"}},
	{Kind: "ecs.server.stop", StartedBy: []string{"BatchStopServers"}, Decision: Fixed, Writes: []string{"ecs.server", "ecs.job"}},
	{Kind: "ecs.server.reboot", StartedBy: []string{"BatchRebootServers"}, Decision: Fixed, Writes: []string{"ecs.server", "ecs.job"}},
	{Kind: "ecs.server.resize", StartedBy: []string{"ResizePostPaidServer"}, Decision: Fixed, Writes: []string{"ecs.server", "ecs.job"}},
	{Kind: "rds.instance.restart", StartedBy: []string{"StartInstanceRestartAction"}, Decision: Fixed, Writes: []string{"rds.instance", "rds.job"}},
	{Kind: "rds.instance.resize", StartedBy: []string{"StartResizeFlavorAction"}, Decision: Fixed, Writes: []string{"rds.instance", "rds.job"}},
	{Kind: "rds.instance.enlarge", StartedBy: []string{"StartInstanceEnlargeVolumeAction"}, Decision: Fixed, Writes: []string{"rds.instance", "rds.job"}},
	{Kind: "rds.instance.backup", StartedBy: []string{"CreateManualBackup"}, Decision: Fixed, Writes: []string{"rds.instance", "rds.backup", "rds.job"}},
	// It takes the instance and its private address.
	{Kind: "rds.instance.delete", StartedBy: []string{"DeleteInstance"}, Decision: Fixed, Writes: []string{"rds.instance", "rds.job", "vpc.subnet"}},
	{Kind: "evs.volume.extend", StartedBy: []string{"ResizeVolume"}, Decision: Fixed, Writes: []string{"evs.volume", "evs.job"}},
	{Kind: "evs.snapshot.rollback", StartedBy: []string{"RollbackSnapshot"}, Decision: Fixed, Writes: []string{"evs.volume"}},
	{Kind: "ecs.volume.attach", StartedBy: []string{"AttachServerVolume", "CreateVolume"}, Decision: Fixed, Writes: []string{"evs.volume", "ecs.job"}},
	{Kind: "ecs.volume.detach", StartedBy: []string{"DetachServerVolume"}, Decision: Fixed, Writes: []string{"evs.volume", "ecs.job"}},

	// Days later, and until then it can be cancelled. A new secret of the
	// same name has another ID.
	{Kind: "csms.secret.delete", StartedBy: []string{"DeleteSecretForSchedule"}, Decision: Fixed, Writes: []string{"csms.secret", "csms.version"}},
	// No task: a key whose date has come is not found any more.
	{Kind: "kms.key.expire", StartedBy: []string{"DeleteKey"}, Decision: Fixed},

	// What else goes is not in the request.
	{
		Kind: "evs.volume.delete", StartedBy: []string{"DeleteVolume"}, Decision: Pinned,
		Set:    "the IDs of the disk's snapshots",
		Check:  "none needed: a disk that is being deleted takes no new snapshot",
		Writes: []string{"evs.volume", "evs.snapshot", "evs.job"},
	},
	{
		Kind: "ecs.server.delete", StartedBy: []string{"DeleteServers"}, Decision: Pinned,
		Set:    "the IDs of the disks, their snapshots, the EIPs and their bandwidths, on the server",
		Check:  "it deletes and releases what is in the set, and lets go of the rest",
		Writes: []string{"ecs.server", "ecs.job", "evs.volume", "evs.snapshot", "eip.publicip", "eip.bandwidth", "eip.address", "vpc.subnet"},
	},
	// The first message of a region also makes the key that signs them all.
	{
		Kind: "smn.message.deliver", StartedBy: []string{"PublishMessage"}, Decision: Pinned,
		Set:    "one delivery for each subscription, with the text that a template gave",
		Check:  "a subscription that has gone, or is not confirmed any more, gets nothing",
		Writes: []string{"smn.delivery", "smn.signing_key"},
	},
	{
		// One message, to the endpoint of the subscription that the request
		// names.
		Kind: "smn.message.deliver", Decision: Fixed, Writes: []string{"smn.delivery", "smn.signing_key"},
		StartedBy: []string{"AddSubscription", "UnsubscribeSubscription"},
	},
	{
		Kind: "kps.keypair.associate", StartedBy: []string{"AssociateKeypair", "BatchAssociateKeypair"}, Decision: Pinned | Rechecked,
		Set:    "the SHA-256 of the public key, on the task",
		Check:  "the key pair of that name still has that key, or the task fails",
		Writes: []string{"kps.task", "ecs.server"},
	},
	{
		Kind: "kps.keypair.disassociate", StartedBy: []string{"DisassociateKeypair"}, Decision: Rechecked,
		Set:    "the name of the key pair that the server had, on the task",
		Check:  "the server still has it, or the task fails",
		Writes: []string{"kps.task", "ecs.server"},
	},

	// Config writes to the bucket and the topic for as long as its tracker
	// says so.
	{Kind: "rms.notification.deliver", StartedBy: []string{"CreateTrackerConfig"}, Decision: Setting, Writes: []string{"rms.delivery", "obs.object", "smn.delivery", "smn.signing_key"}},
}
