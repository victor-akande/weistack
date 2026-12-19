package actions

// System traces: the lifecycle transitions WeiStack makes on its own
// after a request (a server's build, a volume's extension), which CTS
// shows as SystemAction traces with no user. Huawei documents no names
// for them, so every entry is Derived: the task kind's resource and verb
// in lower camel case (ecs.server.build is buildServer), with the
// resource type of the API trace that starts the transition.
//
// Service is the task kind's prefix and Operation the kind, which is what
// the lifecycle engine looks up. A test checks that every kind scheduled
// in internal/services has an entry here.

import "strings"

func init() {
	registerTraces(
		// ECS: servers and their volumes.
		system("ecs.server.build", "buildServer", "ecs"),
		system("ecs.server.delete", "deleteServer", "ecs"),
		system("ecs.server.start", "startServer", "ecs"),
		system("ecs.server.stop", "stopServer", "ecs"),
		system("ecs.server.reboot", "rebootServer", "ecs"),
		system("ecs.server.resize", "resizeServer", "ecs"),
		system("ecs.volume.attach", "attachVolume", "ecs"),
		system("ecs.volume.detach", "detachVolume", "ecs"),

		// EVS.
		system("evs.volume.create", "createVolume", "evs"),
		system("evs.volume.delete", "deleteVolume", "evs"),
		system("evs.volume.extend", "extendVolume", "evs"),
		system("evs.snapshot.create", "createSnapshot", "snapshot"),
		system("evs.snapshot.rollback", "rollbackSnapshot", "snapshot"),

		// IMS: a private image is saved, then activated.
		system("ims.image.save", "saveImage", "ims"),
		system("ims.image.activate", "activateImage", "ims"),

		// VPC, EIP and NAT activations.
		system("vpc.vpc.create", "createVpc", "vpc"),
		system("vpc.subnet.create", "createSubnet", "subnet"),
		system("eip.publicip.create", "createPublicip", "eip"),
		system("nat.gateway.create", "createGateway", "natgateways"),
		system("nat.snat.create", "createSnat", "snatrules"),
		system("nat.dnat.create", "createDnat", "dnatrules"),

		// RDS. A backup's task acts on the instance (its key is the
		// instance ID), so its resource type is the instance's.
		system("rds.instance.create", "createInstance", "instance"),
		system("rds.instance.delete", "deleteInstance", "instance"),
		system("rds.instance.restart", "restartInstance", "instance"),
		system("rds.instance.resize", "resizeInstance", "instance"),
		system("rds.instance.enlarge", "enlargeInstance", "instance"),
		system("rds.instance.backup", "backupInstance", "instance"),

		// KPS associate and disassociate tasks; CSMS's scheduled deletion; SMN delivery.
		system("kps.keypair.associate", "associateKeypair", "keypair"),
		system("kps.keypair.disassociate", "disassociateKeypair", "keypair"),
		system("csms.secret.delete", "deleteSecret", "secret"),
		system("smn.message.deliver", "deliverMessage", "subscription"),

		// Config: a delivery skipped because its agency or topic no longer qualifies.
		system("rms.notification.deliver", "deliverNotification", "trackerConfig"),
	)
}

// system returns the Derived trace of a lifecycle task kind.
func system(kind, name, resource string) Trace {
	prefix, _, _ := strings.Cut(kind, ".")
	return Trace{Service: prefix, Operation: kind, Name: name, Resource: resource, Source: Derived}
}
