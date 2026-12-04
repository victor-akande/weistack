package actions

// Traces of ECS, IMS, EVS and RDS. Names and resource types are copied
// from Huawei's CTS lists (ECS ecs_03_1101, IMS ims_01_0336, EVS
// evs_01_0046 and its Chinese edition, RDS for MySQL rds_06_0004),
// irregular spellings included. Operations those lists leave out are
// Derived: reads take the name the research proposed (showVolume), and
// EVS snapshots, which Huawei does not list at all, take the snapshot
// resource type. ECS's Nova key pair routes take the DEW key pair names.

// ecsServerUserData is the user data a server echoes in its details:
// requests send it as "user_data", which every operation hides, but
// responses name it "OS-EXT-SRV-ATTR:user_data". It can carry passwords
// and keys, as the request's does.
const ecsServerUserData = "OS-EXT-SRV-ATTR:user_data"

func init() {
	registerTraces(
		// ECS. Create, delete, start, stop and reboot are asynchronous;
		// the lifecycle's system events (traces_system.go) carry the
		// outcome.
		computeWrite("ecs", "CreatePostPaidServers", "createServer", "ecs"),
		computeWrite("ecs", "CreateServers", "createServer", "ecs"),
		computeRead("ecs", "ListServersDetails", "listServersDetails", "ecs", "response.servers[]."+ecsServerUserData),
		computeWrite("ecs", "DeleteServers", "deleteServer", "ecs"),
		computeWrite("ecs", "BatchStartServers", "startServer", "ecs"),
		computeWrite("ecs", "BatchStopServers", "stopServer", "ecs"),
		computeWrite("ecs", "BatchRebootServers", "rebootServer", "ecs"),
		computeRead("ecs", "ListFlavors", "listFlavors", "ecs"),
		computeRead("ecs", "ShowServerLimits", "showServerLimits", "ecs"),
		computeRead("ecs", "ListServerTags", "listServerTags", "ecs"),
		computeRead("ecs", "ShowServer", "showServer", "ecs", "response.server."+ecsServerUserData),
		computeWrite("ecs", "UpdateServer", "updateServer", "ecs", "response.server."+ecsServerUserData),
		computeWrite("ecs", "ResizePostPaidServer", "resizeServer", "ecs"),
		computeRead("ecs", "ListServerBlockDevices", "listServerBlockDevices", "ecs"),
		computeRead("ecs", "ShowServerBlockDevice", "showServerBlockDevice", "ecs"),
		computeWrite("ecs", "AttachServerVolume", "attachVolume", "ecs"),
		computeWrite("ecs", "DetachServerVolume", "detachVolume", "ecs"),
		computeWrite("ecs", "UpdateServerBlockDevice", "updateServerBlockDevice", "ecs"),
		computeRead("ecs", "ShowServerTags", "showServerTags", "ecs"),
		// Huawei records adding and deleting tags under one name.
		computeWrite("ecs", "BatchCreateServerTags", "addOrDeleteServersTags", "ecs"),
		computeWrite("ecs", "BatchDeleteServerTags", "addOrDeleteServersTags", "ecs"),
		computeRead("ecs", "ShowJob", "showJob", "ecs"),
		computeRead("ecs", "NovaListAvailabilityZones", "listAvailabilityZones", "ecs"),
		// Nova key pairs: the ECS list has none, so these take DEW's key
		// pair names. A created key pair's private key is hidden by name.
		computeDerived("ecs", "NovaCreateKeypair", "createOrImportKeypair", "keypair"),
		computeDerivedRead("ecs", "NovaListKeypairs", "listKeypairs", "keypair"),
		computeDerivedRead("ecs", "NovaShowKeypair", "listKeypairDetail", "keypair"),
		computeDerived("ecs", "NovaDeleteKeypair", "deleteKeypair", "keypair"),

		// IMS. The Glance delete is the native OpenStack trace, whose
		// resource type is image, not ims.
		computeRead("ims", "ListImages", "listImages", "ims"),
		computeWrite("ims", "CreateImage", "createImage", "ims"),
		computeWrite("ims", "UpdateImage", "updateImage", "ims"),
		computeRead("ims", "GlanceShowImage", "queryImage", "ims"),
		computeWrite("ims", "GlanceDeleteImage", "deleteImage", "image"),
		computeDerivedRead("ims", "ShowJob", "showJob", "ims"),
		computeRead("ims", "ShowImageQuota", "queryImageQuota", "ims"),
		computeDerived("ims", "AddImageTag", "addImageTag", "ims"),
		computeDerived("ims", "BatchAddOrDeleteTags", "batchAddOrDeleteTags", "ims"),
		computeDerived("ims", "DeleteImageTag", "deleteImageTag", "ims"),
		computeDerivedRead("ims", "ListImageTags", "listImageTags", "ims"),
		computeDerivedRead("ims", "ListImagesTags", "listImagesTags", "ims"),
		computeDerivedRead("ims", "ListImageByTags", "listImageByTags", "ims"),

		// EVS volumes.
		computeWrite("evs", "CreateVolume", "createVolume", "evs"),
		computeDerivedRead("evs", "ListVolumes", "listVolumes", "evs"),
		computeDerivedRead("evs", "ShowVolume", "showVolume", "evs"),
		computeWrite("evs", "UpdateVolume", "updateVolume", "evs"),
		computeWrite("evs", "DeleteVolume", "deleteVolume", "evs"),
		computeWrite("evs", "ResizeVolume", "extendVolume", "evs"),
		// Tags: the Chinese list names the create; the delete is named
		// after it.
		computeWrite("evs", "BatchCreateVolumeTags", "batchCreateVolumeTags", "evs"),
		computeDerived("evs", "BatchDeleteVolumeTags", "batchDeleteVolumeTags", "evs"),
		computeDerivedRead("evs", "ShowVolumeTags", "showVolumeTags", "evs"),
		computeDerivedRead("evs", "ListVolumeTags", "listVolumeTags", "evs"),
		// Snapshots, not in Huawei's lists.
		computeDerived("evs", "CreateSnapshot", "createSnapshot", "snapshot"),
		computeDerivedRead("evs", "ListSnapshots", "listSnapshots", "snapshot"),
		computeDerivedRead("evs", "ShowSnapshot", "showSnapshot", "snapshot"),
		computeDerived("evs", "UpdateSnapshot", "updateSnapshot", "snapshot"),
		computeDerived("evs", "DeleteSnapshot", "deleteSnapshot", "snapshot"),
		computeDerived("evs", "RollbackSnapshot", "rollbackSnapshot", "snapshot"),
		// Types, zones, jobs and quotas.
		computeDerivedRead("evs", "CinderListVolumeTypes", "cinderListVolumeTypes", "evs"),
		computeDerivedRead("evs", "CinderListAvailabilityZones", "cinderListAvailabilityZones", "evs"),
		computeDerivedRead("evs", "ShowJob", "showJob", "evs"),
		computeDerivedRead("evs", "CinderListQuotas", "cinderListQuotas", "evs"),

		// RDS. A create's administrator password is hidden by name. Huawei
		// records resizing the flavor and enlarging the storage under one
		// name.
		computeRead("rds", "ListDatastores", "getDataStoreVersion", "database"),
		computeRead("rds", "ListFlavors", "getFlavor", "database"),
		computeWrite("rds", "CreateInstance", "createInstance", "instance"),
		computeRead("rds", "ListInstances", "queryInstanceList", "instance"),
		computeWrite("rds", "DeleteInstance", "deleteInstance", "instance"),
		computeWrite("rds", "StartInstanceRestartAction", "instanceRestart", "instance"),
		computeWrite("rds", "StartResizeFlavorAction", "instanceAction", "instance"),
		computeWrite("rds", "StartInstanceEnlargeVolumeAction", "instanceAction", "instance"),
		computeRead("rds", "ShowStorageUsedSpace", "queryStorageUsedSpace", "instance"),
		computeWrite("rds", "CreateManualBackup", "createManualSnapshot", "backup"),
		computeRead("rds", "ListBackups", "queryBackupsByCondition", "backup"),
		computeWrite("rds", "DeleteManualBackup", "deleteManualSnapshot", "backup"),
		computeRead("rds", "ListJobInfo", "queryTaskListV3", "instance"),
		computeRead("rds", "ShowQuotas", "getRdsQuotas", "instance"),
		computeDerived("rds", "BatchTagAddAction", "batchTagAddAction", "instance"),
		computeDerived("rds", "BatchTagDelAction", "batchTagDelAction", "instance"),
		computeDerivedRead("rds", "ListInstanceTags", "listInstanceTags", "instance"),
		computeDerivedRead("rds", "ListProjectTags", "listProjectTags", "instance"),
	)
}

// computeWrite returns a documented write's trace.
func computeWrite(service, op, name, resource string, secrets ...string) Trace {
	return Trace{Service: service, Operation: op, Name: name, Resource: resource, Secrets: secrets, Source: Documented}
}

// computeRead returns a documented query's trace.
func computeRead(service, op, name, resource string, secrets ...string) Trace {
	t := computeWrite(service, op, name, resource, secrets...)
	t.ReadOnly = true
	return t
}

// computeDerived returns the trace of a write Huawei does not list.
func computeDerived(service, op, name, resource string) Trace {
	t := computeWrite(service, op, name, resource)
	t.Source = Derived
	return t
}

// computeDerivedRead returns the trace of a query Huawei does not list.
func computeDerivedRead(service, op, name, resource string) Trace {
	t := computeDerived(service, op, name, resource)
	t.ReadOnly = true
	return t
}
