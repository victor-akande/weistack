package app

import "slices"

// serverSteps create a network and a server in it.
var serverSteps = slices.Concat(networkSteps, []authzStep{
	{req: "ecs POST /v1/$p/cloudservers", body: flowServerBody, save: "server=serverIds.0", perm: "ecs:cloudServers:createServers @ ecs:instance:*"},
})

const (
	flowServerBody = `{"server":{"name":"s-$n","imageRef":"455b5860-f96d-5d89-baaa-ec6adb758c5b","flavorRef":"s6.large.2","vpcid":"$vpc","nics":[{"subnet_id":"$subnet"}],"root_volume":{"volumetype":"GPSSD"}}}`
	volumeBody     = `{"volume":{"name":"v-$n","availability_zone":"ap-southeast-1a","volume_type":"GPSSD","size":10}}`
	rdsBody        = `{"name":"flow-rds-$n","datastore":{"type":"MySQL","version":"8.0"},"flavor_ref":"rds.mysql.n1.large.2","volume":{"type":"CLOUDSSD","size":100},"region":"ap-southeast-1","availability_zone":"ap-southeast-1a","vpc_id":"$vpc","subnet_id":"$subnet","security_group_id":"$group","password":"Weistack@2026"}`
)

// volumeCreate creates a disk.
var volumeCreate = authzStep{req: "evs POST /v2.1/$p/cloudvolumes", body: volumeBody, save: "volume=volume_ids.0", perm: "evs:volumes:create @ evs:volume:*"}

// computeFlows use servers, disks, images and databases.
var computeFlows = []authzFlow{
	{name: "ecs", steps: slices.Concat(serverSteps, []authzStep{
		{req: "ecs GET /v1/$p/cloudservers/$server", save: "port=server.addresses.$vpc.0.OS-EXT-IPS:port_id", perm: "ecs:cloudServers:showServer @ ecs:instance:$server"},
		{req: "vpc GET /v1/$p/ports/$port", perm: "vpc:ports:get @ vpc:port:$port"},
		{req: "ecs PUT /v1/$p/cloudservers/$server", body: `{"server":{"name":"renamed-$n"}}`, perm: "ecs:cloudServers:updateServer @ ecs:instance:$server"},
		{req: "ecs POST /v1/$p/cloudservers/$server/tags/action", body: addTags, perm: "ecs:cloudServers:batchCreateServerTags @ ecs:instance:$server"},
		{req: "ecs GET /v1/$p/cloudservers/$server/tags", perm: "ecs:cloudServers:showServerTags @ ecs:instance:$server"},
		{req: "ecs POST /v1/$p/cloudservers/$server/tags/action", body: deleteTags, perm: "ecs:cloudServers:batchDeleteServerTags @ ecs:instance:$server"},
		{req: "ecs POST /v1/$p/cloudservers/action", body: `{"reboot":{"type":"SOFT","servers":[{"id":"$server"}]}}`, perm: "ecs:cloudServers:reboot @ ecs:instance:$server"},
		{req: "ecs POST /v1/$p/cloudservers/action", body: `{"os-stop":{"servers":[{"id":"$server"}]}}`, perm: "ecs:cloudServers:stop @ ecs:instance:$server"},
		{req: "ecs POST /v1/$p/cloudservers/$server/resize", body: `{"resize":{"flavorRef":"s6.xlarge.2"}}`, perm: "ecs:cloudServers:resize @ ecs:instance:$server"},
		{req: "ecs POST /v1/$p/cloudservers/action", body: `{"os-start":{"servers":[{"id":"$server"}]}}`, perm: "ecs:cloudServers:start @ ecs:instance:$server"},
		volumeCreate,
		{req: "ecs POST /v1/$p/cloudservers/$server/attachvolume", body: `{"volumeAttachment":{"volumeId":"$volume"}}`, perm: "ecs:cloudServers:attach @ ecs:instance:$server"},
		{req: "ecs GET /v1/$p/cloudservers/$server/block_device", perm: "ecs:cloudServers:listServerVolumeAttachments @ ecs:instance:$server"},
		{req: "ecs GET /v1/$p/cloudservers/$server/block_device/$volume", perm: "ecs:cloudServers:showServerBlockDevice @ ecs:instance:$server"},
		{req: "ecs PUT /v1/$p/cloudservers/$server/block_device/$volume", body: `{"block_device":{"delete_on_termination":true}}`, perm: "ecs:cloudServers:updateServerBlockDevice @ ecs:instance:$server"},
		{req: "ecs DELETE /v1/$p/cloudservers/$server/detachvolume/$volume", perm: "ecs:cloudServers:detachVolume @ ecs:instance:$server"},
		eipStep,
		{req: "vpc POST /v3/$p/eip/publicips/$eip/associate-instance", body: `{"publicip":{"associate_instance_type":"PORT","associate_instance_id":"$port"}}`, perm: "eip:publicIps:associateInstance @ vpc:publicip:$eip"},
		{req: "vpc POST /v3/$p/eip/publicips/$eip/disassociate-instance", perm: "eip:publicIps:disassociateInstance @ vpc:publicip:$eip"},
		{req: "ecs POST /v1/$p/cloudservers/delete", body: `{"servers":[{"id":"$server"}]}`, perm: "ecs:cloudServers:deleteServers @ ecs:instance:$server"},
		{req: "ecs POST /v1.1/$p/cloudservers", body: flowServerBody, perm: "ecs:cloudServers:createServers @ ecs:instance:*"},
		{req: "ecs POST /v2.1/$p/os-keypairs", body: `{"keypair":{"name":"k-$n"}}`, perm: "ecs:serverKeypairs:create @ ecs:keypair:*"},
		{req: "ecs GET /v2.1/$p/os-keypairs/k-$n", perm: "ecs:serverKeypairs:get @ ecs:keypair:k-$n"},
		{req: "ecs DELETE /v2.1/$p/os-keypairs/k-$n", perm: "ecs:serverKeypairs:delete @ ecs:keypair:k-$n"},
		keyCreate("nova"),
		{req: "ecs POST /v2.1/$p/os-keypairs", body: `{"keypair":{"name":"sealed-$n","key_protection":{` + underKey + `}}}`, perm: "ecs:serverKeypairs:create @ ecs:keypair:*" + protects},
	})},
	// Huawei's page lists no resource type for reading, changing and
	// rolling back a snapshot, although it documents the snapshot's name.
	// WeiStack checks them on the snapshot, and rolling back on the disk too.
	{name: "evs", steps: slices.Concat([]authzStep{
		volumeCreate,
		{req: "evs GET /v2/$p/cloudvolumes/$volume", perm: "evs:volumes:get @ evs:volume:$volume"},
		{req: "evs PUT /v2/$p/cloudvolumes/$volume", body: `{"volume":{"name":"renamed-$n"}}`, perm: "evs:volumes:update @ evs:volume:$volume"},
		{req: "evs POST /v2/$p/cloudvolumes/$volume/tags/action", body: addTags, perm: "evs:volumes:tagResource @ evs:volume:$volume"},
		{req: "evs GET /v2/$p/cloudvolumes/$volume/tags", perm: "evs:volumes:listTagsForResource @ evs:volume:$volume"},
		{req: "evs POST /v2/$p/cloudvolumes/$volume/tags/action", body: deleteTags, perm: "evs:volumes:unTagResource @ evs:volume:$volume"},
		{req: "evs POST /v2/$p/cloudsnapshots", body: `{"snapshot":{"volume_id":"$volume","name":"s-$n"}}`, save: "snapshot=snapshot.id", perm: "evs:snapshots:create @ evs:volume:$volume evs:snapshot:*"},
		{req: "evs GET /v2/$p/cloudsnapshots/$snapshot", perm: "evs:snapshots:get @ evs:snapshot:$snapshot"},
		{req: "evs PUT /v2/$p/cloudsnapshots/$snapshot", body: `{"snapshot":{"name":"renamed-$n"}}`, perm: "evs:snapshots:update @ evs:snapshot:$snapshot"},
		{req: "evs POST /v2/$p/cloudsnapshots/$snapshot/rollback", body: `{"rollback":{"volume_id":"$volume"}}`, perm: "evs:snapshots:rollback @ evs:snapshot:$snapshot evs:volume:$volume"},
		{req: "evs DELETE /v2/$p/cloudsnapshots/$snapshot", perm: "evs:snapshots:delete @ evs:snapshot:$snapshot"},
		{req: "evs POST /v2.1/$p/cloudvolumes/$volume/action", body: `{"os-extend":{"new_size":20}}`, perm: "evs:volumes:resize @ evs:volume:$volume"},
		{req: "evs DELETE /v2/$p/cloudvolumes/$volume", perm: "evs:volumes:delete @ evs:volume:$volume"},
	})},
	// The page lists no resource type for a batch of an image's tags
	// either; WeiStack checks it on the image.
	{name: "ims", steps: slices.Concat(serverSteps, []authzStep{
		{req: "ims POST /v2/cloudimages/action", body: `{"name":"i-$n","instance_id":"$server"}`, save: "job=job_id", perm: "ims:serverImages:create @ ims:image:*"},
		{req: "ims GET /v1/$p/jobs/$job", save: "image=entities.image_id", perm: "ims:images:getJob"},
		{req: "ims GET /v2/images/$image", perm: "ims:images:get @ ims:image:$image"},
		{req: "ims PATCH /v2/cloudimages/$image", body: `[{"op":"replace","path":"/name","value":"renamed-$n"}]`, perm: "ims:images:updateImage @ ims:image:$image"},
	}, tagSteps("ims", "/v2/$p/images/$image", "ims:image:$image", tagActions{
		add: "ims:images:setTags", remove: "ims:images:deleteTags", list: "ims:images:showImageTags",
		batchAdd: "ims:images:setOrDeleteTags", batchRemove: "ims:images:setOrDeleteTags",
	}), []authzStep{
		{req: "ims DELETE /v2/images/$image", body: `{"delete_backup":false}`, perm: "ims:images:deleteImage @ ims:image:$image"},
	})},
	{name: "rds", steps: slices.Concat(networkSteps, []authzStep{
		{req: "vpc POST /v1/$p/security-groups", body: `{"security_group":{"name":"g-$n"}}`, save: "group=security_group.id"},
		{req: "rds POST /v3/$p/instances", body: rdsBody, save: "db=instance.id", perm: "rds:instance:create"},
		{req: "rds POST /v3/$p/instances/$db/tags/action", body: addTags, perm: "rds:instance:createTag @ rds:instance:$db"},
		{req: "rds GET /v3/$p/instances/$db/tags", perm: "rds:instance:get @ rds:instance:$db"},
		{req: "rds POST /v3/$p/instances/$db/tags/action", body: deleteTags, perm: "rds:instance:deleteTag @ rds:instance:$db"},
		{req: "rds POST /v3/$p/instances/$db/action", body: `{"restart":{}}`, perm: "rds:instance:restart @ rds:instance:$db"},
		{req: "rds POST /v3/$p/instances/$db/action", body: `{"enlarge_volume":{"size":200}}`, perm: "rds:instance:extendSpace @ rds:instance:$db"},
		{req: "rds POST /v3/$p/instances/$db/action", body: `{"resize_flavor":{"spec_code":"rds.mysql.n1.xlarge.2"}}`, perm: "rds:instance:modifySpec"},
		{req: "rds POST /v3/$p/backups", body: `{"instance_id":"$db","name":"nightly-$n"}`, save: "backup=backup.id", perm: "rds:backup:create"},
		{req: "rds DELETE /v3/$p/backups/$backup", perm: "rds:backup:delete"},
		{req: "rds DELETE /v3/$p/instances/$db", perm: "rds:instance:deleteInstance @ rds:instance:$db"},
	})},
}
