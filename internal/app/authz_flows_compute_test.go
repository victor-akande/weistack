package app

import "slices"

// serverSteps create a network and a server in it.
var serverSteps = []authzStep{
	{req: "vpc POST /v1/$p/vpcs", body: `{"vpc":{"name":"v","cidr":"192.168.0.0/16"}}`, save: "vpc=vpc.id"},
	{req: "vpc POST /v1/$p/subnets", body: `{"subnet":{"name":"s","cidr":"192.168.0.0/24","gateway_ip":"192.168.0.1","vpc_id":"$vpc"}}`, save: "subnet=subnet.id"},
	{req: "ecs POST /v1/$p/cloudservers", body: serverBody, save: "server=serverIds.0"},
}

const (
	serverBody = `{"server":{"name":"s","imageRef":"455b5860-f96d-5d89-baaa-ec6adb758c5b","flavorRef":"s6.large.2","vpcid":"$vpc","nics":[{"subnet_id":"$subnet"}],"root_volume":{"volumetype":"GPSSD"}}}`
	volumeBody = `{"volume":{"name":"v","availability_zone":"ap-southeast-1a","volume_type":"GPSSD","size":10}}`
)

// computeFlows write servers, disks, images and databases.
var computeFlows = []authzFlow{
	{name: "ecs", steps: slices.Concat(serverSteps, []authzStep{
		{req: "ecs PUT /v1/$p/cloudservers/$server", body: `{"server":{"name":"renamed"}}`},
		{req: "ecs POST /v1/$p/cloudservers/$server/tags/action", body: addTags, deny: "ecs:cloudServers:batchCreateServerTags"},
		{req: "ecs POST /v1/$p/cloudservers/$server/tags/action", body: deleteTags, deny: "ecs:cloudServers:batchDeleteServerTags"},
		{req: "ecs POST /v1/$p/cloudservers/action", body: `{"reboot":{"type":"SOFT","servers":[{"id":"$server"}]}}`, deny: "ecs:cloudServers:reboot"},
		{req: "ecs POST /v1/$p/cloudservers/action", body: `{"os-stop":{"servers":[{"id":"$server"}]}}`, deny: "ecs:cloudServers:stop"},
		{req: "ecs POST /v1/$p/cloudservers/$server/resize", body: `{"resize":{"flavorRef":"s6.xlarge.2"}}`},
		{req: "ecs POST /v1/$p/cloudservers/action", body: `{"os-start":{"servers":[{"id":"$server"}]}}`, deny: "ecs:cloudServers:start"},
		{req: "evs POST /v2.1/$p/cloudvolumes", body: volumeBody, save: "volume=volume_ids.0"},
		{req: "ecs POST /v1/$p/cloudservers/$server/attachvolume", body: `{"volumeAttachment":{"volumeId":"$volume"}}`},
		{req: "ecs PUT /v1/$p/cloudservers/$server/block_device/$volume", body: `{"block_device":{"delete_on_termination":true}}`},
		{req: "ecs DELETE /v1/$p/cloudservers/$server/detachvolume/$volume"},
		{req: "ecs GET /v1/$p/cloudservers/$server", save: "port=server.addresses.$vpc.0.OS-EXT-IPS:port_id"},
		{req: "vpc POST /v1/$p/publicips", body: `{"publicip":{"type":"5_bgp"},"bandwidth":{"name":"b","size":5,"share_type":"PER"}}`, save: "eip=publicip.id"},
		{req: "vpc POST /v3/$p/eip/publicips/$eip/associate-instance", body: `{"publicip":{"associate_instance_type":"PORT","associate_instance_id":"$port"}}`},
		{req: "vpc POST /v3/$p/eip/publicips/$eip/disassociate-instance"},
		{req: "ecs POST /v1/$p/cloudservers/delete", body: `{"servers":[{"id":"$server"}]}`},
		{req: "ecs POST /v1.1/$p/cloudservers", body: serverBody},
		{req: "ecs POST /v2.1/$p/os-keypairs", body: `{"keypair":{"name":"k"}}`},
		{req: "ecs DELETE /v2.1/$p/os-keypairs/k"},
	})},
	{name: "evs", steps: []authzStep{
		{req: "evs POST /v2.1/$p/cloudvolumes", body: volumeBody, save: "volume=volume_ids.0"},
		{req: "evs PUT /v2/$p/cloudvolumes/$volume", body: `{"volume":{"name":"renamed"}}`},
		{req: "evs POST /v2/$p/cloudvolumes/$volume/tags/action", body: addTags, deny: "evs:volumes:tagResource"},
		{req: "evs POST /v2/$p/cloudvolumes/$volume/tags/action", body: deleteTags, deny: "evs:volumes:unTagResource"},
		{req: "evs POST /v2/$p/cloudsnapshots", body: `{"snapshot":{"volume_id":"$volume","name":"s"}}`, save: "snapshot=snapshot.id"},
		{req: "evs PUT /v2/$p/cloudsnapshots/$snapshot", body: `{"snapshot":{"name":"renamed"}}`},
		{req: "evs POST /v2/$p/cloudsnapshots/$snapshot/rollback", body: `{"rollback":{"volume_id":"$volume"}}`},
		{req: "evs DELETE /v2/$p/cloudsnapshots/$snapshot"},
		{req: "evs POST /v2.1/$p/cloudvolumes/$volume/action", body: `{"os-extend":{"new_size":20}}`},
		{req: "evs DELETE /v2/$p/cloudvolumes/$volume"},
	}},
	{name: "ims", steps: slices.Concat(serverSteps, []authzStep{
		{req: "ims POST /v2/cloudimages/action", body: `{"name":"i","instance_id":"$server"}`, save: "job=job_id"},
		{req: "ims GET /v1/$p/jobs/$job", save: "image=entities.image_id"},
		{req: "ims PATCH /v2/cloudimages/$image", body: `[{"op":"replace","path":"/name","value":"renamed"}]`},
		{req: "ims POST /v2/$p/images/$image/tags", body: addTag},
		{req: "ims DELETE /v2/$p/images/$image/tags/k"},
		{req: "ims POST /v2/$p/images/$image/tags/action", body: addTags},
		{req: "ims POST /v2/$p/images/$image/tags/action", body: deleteTags},
		{req: "ims DELETE /v2/images/$image", body: `{"delete_backup":false}`},
	})},
	{name: "rds", steps: []authzStep{
		{req: "vpc POST /v1/$p/vpcs", body: `{"vpc":{"name":"v","cidr":"192.168.0.0/16"}}`, save: "vpc=vpc.id"},
		{req: "vpc POST /v1/$p/subnets", body: `{"subnet":{"name":"s","cidr":"192.168.0.0/24","gateway_ip":"192.168.0.1","vpc_id":"$vpc"}}`, save: "subnet=subnet.id"},
		{req: "vpc POST /v1/$p/security-groups", body: `{"security_group":{"name":"g"}}`, save: "group=security_group.id"},
		{req: "rds POST /v3/$p/instances", body: `{"name":"flow-rds","datastore":{"type":"MySQL","version":"8.0"},"flavor_ref":"rds.mysql.n1.large.2","volume":{"type":"CLOUDSSD","size":100},"region":"ap-southeast-1","availability_zone":"ap-southeast-1a","vpc_id":"$vpc","subnet_id":"$subnet","security_group_id":"$group","password":"Weistack@2026"}`, save: "db=instance.id"},
		{req: "rds POST /v3/$p/instances/$db/tags/action", body: addTags, deny: "rds:instance:createTag"},
		{req: "rds POST /v3/$p/instances/$db/tags/action", body: deleteTags, deny: "rds:instance:deleteTag"},
		{req: "rds POST /v3/$p/instances/$db/action", body: `{"restart":{}}`, deny: "rds:instance:restart"},
		{req: "rds POST /v3/$p/instances/$db/action", body: `{"enlarge_volume":{"size":200}}`, deny: "rds:instance:extendSpace"},
		{req: "rds POST /v3/$p/instances/$db/action", body: `{"resize_flavor":{"spec_code":"rds.mysql.n1.xlarge.2"}}`, deny: "rds:instance:modifySpec"},
		{req: "rds POST /v3/$p/backups", body: `{"instance_id":"$db","name":"nightly"}`, save: "backup=backup.id"},
		{req: "rds DELETE /v3/$p/backups/$backup"},
		{req: "rds DELETE /v3/$p/instances/$db"},
	}},
}
