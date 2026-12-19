# Config (RMS): a resource recorder for VPCs, delivering to the SMN topic
# that the loopback receiver subscribes to (smn.tf) and to an OBS bucket,
# through an agency delegated to Config. run.sh then renames the watched
# VPC, runs a capture and expects the change at the receiver as Huawei's
# ResourceChanged notification.

variable "rms_vpc_name" {
  type        = string
  default     = "tf-rms-watched"
  description = "Name of the VPC Config watches; changed in run.sh."
}

resource "huaweicloud_identity_agency" "rms" {
  name                   = "rms_tracker_agency"
  description            = "Config writes to OBS and SMN"
  delegated_service_name = "op_svc_rms"
  duration               = "FOREVER"
  domain_roles           = ["OBS ReadOnlyAccess"]
}

resource "huaweicloud_obs_bucket" "rms" {
  bucket        = "tf-rms-archive"
  force_destroy = true
}

resource "huaweicloud_vpc" "rms" {
  name = var.rms_vpc_name
  cidr = "10.40.0.0/16"
}

resource "huaweicloud_rms_resource_recorder" "main" {
  agency_name = huaweicloud_identity_agency.rms.name

  selector {
    all_supported  = false
    resource_types = ["vpc.vpcs"]
  }

  obs_channel {
    bucket = huaweicloud_obs_bucket.rms.bucket
    region = "ap-southeast-1"
  }

  smn_channel {
    topic_urn = huaweicloud_smn_topic.main.topic_urn
  }

  depends_on = [huaweicloud_smn_subscription.receiver]
}

output "rms" {
  value = {
    vpc_id      = huaweicloud_vpc.rms.id
    agency_name = huaweicloud_rms_resource_recorder.main.agency_name
    bucket      = one(huaweicloud_rms_resource_recorder.main.obs_channel).bucket
    topic_urn   = one(huaweicloud_rms_resource_recorder.main.smn_channel).topic_urn
    region      = one(huaweicloud_rms_resource_recorder.main.smn_channel).region
    project_id  = one(huaweicloud_rms_resource_recorder.main.smn_channel).project_id
  }
}
