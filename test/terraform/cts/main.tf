# CTS, run by run.sh after the main scenario is destroyed, in two passes
# that share the project's one system tracker:
#
#   1. delete_tracker = false: apply, a second plan with no changes, the
#      trackers and the notification removed from the state and imported
#      back, another plan with no changes, destroy. The system tracker is
#      reset and disabled, not deleted.
#   2. delete_tracker = true, with tags: apply (the system tracker, found
#      disabled, is updated and enabled), a plan with no changes, destroy,
#      which deletes the system tracker.
#
# Tags are set only in the second pass: the providers' importers do not
# read them back.

terraform {
  required_version = ">= 1.6"
  required_providers {
    huaweicloud = {
      source  = "huaweicloud/huaweicloud"
      version = "1.100.0"
    }
  }
}

variable "project_id" {
  type        = string
  description = "The emulator's project ID."
}

variable "access_key" {
  type        = string
  default     = "AKWEISTACKTERRAFORM"
  description = "The access key; with -iam=enforce, run.sh passes the administrator's."
}

variable "secret_key" {
  type        = string
  default     = "weistack-does-not-verify-signatures"
  sensitive   = true
  description = "The secret key that goes with access_key."
}

variable "delete_tracker" {
  type        = bool
  default     = false
  description = "Delete the system tracker on destroy, instead of resetting and disabling it."
}

variable "with_tags" {
  type        = bool
  default     = false
  description = "Tag the trackers."
}

provider "huaweicloud" {
  region     = "ap-southeast-1"
  access_key = var.access_key
  secret_key = var.secret_key
  project_id = var.project_id

  max_retries = 0
  insecure    = true
}

locals {
  tags = var.with_tags ? { env = "tf", owner = "weistack" } : null
}

# The bucket the data tracker follows, and the one traces would be
# transferred to (no file is written in this release).
resource "huaweicloud_obs_bucket" "tracked" {
  bucket = "tf-cts-tracked"
}

resource "huaweicloud_obs_bucket" "transfer" {
  bucket = "tf-cts-transfer"
}

resource "huaweicloud_cts_tracker" "system" {
  bucket_name        = huaweicloud_obs_bucket.transfer.bucket
  file_prefix        = "system"
  compress_type      = "json"
  is_sort_by_service = true
  lts_enabled        = true
  delete_tracker     = var.delete_tracker
  tags               = local.tags
}

resource "huaweicloud_cts_data_tracker" "objects" {
  name                 = "tf-cts-objects"
  data_bucket          = huaweicloud_obs_bucket.tracked.bucket
  data_operation       = ["READ", "WRITE"]
  bucket_name          = huaweicloud_obs_bucket.transfer.bucket
  file_prefix          = "objects"
  obs_retention_period = 30
  compress_type        = "json"
  is_sort_by_service   = false
  lts_enabled          = true
  tags                 = local.tags

  # Its createTracker trace must be recorded while the system tracker is
  # enabled, so that the traces data source below finds it.
  depends_on = [huaweicloud_cts_tracker.system]
}

# No SMN topic: WeiStack does not emulate SMN yet, and CTS only stores
# the notification.
resource "huaweicloud_cts_notification" "changes" {
  name           = "tf_cts_changes"
  operation_type = "customized"

  operations {
    service     = "CTS"
    resource    = "tracker"
    trace_names = ["createTracker", "deleteTracker"]
  }

  operation_users {
    group = "admin"
    users = ["tf-user"]
  }

  filter {
    condition = "OR"
    rule      = ["code != 200", "trace_rating = warning"]
  }
}

resource "huaweicloud_cts_configuration" "this" {
  is_sync_global_trace       = false
  is_support_read_only       = false
  support_read_only_services = ["ECS"]
}

# The data tracker's own createTracker trace must be found. plantimestamp()
# is known when planning, so every plan reads it again. The check is a
# postcondition, not an output: an output read from it would show as a
# change on the plan after the apply that created the tracker.
data "huaweicloud_cts_traces" "created" {
  trace_type    = "system"
  from          = formatdate("YYYY-MM-DD hh:mm:ss", timeadd(plantimestamp(), "-1h"))
  to            = formatdate("YYYY-MM-DD hh:mm:ss", timeadd(plantimestamp(), "1h"))
  service_type  = "CTS"
  resource_type = "tracker"
  resource_id   = huaweicloud_cts_data_tracker.objects.id
  trace_name    = "createTracker"

  lifecycle {
    postcondition {
      condition     = length(self.traces) > 0
      error_message = "ListTraces does not show the data tracker's createTracker trace."
    }
  }
}

output "cts" {
  value = {
    system_status   = huaweicloud_cts_tracker.system.status
    system_lts      = huaweicloud_cts_tracker.system.log_topic_name
    data_status     = huaweicloud_cts_data_tracker.objects.status
    data_topic      = huaweicloud_cts_data_tracker.objects.log_topic_name
    notification_on = huaweicloud_cts_notification.changes.status
  }
}
