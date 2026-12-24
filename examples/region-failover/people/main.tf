# Step 3: the administrator sets up who may do what, once.
#
# - shop-operator builds both regions and runs the failover.
# - shop-app is the shop itself: it saves and copies orders, and can
#   neither delete anything nor change the stack.
#
# IAM is a global service: these users work in every region, and keep
# working while one region is down.

terraform {
  required_version = ">= 1.6"
  required_providers {
    huaweicloud = {
      source  = "huaweicloud/huaweicloud"
      version = "1.100.0"
    }
  }
  backend "local" {
    path = "../state/people.tfstate"
  }
}

provider "huaweicloud" {
  region = "af-south-1"
  # Keys come from HW_ACCESS_KEY and HW_SECRET_KEY.
}

data "huaweicloud_account" "current" {}

# ---- the operator -------------------------------------------------------------

data "huaweicloud_identity_role" "operator" {
  for_each = toset([
    "VPC FullAccess", "ECS FullAccess", "EVS FullAccess", "IMS ReadOnlyAccess",
    "ELB FullAccess", "RDS FullAccess", "KMS Administrator", "CSMS FullAccess",
  ])
  display_name = each.value
}

data "huaweicloud_identity_role" "obs_admin" {
  display_name = "OBS Administrator"
}

# Terraform looks up each region's project by its name.
resource "huaweicloud_identity_role" "find_projects" {
  name        = "shop-find-projects"
  type        = "AX"
  description = "List the account's projects"
  policy = jsonencode({
    Version   = "1.1"
    Statement = [{ Effect = "Allow", Action = ["iam:projects:list"] }]
  })
}

resource "huaweicloud_identity_group" "operators" {
  name        = "shop-operators"
  description = "Build the shop in every region, and fail it over"
}

# "all" is every project of the account, so every region.
resource "huaweicloud_identity_group_role_assignment" "operators" {
  for_each   = data.huaweicloud_identity_role.operator
  group_id   = huaweicloud_identity_group.operators.id
  role_id    = each.value.id
  project_id = "all"
}

# OBS and IAM are global services: their permissions are granted for the
# account, not for a project.
resource "huaweicloud_identity_group_role_assignment" "operators_global" {
  for_each = {
    obs      = data.huaweicloud_identity_role.obs_admin.id
    projects = huaweicloud_identity_role.find_projects.id
  }
  group_id  = huaweicloud_identity_group.operators.id
  role_id   = each.value
  domain_id = data.huaweicloud_account.current.id
}

# ---- the shop -------------------------------------------------------------------

resource "huaweicloud_identity_role" "orders" {
  name        = "shop-orders"
  type        = "AX"
  description = "Read and write files in OBS, delete nothing"
  policy = jsonencode({
    Version = "1.1"
    Statement = [{
      Effect = "Allow"
      Action = ["obs:bucket:listBucket", "obs:object:getObject", "obs:object:putObject"]
    }]
  })
}

# The buckets are encrypted, so using them takes KMS's permission too.
resource "huaweicloud_identity_role" "encryption" {
  name        = "shop-encryption"
  type        = "XA"
  description = "Encrypt and decrypt with the regions' keys"
  policy = jsonencode({
    Version = "1.1"
    Statement = [{
      Effect = "Allow"
      Action = ["kms:cmk:createDataKey", "kms:cmk:decryptDataKey"]
    }]
  })
}

resource "huaweicloud_identity_group" "apps" {
  name        = "shop-apps"
  description = "The shop's own program"
}

resource "huaweicloud_identity_group_role_assignment" "orders" {
  group_id  = huaweicloud_identity_group.apps.id
  role_id   = huaweicloud_identity_role.orders.id
  domain_id = data.huaweicloud_account.current.id
}

resource "huaweicloud_identity_group_role_assignment" "encryption" {
  group_id   = huaweicloud_identity_group.apps.id
  role_id    = huaweicloud_identity_role.encryption.id
  project_id = "all"
}

# ---- users and their keys --------------------------------------------------------

locals {
  users = {
    operator = huaweicloud_identity_group.operators.id
    app      = huaweicloud_identity_group.apps.id
  }
}

resource "huaweicloud_identity_user" "shop" {
  for_each    = local.users
  name        = "shop-${each.key}"
  access_type = "programmatic"
}

resource "huaweicloud_identity_group_membership" "shop" {
  for_each = local.users
  group    = each.value
  users    = [huaweicloud_identity_user.shop[each.key].id]
}

resource "huaweicloud_identity_access_key" "shop" {
  for_each    = local.users
  user_id     = huaweicloud_identity_user.shop[each.key].id
  secret_file = "${path.module}/../state/${each.key}.csv"
}
