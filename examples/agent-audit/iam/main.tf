# Step 3: the administrator sets up the agent, the reviewer and what CTS
# records, once.
#
# - audit-agent is the AI agent's identity. It may build and remove
#   networks (VPCs, subnets, security groups) and nothing else: no EIPs,
#   nothing in IAM. It has a password, no access key: each session gets
#   temporary credentials that expire (step 4).
# - audit-reviewer reads CTS's traces and changes nothing.
# - CTS records the agent's reads too (support_read_only_services), and a
#   key event notification watches for deleted VPCs.
#
# Run with the administrator's keys (`weistack credentials` on the cloud
# machine). The reviewer's access key is written to ../secrets/.

terraform {
  required_version = ">= 1.6"
  required_providers {
    huaweicloud = {
      source  = "huaweicloud/huaweicloud"
      version = "1.100.0"
    }
  }
}

variable "region" {
  type    = string
  default = "ap-southeast-1"
}

variable "agent_password" {
  type        = string
  sensitive   = true
  description = "The agent's password, from which each session gets its temporary credentials."
}

provider "huaweicloud" {
  region = var.region
  # Keys come from HW_ACCESS_KEY and HW_SECRET_KEY.
}

data "huaweicloud_identity_projects" "region" {
  name = var.region
}

locals {
  project_id = data.huaweicloud_identity_projects.region.projects[0].id
}

# ---- the agent ----------------------------------------------------------------

# Least privilege, by action: the network the agent is asked to build, and
# no more. Anything else it tries is denied, and the denial is a trace.
resource "huaweicloud_identity_role" "agent_network" {
  name        = "audit-agent-network"
  type        = "XA"
  description = "Build and remove VPCs, subnets and security groups"
  policy = jsonencode({
    Version = "1.1"
    Statement = [{
      Effect = "Allow"
      Action = [
        "vpc:vpcs:create", "vpc:vpcs:get", "vpc:vpcs:list", "vpc:vpcs:delete",
        "vpc:subnets:create", "vpc:subnets:get", "vpc:subnets:list", "vpc:subnets:delete",
        "vpc:securityGroups:create", "vpc:securityGroups:get", "vpc:securityGroups:list", "vpc:securityGroups:delete",
      ]
    }]
  })
}

resource "huaweicloud_identity_group" "agents" {
  name        = "audit-agents"
  description = "AI agents: build and remove networks"
}

resource "huaweicloud_identity_group_role_assignment" "agents" {
  group_id   = huaweicloud_identity_group.agents.id
  role_id    = huaweicloud_identity_role.agent_network.id
  project_id = local.project_id
}

resource "huaweicloud_identity_user" "agent" {
  name        = "audit-agent"
  description = "The AI agent; works only with temporary credentials"
  password    = var.agent_password
}

resource "huaweicloud_identity_group_membership" "agents" {
  group = huaweicloud_identity_group.agents.id
  users = [huaweicloud_identity_user.agent.id]
}

# ---- the reviewer ---------------------------------------------------------------

data "huaweicloud_identity_role" "cts_read_only" {
  display_name = "CTS ReadOnlyAccess"
}

resource "huaweicloud_identity_group" "reviewers" {
  name        = "audit-reviewers"
  description = "Read CTS traces, change nothing"
}

resource "huaweicloud_identity_group_role_assignment" "reviewers" {
  group_id   = huaweicloud_identity_group.reviewers.id
  role_id    = data.huaweicloud_identity_role.cts_read_only.id
  project_id = local.project_id
}

resource "huaweicloud_identity_user" "reviewer" {
  name        = "audit-reviewer"
  description = "Reviews what agents did"
  access_type = "programmatic"
}

resource "huaweicloud_identity_group_membership" "reviewers" {
  group = huaweicloud_identity_group.reviewers.id
  users = [huaweicloud_identity_user.reviewer.id]
}

resource "huaweicloud_identity_access_key" "reviewer" {
  user_id     = huaweicloud_identity_user.reviewer.id
  description = "agent-audit reviews"
  secret_file = "${path.module}/../secrets/reviewer.csv"
}

# ---- what CTS records -----------------------------------------------------------

# CTS shows read operations only when asked to. An agent's reads say what
# it looked at before it acted, so show VPC's.
resource "huaweicloud_cts_configuration" "this" {
  is_sync_global_trace       = false
  is_support_read_only       = false
  support_read_only_services = ["VPC"]
}

# A key event: tell the team whenever a VPC is deleted. WeiStack stores the
# notification as CTS does; it has no SMN to send it through yet.
resource "huaweicloud_cts_notification" "vpc_deleted" {
  name           = "audit_vpc_deleted"
  operation_type = "customized"

  operations {
    service     = "VPC"
    resource    = "vpc"
    trace_names = ["deleteVpc"]
  }
}

output "project_id" {
  value = local.project_id
}
