# The account the MCP evaluation's questions are about: three teams'
# networks, two servers, public IPs and alert topics. Every answer in
# questions.xml follows from what is here, and none depends on an ID or
# a time, so the answers are the same on every run. Change this file
# and the questions together, and run verify.sh.

terraform {
  required_version = ">= 1.6"
  required_providers {
    huaweicloud = {
      source  = "huaweicloud/huaweicloud"
      version = "1.100.0"
    }
  }
}

variable "access_key" {
  type    = string
  default = "AKWEISTACKMCPEVAL"
}

variable "secret_key" {
  type      = string
  default   = "weistack-does-not-verify-signatures"
  sensitive = true
}

provider "huaweicloud" {
  region      = "ap-southeast-1"
  access_key  = var.access_key
  secret_key  = var.secret_key
  max_retries = 0
  insecure    = true
}

data "huaweicloud_availability_zones" "zones" {}

data "huaweicloud_images_image" "ubuntu" {
  name        = "Ubuntu 22.04 server 64bit"
  most_recent = true
}

# Networks

resource "huaweicloud_vpc" "payments" {
  name = "prod-payments"
  cidr = "10.10.0.0/16"
  description = "Production network of the payments team"
}

resource "huaweicloud_vpc" "analytics" {
  name = "prod-analytics"
  cidr = "10.20.0.0/16"
  description = "Production network of the data team"
}

resource "huaweicloud_vpc" "staging" {
  name = "staging"
  cidr = "172.16.0.0/16"
  description = "Staging network of the platform team"
}

resource "huaweicloud_vpc_subnet" "payments_app" {
  name       = "payments-app"
  cidr       = "10.10.1.0/24"
  gateway_ip = "10.10.1.1"
  vpc_id     = huaweicloud_vpc.payments.id
}

resource "huaweicloud_vpc_subnet" "payments_db" {
  name       = "payments-db"
  cidr       = "10.10.2.0/24"
  gateway_ip = "10.10.2.1"
  vpc_id     = huaweicloud_vpc.payments.id
}

resource "huaweicloud_vpc_subnet" "analytics_etl" {
  name       = "analytics-etl"
  cidr       = "10.20.1.0/24"
  gateway_ip = "10.20.1.1"
  vpc_id     = huaweicloud_vpc.analytics.id
}

resource "huaweicloud_vpc_subnet" "analytics_warehouse" {
  name       = "analytics-warehouse"
  cidr       = "10.20.8.0/22"
  gateway_ip = "10.20.8.1"
  vpc_id     = huaweicloud_vpc.analytics.id
}

resource "huaweicloud_vpc_subnet" "analytics_scratch" {
  name       = "analytics-scratch"
  cidr       = "10.20.64.0/20"
  gateway_ip = "10.20.64.1"
  vpc_id     = huaweicloud_vpc.analytics.id
}

resource "huaweicloud_vpc_subnet" "staging_all" {
  name       = "staging-all"
  cidr       = "172.16.0.0/21"
  gateway_ip = "172.16.0.1"
  vpc_id     = huaweicloud_vpc.staging.id
}

# Security groups

resource "huaweicloud_networking_secgroup" "payments_db" {
  name                 = "payments-db-sg"
  delete_default_rules = true
}

resource "huaweicloud_networking_secgroup_rule" "payments_db_postgres" {
  security_group_id = huaweicloud_networking_secgroup.payments_db.id
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 5432
  port_range_max    = 5432
  remote_ip_prefix  = huaweicloud_vpc_subnet.payments_app.cidr
}

resource "huaweicloud_networking_secgroup" "warehouse" {
  name                 = "analytics-warehouse-sg"
  delete_default_rules = true
}

resource "huaweicloud_networking_secgroup_rule" "warehouse_redshift" {
  security_group_id = huaweicloud_networking_secgroup.warehouse.id
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 5439
  port_range_max    = 5439
  remote_ip_prefix  = huaweicloud_vpc_subnet.analytics_etl.cidr
}

resource "huaweicloud_networking_secgroup_rule" "warehouse_ssh" {
  security_group_id = huaweicloud_networking_secgroup.warehouse.id
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 22
  port_range_max    = 22
  remote_ip_prefix  = huaweicloud_vpc_subnet.staging_all.cidr
}

resource "huaweicloud_networking_secgroup" "web" {
  name                 = "web-public-sg"
  delete_default_rules = true
}

resource "huaweicloud_networking_secgroup_rule" "web" {
  for_each          = toset(["80", "443"])
  security_group_id = huaweicloud_networking_secgroup.web.id
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = tonumber(each.key)
  port_range_max    = tonumber(each.key)
  remote_ip_prefix  = "0.0.0.0/0"
}

# Servers

resource "huaweicloud_compute_instance" "payments_api" {
  name                        = "payments-api-1"
  image_id                    = data.huaweicloud_images_image.ubuntu.id
  flavor_id                   = "s6.small.1"
  security_group_ids          = [huaweicloud_networking_secgroup.web.id]
  availability_zone           = data.huaweicloud_availability_zones.zones.names[0]
  system_disk_type            = "SSD"
  system_disk_size            = 40
  delete_disks_on_termination = true

  network {
    uuid = huaweicloud_vpc_subnet.payments_app.id
  }
}

resource "huaweicloud_compute_instance" "etl_worker" {
  name                        = "etl-worker-1"
  image_id                    = data.huaweicloud_images_image.ubuntu.id
  flavor_id                   = "s6.small.1"
  security_group_ids          = [huaweicloud_networking_secgroup.warehouse.id]
  availability_zone           = data.huaweicloud_availability_zones.zones.names[0]
  system_disk_type            = "SSD"
  system_disk_size            = 40
  delete_disks_on_termination = true

  network {
    uuid = huaweicloud_vpc_subnet.analytics_etl.id
  }
}

# Public IPs: one bound to payments-api-1, one spare.

resource "huaweicloud_vpc_eip" "payments" {
  name = "payments-api-eip"
  publicip {
    type = "5_bgp"
  }
  bandwidth {
    name        = "payments-public-bw"
    size        = 20
    share_type  = "PER"
    charge_mode = "bandwidth"
  }
}

resource "huaweicloud_vpc_eip_associate" "payments" {
  public_ip = huaweicloud_vpc_eip.payments.address
  port_id   = huaweicloud_compute_instance.payments_api.network[0].port
}

resource "huaweicloud_vpc_eip" "spare" {
  name = "spare-eip"
  publicip {
    type = "5_bgp"
  }
  bandwidth {
    name        = "spare-bw"
    size        = 5
    share_type  = "PER"
    charge_mode = "bandwidth"
  }
}

# Alert topics

resource "huaweicloud_smn_topic" "payments" {
  name         = "payments-alerts"
  display_name = "Payments on-call"
  tags         = { team = "payments" }
}

resource "huaweicloud_smn_topic" "etl" {
  name         = "etl-failures"
  display_name = "Data pipeline failures"
  tags         = { team = "data" }
}
