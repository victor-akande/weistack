# The ticket shop in one region. ../johannesburg and ../singapore both use
# this module, so the two regions cannot drift apart.
#
#   VPC, with a web subnet and a db subnet
#   load balancer (ELB, HTTP port 80) with a public address (EIP)
#   web servers, as many as var.web_servers says
#   database (RDS MySQL), reachable from the web servers only
#   KMS key: encrypts the database, its password and the bucket
#   CSMS secret: the database's password
#   OBS bucket: the orders, and the other region's backups

terraform {
  required_providers {
    huaweicloud = {
      source  = "huaweicloud/huaweicloud"
      version = "1.100.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "3.7.2"
    }
  }
}

data "huaweicloud_availability_zones" "zones" {}

data "huaweicloud_images_image" "ubuntu" {
  name        = "Ubuntu 22.04 server 64bit"
  most_recent = true
}

locals {
  zones = data.huaweicloud_availability_zones.zones.names
}

# ---- encryption: a key and a secret that never leave the region ----------------

# A deleted key keeps its alias for 7 days, so each new key gets its own.
resource "random_id" "key" {
  byte_length = 3
}

resource "huaweicloud_kms_key" "shop" {
  key_alias    = "ticketshop-${random_id.key.hex}"
  pending_days = "7"
}

resource "random_password" "db" {
  length           = 20
  special          = true
  override_special = "-_"
  min_upper        = 1
  min_lower        = 1
  min_numeric      = 1
  min_special      = 1
}

resource "huaweicloud_csms_secret" "db_password" {
  name        = "ticketshop-db-password"
  secret_text = random_password.db.result
  kms_key_id  = huaweicloud_kms_key.shop.id
}

# ---- network ---------------------------------------------------------------------

resource "huaweicloud_vpc" "shop" {
  name = "ticketshop"
  cidr = "${var.network}.0.0/16"
}

resource "huaweicloud_vpc_subnet" "web" {
  name       = "ticketshop-web"
  cidr       = "${var.network}.1.0/24"
  gateway_ip = "${var.network}.1.1"
  vpc_id     = huaweicloud_vpc.shop.id
}

resource "huaweicloud_vpc_subnet" "db" {
  name       = "ticketshop-db"
  cidr       = "${var.network}.2.0/24"
  gateway_ip = "${var.network}.2.1"
  vpc_id     = huaweicloud_vpc.shop.id
}

resource "huaweicloud_networking_secgroup" "web" {
  name                 = "ticketshop-web"
  delete_default_rules = true
}

resource "huaweicloud_networking_secgroup_rule" "web_http" {
  security_group_id = huaweicloud_networking_secgroup.web.id
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 80
  port_range_max    = 80
  remote_ip_prefix  = huaweicloud_vpc_subnet.web.cidr
}

resource "huaweicloud_networking_secgroup" "db" {
  name                 = "ticketshop-db"
  delete_default_rules = true
}

resource "huaweicloud_networking_secgroup_rule" "db_mysql" {
  security_group_id = huaweicloud_networking_secgroup.db.id
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 3306
  port_range_max    = 3306
  remote_group_id   = huaweicloud_networking_secgroup.web.id
}

# ---- web servers behind a load balancer -------------------------------------------

resource "huaweicloud_compute_instance" "web" {
  count                       = var.web_servers
  name                        = "ticketshop-web-${count.index + 1}"
  image_id                    = data.huaweicloud_images_image.ubuntu.id
  flavor_id                   = "s6.medium.2"
  security_group_ids          = [huaweicloud_networking_secgroup.web.id]
  availability_zone           = local.zones[count.index % length(local.zones)]
  system_disk_type            = "SSD"
  system_disk_size            = 40
  delete_disks_on_termination = true

  network {
    uuid = huaweicloud_vpc_subnet.web.id
  }
}

resource "huaweicloud_vpc_eip" "lb" {
  name = "ticketshop-lb"
  publicip {
    type = "5_bgp"
  }
  bandwidth {
    name        = "ticketshop-lb"
    size        = 20
    share_type  = "PER"
    charge_mode = "traffic"
  }
}

data "huaweicloud_elb_flavors" "l7" {
  type = "L7"
}

resource "huaweicloud_elb_loadbalancer" "shop" {
  name              = "ticketshop"
  vpc_id            = huaweicloud_vpc.shop.id
  ipv4_subnet_id    = huaweicloud_vpc_subnet.web.ipv4_subnet_id
  ipv4_eip_id       = huaweicloud_vpc_eip.lb.id
  l7_flavor_id      = data.huaweicloud_elb_flavors.l7.flavors[0].id
  availability_zone = local.zones
}

resource "huaweicloud_elb_listener" "http" {
  name            = "ticketshop-http"
  protocol        = "HTTP"
  protocol_port   = 80
  loadbalancer_id = huaweicloud_elb_loadbalancer.shop.id
}

resource "huaweicloud_elb_pool" "web" {
  name        = "ticketshop-web"
  protocol    = "HTTP"
  lb_method   = "ROUND_ROBIN"
  listener_id = huaweicloud_elb_listener.http.id
}

resource "huaweicloud_elb_member" "web" {
  count         = var.web_servers
  pool_id       = huaweicloud_elb_pool.web.id
  address       = huaweicloud_compute_instance.web[count.index].access_ip_v4
  protocol_port = 80
  subnet_id     = huaweicloud_vpc_subnet.web.ipv4_subnet_id
}

# ---- database ---------------------------------------------------------------------

resource "huaweicloud_rds_instance" "db" {
  name              = "ticketshop"
  flavor            = "rds.mysql.n1.large.2"
  vpc_id            = huaweicloud_vpc.shop.id
  subnet_id         = huaweicloud_vpc_subnet.db.id
  security_group_id = huaweicloud_networking_secgroup.db.id
  availability_zone = [local.zones[0]]

  db {
    type     = "MySQL"
    version  = "8.0"
    password = random_password.db.result
  }

  volume {
    type               = "CLOUDSSD"
    size               = 40
    disk_encryption_id = huaweicloud_kms_key.shop.id
  }
}

# ---- orders and backups --------------------------------------------------------------

# Every file is encrypted with this region's key, whoever writes it.
resource "huaweicloud_obs_bucket" "shop" {
  bucket        = "ticketshop-${var.region}"
  acl           = "private"
  encryption    = true
  sse_algorithm = "kms"
  kms_key_id    = huaweicloud_kms_key.shop.id
  force_destroy = true # for this guide only: "destroy" deletes the orders too
}
