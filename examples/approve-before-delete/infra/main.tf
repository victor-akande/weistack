# One private network with one MySQL database in it.

terraform {
  required_version = ">= 1.6"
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
  # What Terraform remembers goes into state/, which the guide deletes at
  # the end: it holds the database's password.
  backend "local" {
    path = "../state/terraform.tfstate"
  }
}

provider "huaweicloud" {
  region = "ap-southeast-1"
  # The keys come from use.sh, never from this file.

  # Two questions the provider would ask the real cloud's website.
  skip_check_website_type = true
  skip_check_upgrade      = true
}

resource "huaweicloud_vpc" "shop" {
  name = "shop"
  cidr = "10.30.0.0/16"
}

resource "huaweicloud_vpc_subnet" "db" {
  name       = "shop-db"
  cidr       = "10.30.1.0/24"
  gateway_ip = "10.30.1.1"
  vpc_id     = huaweicloud_vpc.shop.id
}

resource "huaweicloud_networking_secgroup" "db" {
  name                 = "shop-db"
  description          = "The database; nobody may connect yet"
  delete_default_rules = true
}

resource "random_password" "db" {
  length           = 20
  min_lower        = 1
  min_upper        = 1
  min_numeric      = 1
  min_special      = 1
  override_special = "!@#%^*-_=+"
}

resource "huaweicloud_rds_instance" "orders" {
  name              = "orders"
  flavor            = "rds.mysql.n1.large.2"
  vpc_id            = huaweicloud_vpc.shop.id
  subnet_id         = huaweicloud_vpc_subnet.db.id
  security_group_id = huaweicloud_networking_secgroup.db.id
  availability_zone = ["ap-southeast-1a"]

  db {
    type     = "MySQL"
    version  = "8.0"
    password = random_password.db.result
  }

  volume {
    type = "CLOUDSSD"
    size = 40
  }
}
