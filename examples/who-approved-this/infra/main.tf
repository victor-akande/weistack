# One private network with two MySQL databases in it.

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
  # the end: it holds the databases' password.
  backend "local" {
    path = "../state/terraform.tfstate"
  }
}

provider "huaweicloud" {
  region = "ap-southeast-1"
  # The keys come from the guide's commands, never from this file.

  # Two questions the provider would ask the real cloud's website.
  skip_check_website_type = true
  skip_check_upgrade      = true
}

resource "huaweicloud_vpc" "office" {
  name = "office"
  cidr = "10.40.0.0/16"
}

resource "huaweicloud_vpc_subnet" "db" {
  name       = "office-db"
  cidr       = "10.40.1.0/24"
  gateway_ip = "10.40.1.1"
  vpc_id     = huaweicloud_vpc.office.id
}

resource "huaweicloud_networking_secgroup" "db" {
  name                 = "office-db"
  description          = "The databases; nobody may connect yet"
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

# payroll is in use: the company pays its people with it. payroll-old is
# what they had before, and nobody needs it any more.
resource "huaweicloud_rds_instance" "db" {
  for_each = toset(["payroll", "payroll-old"])

  name              = each.key
  flavor            = "rds.mysql.n1.large.2"
  vpc_id            = huaweicloud_vpc.office.id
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
