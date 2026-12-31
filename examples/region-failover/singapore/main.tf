# The shop in Singapore (ap-southeast-3): a small standby, with one web server.
# It has a Terraform state of its own, so that it can be changed while the
# other region is down.

terraform {
  required_version = ">= 1.6"
  required_providers {
    huaweicloud = {
      source  = "huaweicloud/huaweicloud"
      version = "1.100.0"
    }
  }
  backend "local" {
    path = "../state/singapore.tfstate"
  }
}

provider "huaweicloud" {
  region = "ap-southeast-3"
  # Keys come from HW_ACCESS_KEY and HW_SECRET_KEY.
}

variable "web_servers" {
  type    = number
  default = 1
}

module "shop" {
  source      = "../shop"
  region      = "ap-southeast-3"
  network     = "10.20"
  web_servers = var.web_servers
}

output "kms_key_id" {
  value = module.shop.kms_key_id
}

output "web_servers" {
  value = module.shop.web_servers
}
