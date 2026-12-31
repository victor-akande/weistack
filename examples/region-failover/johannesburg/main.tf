# The shop in Johannesburg (af-south-1): the one customers use.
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
    path = "../state/johannesburg.tfstate"
  }
}

provider "huaweicloud" {
  region = "af-south-1"
  # Keys come from HW_ACCESS_KEY and HW_SECRET_KEY.
}

variable "web_servers" {
  type    = number
  default = 3
}

module "shop" {
  source      = "../shop"
  region      = "af-south-1"
  network     = "10.10"
  web_servers = var.web_servers
}

output "kms_key_id" {
  value = module.shop.kms_key_id
}

output "web_servers" {
  value = module.shop.web_servers
}
