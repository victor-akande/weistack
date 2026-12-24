output "kms_key_id" {
  value = huaweicloud_kms_key.shop.id
}

output "web_servers" {
  value = [for s in huaweicloud_compute_instance.web : s.name]
}
