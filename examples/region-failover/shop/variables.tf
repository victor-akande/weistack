variable "region" {
  type        = string
  description = "The region this copy of the shop is in."
}

variable "network" {
  type        = string
  description = "The first two numbers of the VPC's addresses; they differ by region."
}

variable "web_servers" {
  type        = number
  description = "How many web servers run here."
}
