variable "name" {
  description = "Prefix for resource names"
  type        = string
}

variable "github_repo" {
  description = "owner/repo allowed to use the role"
  type        = string
}

variable "wazuh_instance_id" {
  description = "Wazuh server: the only instance the workflow may send commands to"
  type        = string
}

variable "instance_ids" {
  description = "Instances the workflow may start and stop (Wazuh and the NAT)"
  type        = list(string)
}
