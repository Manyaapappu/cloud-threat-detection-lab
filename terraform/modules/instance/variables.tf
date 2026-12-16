variable "name" {
  description = "Name tag and hostname-style label"
  type        = string
}

variable "role" {
  description = "Lab role tag, e.g. wazuh, app, data"
  type        = string
}

variable "instance_type" {
  description = "EC2 size"
  type        = string
}

variable "ami_id" {
  description = "Image to boot"
  type        = string
}

variable "subnet_id" {
  description = "Subnet to launch into"
  type        = string
}

variable "security_group_ids" {
  description = "Firewall groups to attach"
  type        = list(string)
}

variable "instance_profile" {
  description = "IAM instance profile name"
  type        = string
}

variable "root_volume_gb" {
  description = "Root disk size in GB"
  type        = number
}

variable "user_data" {
  description = "Optional boot script"
  type        = string
  default     = null
}
