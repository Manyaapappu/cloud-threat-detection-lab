variable "region" {
  description = "AWS region for the lab"
  type        = string
  default     = "us-west-2"
}

variable "name" {
  description = "Prefix for every resource name"
  type        = string
  default     = "lab"
}

variable "vpc_cidr" {
  description = "Address range for the lab VPC"
  type        = string
  default     = "10.20.0.0/16"
}

variable "azs" {
  description = "Two availability zones (the ALB needs two)"
  type        = list(string)
  default     = ["us-west-2a", "us-west-2b"]
}

variable "my_ip_cidr" {
  description = "Your public IP as x.x.x.x/32, the only address allowed to reach the ALB"
  type        = string

  validation {
    condition     = can(cidrhost(var.my_ip_cidr, 0)) && endswith(var.my_ip_cidr, "/32")
    error_message = "Use a single address ending in /32, for example 203.0.113.7/32."
  }
}

variable "enable_alb" {
  description = "Create the public load balancer. Turn on only for web-attack sessions."
  type        = bool
  default     = false
}

variable "enable_guardduty" {
  description = "Turn on GuardDuty"
  type        = bool
  default     = true
}

variable "enable_attack_paths" {
  description = "Attack runs: allow lab-data to attack lab-app (SSH, web) and receive stolen data. Turn off after."
  type        = bool
  default     = false
}

variable "github_oidc_sub_prefix" {
  description = "OIDC subject prefix of the repo whose main-branch workflows may use the CI role (owner@id/repo@id)"
  type        = string
  default     = "repo:Manyaapappu@155600474/cloud-threat-detection-lab@1496778369"
}
