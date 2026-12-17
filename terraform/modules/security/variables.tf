variable "name" {
  description = "Prefix for resource names"
  type        = string
}

variable "vpc_id" {
  description = "VPC ID"
  type        = string
}

variable "alb_allowed_cidr" {
  description = "Your public IP as x.x.x.x/32. Only this address can reach the ALB."
  type        = string
}

variable "enable_attack_paths" {
  description = "Open the extra paths Phase 3 attacks need (data host acting as the attacker). Keep false otherwise."
  type        = bool
  default     = false
}
