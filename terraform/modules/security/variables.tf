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
