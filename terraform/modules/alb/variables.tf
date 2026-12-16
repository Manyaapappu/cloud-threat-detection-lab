variable "name" {
  description = "Prefix for resource names"
  type        = string
}

variable "vpc_id" {
  description = "VPC ID"
  type        = string
}

variable "public_subnet_ids" {
  description = "Two public subnets in different AZs"
  type        = list(string)
}

variable "security_group_id" {
  description = "ALB security group (HTTP from my IP only)"
  type        = string
}

variable "app_instance_id" {
  description = "Juice Shop server"
  type        = string
}
