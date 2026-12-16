variable "name" {
  description = "Prefix for resource names"
  type        = string
}

variable "vpc_id" {
  description = "VPC ID"
  type        = string
}

variable "vpc_cidr" {
  description = "VPC range allowed to send traffic through the NAT"
  type        = string
}

variable "public_subnet_id" {
  description = "Public subnet for the NAT instance"
  type        = string
}

variable "private_route_table_id" {
  description = "Route table that should send internet traffic to the NAT"
  type        = string
}

variable "instance_profile" {
  description = "IAM instance profile (for SSM troubleshooting)"
  type        = string
}

variable "instance_type" {
  description = "NAT size; t4g.nano is about $3/month if left running"
  type        = string
  default     = "t4g.nano"
}
