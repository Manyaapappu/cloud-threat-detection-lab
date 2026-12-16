variable "name" {
  description = "Prefix for resource names"
  type        = string
}

variable "vpc_cidr" {
  description = "Address range for the whole VPC"
  type        = string
}

variable "azs" {
  description = "Two availability zones. The ALB needs two; everything else uses the first."
  type        = list(string)
}
