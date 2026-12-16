variable "name" {
  description = "Prefix for resource names"
  type        = string
}

variable "vpc_id" {
  description = "VPC whose traffic is recorded by Flow Logs"
  type        = string
}

variable "enable_guardduty" {
  description = "Turn on GuardDuty (free for the first 30 days)"
  type        = bool
  default     = true
}

variable "log_retention_days" {
  description = "Days to keep CloudTrail and Flow Logs in S3"
  type        = number
  default     = 30
}
