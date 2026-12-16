variable "name" {
  description = "Prefix for resource names"
  type        = string
}

variable "instance_ids" {
  description = "Servers to stop every night"
  type        = list(string)
}

variable "schedule" {
  description = "When to stop, in cron format, evaluated in the timezone below"
  type        = string
  default     = "cron(0 23 * * ? *)" # 11:00 pm every day
}

variable "timezone" {
  description = "Timezone for the schedule; handles daylight saving automatically"
  type        = string
  default     = "America/Los_Angeles"
}
