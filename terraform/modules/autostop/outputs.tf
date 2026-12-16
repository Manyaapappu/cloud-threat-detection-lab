output "schedule_name" {
  description = "Name of the nightly stop schedule"
  value       = aws_scheduler_schedule.nightly_stop.name
}
