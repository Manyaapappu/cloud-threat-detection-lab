output "bucket" {
  description = "S3 bucket holding CloudTrail and Flow Logs"
  value       = aws_s3_bucket.logs.bucket
}

output "trail_name" {
  description = "CloudTrail trail name"
  value       = aws_cloudtrail.this.name
}

output "bucket_arn" {
  description = "ARN of the logs bucket"
  value       = aws_s3_bucket.logs.arn
}

output "guardduty_log_group" {
  description = "CloudWatch log group with GuardDuty findings"
  value       = aws_cloudwatch_log_group.guardduty.name
}

output "guardduty_log_group_arn" {
  description = "ARN of the GuardDuty findings log group"
  value       = aws_cloudwatch_log_group.guardduty.arn
}
