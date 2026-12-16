output "bucket" {
  description = "S3 bucket holding CloudTrail and Flow Logs"
  value       = aws_s3_bucket.logs.bucket
}

output "trail_name" {
  description = "CloudTrail trail name"
  value       = aws_cloudtrail.this.name
}
