output "instance_ids" {
  description = "Lab servers by role"
  value       = merge({ for k, s in module.server : k => s.id }, { nat = module.nat.id })
}

output "private_ips" {
  description = "Private IPs by role"
  value       = { for k, s in module.server : k => s.private_ip }
}

output "logs_bucket" {
  description = "Where CloudTrail and Flow Logs are stored"
  value       = module.logging.bucket
}

output "alb_url" {
  description = "Juice Shop URL when enable_alb = true"
  value       = var.enable_alb ? "http://${module.alb[0].dns_name}" : "ALB is off (enable_alb = false)"
}

output "ssm_shell" {
  description = "Open a shell on a server, no SSH needed"
  value       = { for k, s in module.server : k => "aws ssm start-session --profile lab-sandbox --target ${s.id}" }
}

output "guardduty_log_group" {
  description = "CloudWatch log group Wazuh reads GuardDuty findings from"
  value       = module.logging.guardduty_log_group
}

output "ci_role_arn" {
  description = "Role for GitHub Actions (repo variable AWS_CI_ROLE_ARN)"
  value       = module.github_ci.role_arn
}
