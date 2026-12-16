output "sg_ids" {
  description = "Security group IDs by name: alb, app, data, wazuh"
  value       = { for k, sg in aws_security_group.this : k => sg.id }
}

output "instance_profile" {
  description = "Instance profile for the lab servers"
  value       = aws_iam_instance_profile.server.name
}

output "server_role_name" {
  description = "IAM role behind the instance profile"
  value       = aws_iam_role.server.name
}
