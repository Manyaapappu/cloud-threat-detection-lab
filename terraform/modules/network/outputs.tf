output "vpc_id" {
  description = "VPC ID"
  value       = aws_vpc.this.id
}

output "vpc_cidr" {
  description = "VPC address range"
  value       = aws_vpc.this.cidr_block
}

output "public_subnet_ids" {
  description = "Public subnets, one per AZ"
  value       = aws_subnet.public[*].id
}

output "private_subnet_ids" {
  description = "Private subnets by tier: app, data, security"
  value       = { for k, s in aws_subnet.private : k => s.id }
}

output "private_route_table_id" {
  description = "Route table shared by the private subnets"
  value       = aws_route_table.private.id
}
