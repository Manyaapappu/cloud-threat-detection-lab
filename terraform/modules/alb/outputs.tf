output "dns_name" {
  description = "Open http://<this> in a browser to reach Juice Shop"
  value       = aws_lb.this.dns_name
}
