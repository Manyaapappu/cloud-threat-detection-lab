# One hardened lab server. Reused for the Wazuh, app and data hosts.
resource "aws_instance" "this" {
  #checkov:skip=CKV_AWS_126:Detailed monitoring costs ~$2/month per server; Wazuh is the monitoring here. See docs/hardening-log.md
  ami                         = var.ami_id
  instance_type               = var.instance_type
  subnet_id                   = var.subnet_id
  vpc_security_group_ids      = var.security_group_ids
  iam_instance_profile        = var.instance_profile
  associate_public_ip_address = false # private subnet; reached only through SSM
  ebs_optimized               = true
  monitoring                  = false # detailed monitoring costs extra; Wazuh is our monitoring
  user_data                   = var.user_data

  # "standard" = no surprise charges if CPU credits run out; the server just slows down.
  credit_specification {
    cpu_credits = "standard"
  }

  # IMDSv2 only: blocks the classic SSRF trick of stealing instance credentials
  # with a simple GET to 169.254.169.254.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "enabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.root_volume_gb
    encrypted             = true
    delete_on_termination = true
    tags                  = { Name = "${var.name}-root" }
  }

  tags = { Name = var.name, Role = var.role }

  lifecycle {
    # A newer Ubuntu image every few weeks should not rebuild a working server.
    ignore_changes = [ami, user_data]
  }
}
