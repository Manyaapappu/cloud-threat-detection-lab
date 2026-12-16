# fck-nat: a tiny Linux server that does NAT for the private subnets.
# A managed NAT Gateway is ~$0.045/hour plus data fees (~$33/month idle);
# this is $0.0042/hour. Trade-off: one instance, no automatic failover.

data "aws_ami" "fck_nat" {
  most_recent = true
  owners      = ["568608671756"] # fck-nat project's publishing account
  filter {
    name   = "name"
    values = ["fck-nat-al2023-hvm-*-arm64-ebs"]
  }
}

resource "aws_security_group" "nat" {
  name        = "${var.name}-nat"
  description = "fck-nat: accept from the VPC, forward to the internet"
  vpc_id      = var.vpc_id
  tags        = { Name = "${var.name}-nat" }
}

resource "aws_vpc_security_group_ingress_rule" "from_vpc" {
  security_group_id = aws_security_group.nat.id
  description       = "Any traffic from inside the VPC that needs to reach the internet"
  cidr_ipv4         = var.vpc_cidr
  ip_protocol       = "-1"
}

resource "aws_vpc_security_group_egress_rule" "to_internet" {
  security_group_id = aws_security_group.nat.id
  description       = "Forward outbound traffic. Each server group limits what it sends"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}

resource "aws_instance" "nat" {
  #checkov:skip=CKV_AWS_126:Same as the other servers; see docs/hardening-log.md
  #checkov:skip=CKV_AWS_88:A NAT needs a public IP to reach the internet; it has no inbound rules from outside the VPC
  ami                         = data.aws_ami.fck_nat.id
  instance_type               = var.instance_type
  subnet_id                   = var.public_subnet_id
  vpc_security_group_ids      = [aws_security_group.nat.id]
  iam_instance_profile        = var.instance_profile
  associate_public_ip_address = true  # the only lab server with a public IP; no inbound rules from the internet
  source_dest_check           = false # required: it forwards packets that are not addressed to itself
  monitoring                  = false
  ebs_optimized               = true

  credit_specification {
    cpu_credits = "standard"
  }

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }

  root_block_device {
    volume_type           = "gp3"
    encrypted             = true
    delete_on_termination = true
    tags                  = { Name = "${var.name}-nat-root" }
  }

  tags = { Name = "${var.name}-nat", Role = "nat" }

  lifecycle {
    # When stopped, AWS releases the public IP and reports this as false.
    # Without ignoring it, Terraform would rebuild the NAT after every stop.
    ignore_changes = [ami, associate_public_ip_address]
  }
}

resource "aws_route" "private_internet" {
  route_table_id         = var.private_route_table_id
  destination_cidr_block = "0.0.0.0/0"
  network_interface_id   = aws_instance.nat.primary_network_interface_id
}
