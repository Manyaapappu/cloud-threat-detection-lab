# Firewall rules (security groups) and the IAM role every lab server uses.
#
# Who may talk to whom:
#   my IP  --80-->   ALB  --3000--> app
#   app    --5432--> data
#   app, data --1514/1515--> wazuh   (agent events / agent enrollment)
#   all servers --80/443--> internet via NAT (packages, SSM, Wazuh downloads)
# Nothing is reachable from the internet except the ALB, and only from my IP.

locals {
  sgs = {
    alb   = "Load balancer: HTTP from my IP only"
    app   = "Juice Shop host"
    data  = "Postgres host"
    wazuh = "Wazuh manager, indexer and dashboard"
  }
  servers = ["app", "data", "wazuh"]
}

resource "aws_security_group" "this" {
  for_each    = local.sgs
  name        = "${var.name}-${each.key}"
  description = each.value
  vpc_id      = var.vpc_id
  tags        = { Name = "${var.name}-${each.key}" }
}

# ---- ALB ----
resource "aws_vpc_security_group_ingress_rule" "alb_http_from_me" {
  security_group_id = aws_security_group.this["alb"].id
  description       = "HTTP from my IP only, during web-attack sessions"
  cidr_ipv4         = var.alb_allowed_cidr
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
}

resource "aws_vpc_security_group_egress_rule" "alb_to_app" {
  security_group_id            = aws_security_group.this["alb"].id
  description                  = "Forward to Juice Shop"
  referenced_security_group_id = aws_security_group.this["app"].id
  ip_protocol                  = "tcp"
  from_port                    = 3000
  to_port                      = 3000
}

# ---- app ----
resource "aws_vpc_security_group_ingress_rule" "app_from_alb" {
  security_group_id            = aws_security_group.this["app"].id
  description                  = "Juice Shop from the ALB"
  referenced_security_group_id = aws_security_group.this["alb"].id
  ip_protocol                  = "tcp"
  from_port                    = 3000
  to_port                      = 3000
}

resource "aws_vpc_security_group_egress_rule" "app_to_data" {
  security_group_id            = aws_security_group.this["app"].id
  description                  = "Queries to Postgres"
  referenced_security_group_id = aws_security_group.this["data"].id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

# ---- data ----
resource "aws_vpc_security_group_ingress_rule" "data_from_app" {
  security_group_id            = aws_security_group.this["data"].id
  description                  = "Postgres from the app host only"
  referenced_security_group_id = aws_security_group.this["app"].id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

# ---- every server: outbound web, and agents to Wazuh ----
resource "aws_vpc_security_group_egress_rule" "https_out" {
  for_each          = toset(local.servers)
  security_group_id = aws_security_group.this[each.key].id
  description       = "HTTPS out: SSM, package repos, Wazuh/Zeek/osquery downloads"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "http_out" {
  for_each          = toset(local.servers)
  security_group_id = aws_security_group.this[each.key].id
  description       = "HTTP out: Ubuntu package mirrors"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
}

resource "aws_vpc_security_group_egress_rule" "agent_to_wazuh" {
  for_each                     = toset(["app", "data"])
  security_group_id            = aws_security_group.this[each.key].id
  description                  = "Wazuh agent events and enrollment"
  referenced_security_group_id = aws_security_group.this["wazuh"].id
  ip_protocol                  = "tcp"
  from_port                    = 1514
  to_port                      = 1515
}

resource "aws_vpc_security_group_ingress_rule" "wazuh_from_agents" {
  for_each                     = toset(["app", "data"])
  security_group_id            = aws_security_group.this["wazuh"].id
  description                  = "Agent events and enrollment from ${each.key}"
  referenced_security_group_id = aws_security_group.this[each.key].id
  ip_protocol                  = "tcp"
  from_port                    = 1514
  to_port                      = 1515
}

# ---- IAM role for the servers ----
data "aws_iam_policy_document" "ec2_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "server" {
  name               = "${var.name}-server"
  description        = "Lab servers: SSM Session Manager access only (more added per phase)"
  assume_role_policy = data.aws_iam_policy_document.ec2_trust.json
}

# AWS-managed policy: lets the SSM agent register and open Session Manager shells,
# which replaces SSH. No inbound ports are needed.
resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.server.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "server" {
  name = "${var.name}-server"
  role = aws_iam_role.server.name
}

# The Wazuh server gets its own role, because only it reads the AWS logs.
# Its extra permissions are attached in envs/sandbox (they need the bucket name).
resource "aws_iam_role" "wazuh" {
  name               = "${var.name}-wazuh"
  description        = "Wazuh server: SSM access plus read-only access to the lab logs"
  assume_role_policy = data.aws_iam_policy_document.ec2_trust.json
}

resource "aws_iam_role_policy_attachment" "wazuh_ssm" {
  role       = aws_iam_role.wazuh.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "wazuh" {
  name = "${var.name}-wazuh"
  role = aws_iam_role.wazuh.name
}
