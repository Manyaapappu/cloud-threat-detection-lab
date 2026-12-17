# The whole lab. Each module has comments explaining its choices.

data "aws_ssm_parameter" "ubuntu" {
  # Canonical's official Ubuntu 24.04 LTS image, looked up fresh at plan time.
  name = "/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id"
}

module "network" {
  source   = "../../modules/network"
  name     = var.name
  vpc_cidr = var.vpc_cidr
  azs      = var.azs
}

module "security" {
  source           = "../../modules/security"
  name             = var.name
  vpc_id           = module.network.vpc_id
  alb_allowed_cidr = var.my_ip_cidr

  enable_attack_paths = var.enable_attack_paths
}

module "nat" {
  source                 = "../../modules/nat"
  name                   = var.name
  vpc_id                 = module.network.vpc_id
  vpc_cidr               = module.network.vpc_cidr
  public_subnet_id       = module.network.public_subnet_ids[0]
  private_route_table_id = module.network.private_route_table_id
  instance_profile       = module.security.instance_profile
}

locals {
  servers = {
    wazuh = { type = "t3.large", subnet = "security", disk = 50 } # 8 GB RAM for manager + indexer + dashboard
    app   = { type = "t3.medium", subnet = "app", disk = 30 }     # Juice Shop + Zeek + osquery + auditd
    data  = { type = "t3.micro", subnet = "data", disk = 12 }     # Postgres on EC2 so it can run a Wazuh agent
  }
}

module "server" {
  source             = "../../modules/instance"
  for_each           = local.servers
  name               = "${var.name}-${each.key}"
  role               = each.key
  instance_type      = each.value.type
  ami_id             = nonsensitive(data.aws_ssm_parameter.ubuntu.value)
  subnet_id          = module.network.private_subnet_ids[each.value.subnet]
  security_group_ids = [module.security.sg_ids[each.key]]
  instance_profile   = each.key == "wazuh" ? module.security.wazuh_instance_profile : module.security.instance_profile
  root_volume_gb     = each.value.disk

  # Private servers need the NAT route before boot, or SSM and apt fail.
  depends_on = [module.nat]
}

module "logging" {
  source           = "../../modules/logging"
  name             = var.name
  vpc_id           = module.network.vpc_id
  enable_guardduty = var.enable_guardduty
}

module "autostop" {
  source       = "../../modules/autostop"
  name         = var.name
  instance_ids = concat([for s in module.server : s.id], [module.nat.id])
}

module "alb" {
  source            = "../../modules/alb"
  count             = var.enable_alb ? 1 : 0
  name              = var.name
  vpc_id            = module.network.vpc_id
  public_subnet_ids = module.network.public_subnet_ids
  security_group_id = module.security.sg_ids["alb"]
  app_instance_id   = module.server["app"].id
}

# What the Wazuh server may do beyond SSM: read the AWS logs, write
# exports for chainhunt, and keep its own passwords in Parameter Store.
data "aws_caller_identity" "current" {}

data "aws_iam_policy_document" "wazuh" {
  statement {
    sid       = "ListLogBucket"
    actions   = ["s3:ListBucket", "s3:GetBucketLocation"]
    resources = [module.logging.bucket_arn]
  }
  statement {
    sid     = "ReadCloudTrailAndFlowLogs"
    actions = ["s3:GetObject"]
    resources = [
      "${module.logging.bucket_arn}/cloudtrail/*",
      "${module.logging.bucket_arn}/vpc-flow-logs/*",
    ]
  }
  statement {
    sid       = "WriteRunExports"
    actions   = ["s3:PutObject"]
    resources = ["${module.logging.bucket_arn}/exports/*"]
  }
  statement {
    sid       = "ReadGuardDutyFindings"
    actions   = ["logs:DescribeLogStreams", "logs:GetLogEvents", "logs:FilterLogEvents"]
    resources = [module.logging.guardduty_log_group_arn, "${module.logging.guardduty_log_group_arn}:*"]
  }
  statement {
    sid       = "DescribeLogGroups"
    actions   = ["logs:DescribeLogGroups", "ec2:DescribeFlowLogs"]
    resources = ["*"] # these List/Describe calls do not support resource-level permissions
  }
  statement {
    sid       = "OwnPasswords"
    actions   = ["ssm:PutParameter", "ssm:GetParameter"]
    resources = ["arn:aws:ssm:${var.region}:${data.aws_caller_identity.current.account_id}:parameter/${var.name}/wazuh/*"]
  }
}

resource "aws_iam_role_policy" "wazuh" {
  name   = "wazuh-log-access"
  role   = module.security.wazuh_role_name
  policy = data.aws_iam_policy_document.wazuh.json
}

# App and data servers may read the database password from Parameter Store,
# the way a real app fetches its secrets instead of keeping them in files.
data "aws_iam_policy_document" "server_secrets" {
  statement {
    sid       = "ReadDatabasePassword"
    actions   = ["ssm:GetParameter"]
    resources = ["arn:aws:ssm:${var.region}:${data.aws_caller_identity.current.account_id}:parameter/${var.name}/postgres/*"]
  }
}

resource "aws_iam_role_policy" "server_secrets" {
  name   = "read-database-password"
  role   = module.security.server_role_name
  policy = data.aws_iam_policy_document.server_secrets.json
}

module "github_ci" {
  source                 = "../../modules/github-ci"
  name                   = var.name
  github_oidc_sub_prefix = var.github_oidc_sub_prefix
  wazuh_instance_id      = module.server["wazuh"].id
  instance_ids           = [module.server["wazuh"].id, module.nat.id]
}
