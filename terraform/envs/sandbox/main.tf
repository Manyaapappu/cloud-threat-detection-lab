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
  instance_profile   = module.security.instance_profile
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
