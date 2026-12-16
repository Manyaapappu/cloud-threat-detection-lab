# One VPC with:
#   - 2 public subnets (2 AZs, because an ALB requires two): ALB + NAT instance
#   - 3 private subnets in the first AZ, one per tier: app, data, security
# Keeping private tiers in one AZ avoids cross-AZ data charges. It is a lab, so
# losing one AZ is an accepted risk (see docs/hardening-log.md).

locals {
  public_cidrs = [for i, _ in var.azs : cidrsubnet(var.vpc_cidr, 8, i)] # 10.20.0.0/24, 10.20.1.0/24
  private_cidrs = {
    app      = cidrsubnet(var.vpc_cidr, 8, 10) # 10.20.10.0/24
    data     = cidrsubnet(var.vpc_cidr, 8, 20) # 10.20.20.0/24
    security = cidrsubnet(var.vpc_cidr, 8, 30) # 10.20.30.0/24
  }
}

resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true # needed for SSM and the S3 endpoint
  tags                 = { Name = "${var.name}-vpc" }
}

# Take every rule off the default security group so nothing can use it by accident.
resource "aws_default_security_group" "this" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = "${var.name}-default-unused" }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = "${var.name}-igw" }
}

resource "aws_subnet" "public" {
  count                   = length(var.azs)
  vpc_id                  = aws_vpc.this.id
  cidr_block              = local.public_cidrs[count.index]
  availability_zone       = var.azs[count.index]
  map_public_ip_on_launch = false # only the NAT asks for a public IP, explicitly
  tags                    = { Name = "${var.name}-public-${var.azs[count.index]}", Tier = "public" }
}

resource "aws_subnet" "private" {
  for_each          = local.private_cidrs
  vpc_id            = aws_vpc.this.id
  cidr_block        = each.value
  availability_zone = var.azs[0]
  tags              = { Name = "${var.name}-private-${each.key}", Tier = each.key }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = "${var.name}-public-rt" }
}

resource "aws_route" "public_internet" {
  route_table_id         = aws_route_table.public.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.this.id
}

resource "aws_route_table_association" "public" {
  count          = length(aws_subnet.public)
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

# The private route table gets its internet route from the nat module.
resource "aws_route_table" "private" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = "${var.name}-private-rt" }
}

resource "aws_route_table_association" "private" {
  for_each       = aws_subnet.private
  subnet_id      = each.value.id
  route_table_id = aws_route_table.private.id
}

# Free private path to S3 (CloudTrail logs, package caches) that skips the NAT.
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${data.aws_region.current.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]
  tags              = { Name = "${var.name}-s3-endpoint" }
}

data "aws_region" "current" {}
