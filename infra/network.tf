# Batch 1 - networking: one VPC, two public and two private subnets in two AZs, one Internet
# Gateway, no NAT and no VPC endpoints. Security groups reference each other, never 0.0.0.0/0
# for ingress.

data "aws_availability_zones" "available" {
  state = "available"

  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"] # regular AZs only, no Local Zones
  }
}

data "aws_ec2_instance_type_offerings" "app" {
  location_type = "availability-zone"

  filter {
    name   = "instance-type"
    values = [var.instance_type]
  }
}

locals {
  # The first two available AZs (sorted) that offer the instance type. "A" and "B" are labels.
  azs = slice(sort(tolist(setintersection(
    toset(data.aws_availability_zones.available.names),
    toset(data.aws_ec2_instance_type_offerings.app.locations),
  ))), 0, 2)

  public_subnets  = { a = "10.0.1.0/24", b = "10.0.2.0/24" }
  private_subnets = { a = "10.0.3.0/24", b = "10.0.4.0/24" }
  az_by_label     = { a = local.azs[0], b = local.azs[1] }
}

resource "aws_vpc" "main" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_support   = true # needed for RDS, ElastiCache and AWS service endpoints by name
  enable_dns_hostnames = true

  tags = { Name = "deckard-vpc" }
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = "deckard-igw" }
}

resource "aws_subnet" "public" {
  for_each = local.public_subnets

  vpc_id                  = aws_vpc.main.id
  cidr_block              = each.value
  availability_zone       = local.az_by_label[each.key]
  map_public_ip_on_launch = false # the two instances request their public IPv4 explicitly

  tags = { Name = "deckard-public-${each.key}" }
}

resource "aws_subnet" "private" {
  for_each = local.private_subnets

  vpc_id            = aws_vpc.main.id
  cidr_block        = each.value
  availability_zone = local.az_by_label[each.key]

  tags = { Name = "deckard-private-${each.key}" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.main.id
  }

  tags = { Name = "deckard-public-rt" }
}

resource "aws_route_table_association" "public" {
  for_each       = aws_subnet.public
  subnet_id      = each.value.id
  route_table_id = aws_route_table.public.id
}

# Private: VPC-local routing only (no default route at all).
resource "aws_route_table" "private" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = "deckard-private-rt" }
}

resource "aws_route_table_association" "private" {
  for_each       = aws_subnet.private
  subnet_id      = each.value.id
  route_table_id = aws_route_table.private.id
}

# ---------------------------------------------------------------- security groups
# aws_security_group without inline rules: Terraform removes AWS's default allow-all egress,
# so every allowed flow below is explicit.

data "aws_ec2_managed_prefix_list" "cloudfront" {
  name = "com.amazonaws.global.cloudfront.origin-facing"
}

resource "aws_security_group" "alb" {
  name        = "deckard-alb-sg"
  description = "ALB: HTTP 80 from CloudFront origin-facing servers only"
  vpc_id      = aws_vpc.main.id
  tags        = { Name = "deckard-alb-sg" }
}

resource "aws_security_group" "ec2" {
  name        = "deckard-ec2-sg"
  description = "App instances: port 8000 from the ALB only; no SSH"
  vpc_id      = aws_vpc.main.id
  tags        = { Name = "deckard-ec2-sg" }
}

resource "aws_security_group" "rds" {
  name        = "deckard-rds-sg"
  description = "PostgreSQL 5432 from the app instances only"
  vpc_id      = aws_vpc.main.id
  tags        = { Name = "deckard-rds-sg" }
}

resource "aws_security_group" "cache" {
  name        = "deckard-cache-sg"
  description = "Valkey 6379 from the app instances only"
  vpc_id      = aws_vpc.main.id
  tags        = { Name = "deckard-cache-sg" }
}

resource "aws_vpc_security_group_ingress_rule" "alb_from_cloudfront" {
  security_group_id = aws_security_group.alb.id
  description       = "HTTP from CloudFront origin-facing prefix list"
  prefix_list_id    = data.aws_ec2_managed_prefix_list.cloudfront.id
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
}

resource "aws_vpc_security_group_egress_rule" "alb_to_ec2" {
  security_group_id            = aws_security_group.alb.id
  description                  = "Forward and health checks to the app port"
  referenced_security_group_id = aws_security_group.ec2.id
  ip_protocol                  = "tcp"
  from_port                    = 8000
  to_port                      = 8000
}

resource "aws_vpc_security_group_ingress_rule" "ec2_from_alb" {
  security_group_id            = aws_security_group.ec2.id
  description                  = "App port from the ALB only"
  referenced_security_group_id = aws_security_group.alb.id
  ip_protocol                  = "tcp"
  from_port                    = 8000
  to_port                      = 8000
}

# HTTPS out for bootstrap and AWS APIs without NAT/endpoints: dnf (cdn.amazonlinux.com), ECR
# (+ S3 image layers), Secrets Manager, SSM, CloudWatch Logs/metrics. DNS to the VPC resolver,
# IMDS and Amazon Time Sync are link-local/VPC services that security groups do not filter.
resource "aws_vpc_security_group_egress_rule" "ec2_https" {
  security_group_id = aws_security_group.ec2.id
  description       = "HTTPS to AWS APIs and OS package repositories"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "ec2_to_rds" {
  security_group_id            = aws_security_group.ec2.id
  description                  = "PostgreSQL"
  referenced_security_group_id = aws_security_group.rds.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

resource "aws_vpc_security_group_egress_rule" "ec2_to_cache" {
  security_group_id            = aws_security_group.ec2.id
  description                  = "Valkey"
  referenced_security_group_id = aws_security_group.cache.id
  ip_protocol                  = "tcp"
  from_port                    = 6379
  to_port                      = 6379
}

resource "aws_vpc_security_group_ingress_rule" "rds_from_ec2" {
  security_group_id            = aws_security_group.rds.id
  description                  = "PostgreSQL from the app instances"
  referenced_security_group_id = aws_security_group.ec2.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

resource "aws_vpc_security_group_ingress_rule" "cache_from_ec2" {
  security_group_id            = aws_security_group.cache.id
  description                  = "Valkey from the app instances"
  referenced_security_group_id = aws_security_group.ec2.id
  ip_protocol                  = "tcp"
  from_port                    = 6379
  to_port                      = 6379
}
