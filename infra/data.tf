# Batch 4 (RDS PostgreSQL) and Batch 7 (ElastiCache Valkey Serverless). Both private, both
# reachable only from the app security group, both encrypted at rest and in transit.

resource "aws_db_subnet_group" "main" {
  name        = "deckard-db-subnets"
  description = "Private A and Private B"
  subnet_ids  = [for s in aws_subnet.private : s.id]
}

resource "aws_db_instance" "main" {
  identifier     = "deckard-db"
  engine         = "postgres"
  engine_version = "16" # latest PostgreSQL 16 minor that RDS offers
  instance_class = var.db_instance_class
  db_name        = "deckard"
  port           = 5432

  # Administrator: password generated and kept in Secrets Manager by RDS itself (never in
  # Terraform state). Used only by deploy/db_init.py from the operator's machine.
  username                    = "deckard_admin"
  manage_master_user_password = true

  allocated_storage     = 20
  max_allocated_storage = 0 # storage autoscaling disabled
  storage_type          = "gp3"
  storage_encrypted     = true # AWS-managed key

  multi_az               = false
  publicly_accessible    = false
  db_subnet_group_name   = aws_db_subnet_group.main.name
  vpc_security_group_ids = [aws_security_group.rds.id]
  ca_cert_identifier     = "rds-ca-rsa2048-g1" # in certs/rds-global-bundle.pem
  # PostgreSQL 16 on RDS: rds.force_ssl defaults to 1, so non-TLS connections are refused.

  backup_retention_period  = 1
  delete_automated_backups = true
  deletion_protection      = false
  skip_final_snapshot      = true

  performance_insights_enabled = false
  monitoring_interval          = 0 # no Enhanced Monitoring
  auto_minor_version_upgrade   = true
  apply_immediately            = true

  tags = { Name = "deckard-db" }
}

# ---------------------------------------------------------------- ElastiCache Valkey Serverless

# RBAC is the only way to authenticate to a serverless cache. Valkey user groups do not need a
# "default" user. The app user may only GET/SET/PING keys under "deckard:" (tested locally with
# redis-py against Valkey 8: other keys and admin commands such as FLUSHALL are denied).
resource "aws_elasticache_user" "app" {
  user_id       = "deckard-app"
  user_name     = local.cache_app_user
  engine        = "valkey"
  access_string = "on ~deckard:* -@all +get +set +ping"

  # Password authentication via a write-only password (never in state). The provider rejects an
  # authentication_mode block together with passwords_wo; the password implies the mode.
  passwords_wo         = ephemeral.random_password.cache_app.result
  passwords_wo_version = var.secrets_version
}

resource "aws_elasticache_user_group" "app" {
  user_group_id = "deckard-cache-users"
  engine        = "valkey"
  user_ids      = [aws_elasticache_user.app.user_id]
}

resource "aws_elasticache_serverless_cache" "main" {
  name                 = "deckard-cache"
  engine               = "valkey"
  major_engine_version = "8"
  description          = "Deckard detection-result cache (non-critical optimization)"

  subnet_ids               = [for s in aws_subnet.private : s.id]
  security_group_ids       = [aws_security_group.cache.id]
  user_group_id            = aws_elasticache_user_group.app.user_group_id
  snapshot_retention_limit = 0 # backups disabled

  # Small caps to bound cost (minimum allowed values to be confirmed by the API at apply).
  # Billing has a 100 MB minimum metered storage per Valkey serverless cache.
  cache_usage_limits {
    data_storage {
      maximum = 1
      unit    = "GB"
    }
    ecpu_per_second {
      maximum = 1000
    }
  }
}
