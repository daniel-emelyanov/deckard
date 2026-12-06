# Batch 5 - secrets.
#
# Runtime secret (one Secrets Manager secret, JSON): DB app user + password, cache user +
# password, owner sign-in key, Gmail add-on key. The values come from *ephemeral* random
# passwords and are written through write-only arguments, so they are never stored in the
# Terraform state or plan. Both writers (this secret and the ElastiCache user) use the same
# secrets_version, so they always receive the same generated value in the same apply.
#
# The RDS administrator secret is separate and managed by RDS (database.tf). The EC2 role can
# read only the runtime secret (iam.tf).
#
# Alphanumeric only: safe in a Docker env file, in libpq, and in ElastiCache passwords
# (16-128 printable characters). 32 characters of [A-Za-z0-9] is about 190 bits.

ephemeral "random_password" "db_app" {
  length  = 32
  special = false
}

ephemeral "random_password" "cache_app" {
  length  = 32
  special = false
}

ephemeral "random_password" "owner_key" {
  length  = 32
  special = false
}

ephemeral "random_password" "addon_key" {
  length  = 32
  special = false
}

locals {
  db_app_user    = "deckard_app"
  cache_app_user = "deckard_app"
}

resource "aws_secretsmanager_secret" "runtime" {
  name        = "deckard/runtime"
  description = "Deckard runtime credentials: DB app user, cache user, owner sign-in key, Gmail add-on key"
  # Demo environment: delete immediately on destroy instead of a 7-30 day scheduled deletion,
  # so cleanup is verifiable and the name can be reused. Uses the AWS-managed key (no custom KMS).
  recovery_window_in_days = 0
}

resource "aws_secretsmanager_secret_version" "runtime" {
  secret_id = aws_secretsmanager_secret.runtime.id
  secret_string_wo = jsonencode({
    db_user        = local.db_app_user
    db_password    = ephemeral.random_password.db_app.result
    cache_user     = local.cache_app_user
    cache_password = ephemeral.random_password.cache_app.result
    owner_key      = ephemeral.random_password.owner_key.result
    addon_key      = ephemeral.random_password.addon_key.result
  })
  secret_string_wo_version = var.secrets_version
}

# CloudFront -> ALB origin header. Must be a normal (stored) value because CloudFront and the
# ALB listener rule both need it as plain arguments: it IS in the local state (protect it).
resource "random_password" "origin_header" {
  length  = 48
  special = false
}
