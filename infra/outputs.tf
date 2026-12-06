# Non-secret outputs only. Secret values are read with the AWS CLI when needed (DEPLOYMENT.md).

output "app_url" {
  description = "Public HTTPS entry point (CloudFront default domain)"
  value       = "https://${aws_cloudfront_distribution.main.domain_name}"
}

output "cloudfront_distribution_id" {
  value = aws_cloudfront_distribution.main.id
}

output "alb_dns_name" {
  description = "For the bypass test only: direct requests must be blocked"
  value       = aws_lb.main.dns_name
}

output "ecr_repository_url" {
  value = aws_ecr_repository.app.repository_url
}

output "image" {
  value = local.image
}

output "instance_ids" {
  value = { for k, v in aws_instance.app : "deckard-ec2-${k}" => v.id }
}

output "instance_azs" {
  value = { for k, v in aws_instance.app : "deckard-ec2-${k}" => v.availability_zone }
}

output "rds_endpoint" {
  value = aws_db_instance.main.address
}

output "rds_admin_secret_arn" {
  description = "RDS-managed administrator secret (operator only; the EC2 role cannot read it)"
  value       = aws_db_instance.main.master_user_secret[0].secret_arn
}

output "runtime_secret_arn" {
  value = aws_secretsmanager_secret.runtime.arn
}

output "cache_endpoint" {
  value = "${aws_elasticache_serverless_cache.main.endpoint[0].address}:${aws_elasticache_serverless_cache.main.endpoint[0].port}"
}

output "log_group" {
  value = aws_cloudwatch_log_group.app.name
}

output "dashboard_url" {
  value = "https://${var.region}.console.aws.amazon.com/cloudwatch/home?region=${var.region}#dashboards/dashboard/${aws_cloudwatch_dashboard.main.dashboard_name}"
}
