# Batch 2 - compute: ECR repository and two fixed EC2 instances (one per AZ), Docker on AL2023.

resource "aws_ecr_repository" "app" {
  name                 = "deckard"
  image_tag_mutability = "IMMUTABLE" # a version tag always means the same image
  force_delete         = true        # terraform destroy also removes the images (cleanup)

  image_scanning_configuration {
    scan_on_push = true # basic scanning
  }

  encryption_configuration {
    encryption_type = "AES256"
  }
}

resource "aws_ecr_lifecycle_policy" "app" {
  repository = aws_ecr_repository.app.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep the 5 most recent images"
      selection    = { tagStatus = "any", countType = "imageCountMoreThan", countNumber = 5 }
      action       = { type = "expire" }
    }]
  })
}

# Latest AL2023 x86-64 AMI from the public SSM parameter. ignore_changes below: a newer AMI
# must not replace running instances on the next apply.
data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

locals {
  registry = split("/", aws_ecr_repository.app.repository_url)[0]
  image    = "${aws_ecr_repository.app.repository_url}:${var.image_tag}"

  instances = {
    "1" = aws_subnet.public["a"].id
    "2" = aws_subnet.public["b"].id
  }
}

resource "aws_instance" "app" {
  for_each = local.instances

  ami                         = nonsensitive(data.aws_ssm_parameter.al2023.value)
  instance_type               = var.instance_type
  subnet_id                   = each.value
  vpc_security_group_ids      = [aws_security_group.ec2.id]
  associate_public_ip_address = true # outbound bootstrap/AWS APIs without NAT; no inbound rule allows it
  iam_instance_profile        = aws_iam_instance_profile.ec2.name
  monitoring                  = false # basic monitoring only

  credit_specification {
    cpu_credits = "standard"
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required" # IMDSv2 only
    http_put_response_hop_limit = 1          # host only: a bridged container cannot reach IMDS
    instance_metadata_tags      = "disabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = 10
    encrypted             = true
    delete_on_termination = true
  }

  # No secret values here: the script reads the runtime secret at boot with the instance role.
  user_data = templatefile("${path.module}/user_data.sh.tftpl", {
    region     = var.region
    registry   = local.registry
    image      = local.image
    secret_arn = aws_secretsmanager_secret.runtime.arn
    log_group  = aws_cloudwatch_log_group.app.name
    owner_id   = var.owner_id
    db_host    = aws_db_instance.main.address
    db_name    = aws_db_instance.main.db_name
    cache_host = aws_elasticache_serverless_cache.main.endpoint[0].address
    cache_port = aws_elasticache_serverless_cache.main.endpoint[0].port
  })
  # A new image tag or config replaces the instance (one at a time with -target, see DEPLOYMENT.md).
  user_data_replace_on_change = true

  tags = { Name = "deckard-ec2-${each.key}" }

  lifecycle {
    ignore_changes = [ami]
  }

  # The bootstrap needs these to exist and be usable before first boot.
  depends_on = [
    aws_secretsmanager_secret_version.runtime,
    aws_iam_role_policy.ec2_runtime,
    aws_iam_role_policy_attachment.ssm_core,
    aws_cloudwatch_log_group.app,
  ]
}
