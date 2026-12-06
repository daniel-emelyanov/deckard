# Batch 5 - the EC2 runtime identity: one role, one instance profile, least privilege.
# Not the deployment identity (operator's temporary credentials), not AdministratorAccess,
# and no access to the RDS administrator secret.

data "aws_caller_identity" "current" {}

data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "ec2" {
  name               = "deckard-ec2-role"
  description        = "Deckard app instances: ECR pull, runtime secret, app logs, CWAgent metrics, SSM"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

# AWS-managed minimum for Systems Manager / Session Manager (no SSH keys, no port 22).
resource "aws_iam_role_policy_attachment" "ssm_core" {
  role       = aws_iam_role.ec2.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

data "aws_iam_policy_document" "ec2_runtime" {
  statement {
    sid       = "EcrToken"
    actions   = ["ecr:GetAuthorizationToken"] # cannot be scoped to a repository
    resources = ["*"]
  }

  statement {
    sid = "EcrPullDeckardOnly"
    actions = [
      "ecr:BatchCheckLayerAvailability",
      "ecr:BatchGetImage",
      "ecr:GetDownloadUrlForLayer",
    ]
    resources = [aws_ecr_repository.app.arn]
  }

  statement {
    sid       = "RuntimeSecretOnly"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [aws_secretsmanager_secret.runtime.arn]
  }

  statement {
    sid       = "AppLogsOnly" # Docker awslogs driver: streams in the one application log group
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.app.arn}:*"]
  }

  statement {
    sid       = "AgentMetricsOnly" # PutMetricData has no resource ARN; limit it to the agent namespace
    actions   = ["cloudwatch:PutMetricData"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "cloudwatch:namespace"
      values   = ["CWAgent"]
    }
  }
}

resource "aws_iam_role_policy" "ec2_runtime" {
  name   = "deckard-ec2-runtime"
  role   = aws_iam_role.ec2.id
  policy = data.aws_iam_policy_document.ec2_runtime.json
}

resource "aws_iam_instance_profile" "ec2" {
  name = "deckard-ec2-profile"
  role = aws_iam_role.ec2.name
}
