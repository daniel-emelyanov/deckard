terraform {
  # 1.11+ for write-only arguments and ephemeral resources (secrets never stored in state).
  required_version = ">= 1.11"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.9"
    }
  }

  # Local state (approved for simplicity). It holds the CloudFront origin-header secret:
  # never commit it, keep a protected backup (docs/DEPLOYMENT.md).
}

provider "aws" {
  region = var.region
  # Empty profile = use the standard credential chain (e.g. exported temporary credentials).
  profile = var.aws_profile != "" ? var.aws_profile : null

  default_tags {
    tags = {
      Project   = "deckard"
      ManagedBy = "terraform"
    }
  }
}
