variable "aws_profile" {
  description = "AWS CLI profile for deployment (temporary credentials). Empty = default credential chain."
  type        = string
  default     = "deckard"
}

variable "region" {
  description = "The project's selected Region. Every regional resource is created here."
  type        = string
  default     = "eu-north-1"

  validation {
    condition     = var.region == "eu-north-1"
    error_message = "The approved design uses eu-north-1 (Stockholm) only."
  }
}

variable "image_tag" {
  description = "Version tag of the Deckard image in ECR that both instances run (never 'latest')."
  type        = string

  validation {
    condition     = can(regex("^[0-9A-Za-z][0-9A-Za-z._-]{0,127}$", var.image_tag)) && var.image_tag != "latest"
    error_message = "Use an explicit version tag such as 1.1.0, not 'latest'."
  }
}

variable "alert_email" {
  description = "Email address for the deckard-alerts SNS topic (confirm the subscription email before testing)."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_email))
    error_message = "alert_email must be an email address."
  }
}

variable "owner_id" {
  description = "Owner id that the owner sign-in key and the Gmail add-on key map to (DECKARD_OWNER_ID)."
  type        = string
  default     = "owner"
}

variable "secrets_version" {
  description = "Bump to generate and write new runtime secrets (DB app password, cache password, owner and add-on keys). Re-run deploy/db_init.py and restart the containers afterwards."
  type        = number
  default     = 1
}

variable "instance_type" {
  description = "EC2 instance type (approved: t3.micro)."
  type        = string
  default     = "t3.micro"
}

variable "db_instance_class" {
  description = "RDS instance class (approved: db.t3.micro)."
  type        = string
  default     = "db.t3.micro"
}
