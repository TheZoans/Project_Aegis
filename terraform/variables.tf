variable "aws_region" {
  description = "AWS region to deploy into."
  type        = string
  default     = "eu-north-1"
}

variable "name_prefix" {
  description = "Prefix for all resource names."
  type        = string
  default     = "aegis"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,20}$", var.name_prefix))
    error_message = "name_prefix must be 2-21 lowercase alphanumerics or hyphens."
  }
}

variable "vpc_id" {
  description = "VPC for aegis-target-sg. Null uses the account's default VPC."
  type        = string
  default     = null
}

variable "budget_alert_email" {
  description = "Email address that receives the $0.50 ACTUAL and FORECASTED budget notifications."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.budget_alert_email))
    error_message = "budget_alert_email must be a valid email address."
  }
}

variable "budget_limit_usd" {
  description = "Monthly cost budget and alert threshold in USD."
  type        = string
  default     = "0.50"
}

variable "github_pages_origin" {
  description = "Exact GitHub Pages origin allowed by the read API CORS policy, e.g. https://octocat.github.io"
  type        = string

  validation {
    condition     = can(regex("^https://[a-z0-9-]+\\.github\\.io$", var.github_pages_origin))
    error_message = "github_pages_origin must look like https://<user>.github.io (no path, no trailing slash)."
  }
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention for every log group."
  type        = number
  default     = 7
}

variable "lease_seconds" {
  description = "Incident lease duration. Must exceed the remediator timeout (30s)."
  type        = number
  default     = 90

  validation {
    condition     = var.lease_seconds > 30
    error_message = "lease_seconds must be greater than the 30s remediator timeout."
  }
}

variable "remediator_reserved_concurrency" {
  description = "Reserved concurrency for the remediator (-1 = unreserved). Set to 1 once the account Lambda quota allows >= 10 unreserved."
  type        = number
  default     = -1
}

variable "read_api_reserved_concurrency" {
  description = "Reserved concurrency for the read API (-1 = unreserved). Set to 2 once the account Lambda quota allows >= 10 unreserved."
  type        = number
  default     = -1
}
