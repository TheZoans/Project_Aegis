terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.6"
    }
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = "aegis"
      Environment = "prototype"
      ManagedBy   = "terraform"
    }
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

data "aws_vpc" "selected" {
  id      = var.vpc_id
  default = var.vpc_id == null ? true : null
}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.region

  incidents_table_name  = "${var.name_prefix}-incidents"
  remediator_name       = "${var.name_prefix}-remediator"
  read_api_name         = "${var.name_prefix}-read-api"
  gsi_name              = "GSI_Chronological"
  trail_name            = "${var.name_prefix}-management-write-trail"
  trail_bucket_name     = "${var.name_prefix}-cloudtrail-${local.account_id}-${local.region}"
  trail_arn             = "arn:${local.partition}:cloudtrail:${local.region}:${local.account_id}:trail/${local.trail_name}"
  target_sg_arn         = "arn:${local.partition}:ec2:${local.region}:${local.account_id}:security-group/${aws_security_group.target.id}"
  remediator_log_group  = "/aws/lambda/${local.remediator_name}"
  read_api_log_group    = "/aws/lambda/${local.read_api_name}"
  public_incident_attrs = ["detected_at", "remediated_at", "total_latency_ms", "api_event", "offending_rule_summary", "policy_version", "status"]
}

# The monitored group. Rules are separate resources so drift is visible per rule
# and the group itself never carries inline ingress/egress blocks.
resource "aws_security_group" "target" {
  #checkov:skip=CKV2_AWS_5:Prototype target group is intentionally not attached to any ENI/instance (no EC2 allowed).
  name                   = "${var.name_prefix}-target-sg"
  description            = "Aegis monitored security group (self-healing target)"
  vpc_id                 = data.aws_vpc.selected.id
  revoke_rules_on_delete = true

  tags = {
    Name = "${var.name_prefix}-target-sg"
  }
}

resource "aws_vpc_security_group_ingress_rule" "baseline_https" {
  security_group_id = aws_security_group.target.id
  description       = "Baseline allowed HTTPS ingress (policy-compliant)"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_egress_rule" "https_out" {
  security_group_id = aws_security_group.target.id
  description       = "HTTPS egress only"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
}
