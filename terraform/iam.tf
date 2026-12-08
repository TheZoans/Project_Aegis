data "aws_iam_policy_document" "lambda_assume" {
  statement {
    sid     = "LambdaAssume"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

# ------------------------------------------------------------- remediator --

resource "aws_iam_role" "remediator" {
  name                 = "${var.name_prefix}-remediator-role"
  description          = "Execution role for the Aegis remediator Lambda"
  assume_role_policy   = data.aws_iam_policy_document.lambda_assume.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "remediator" {
  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.remediator.arn}:*"]
  }

  # DescribeSecurityGroupRules does not support resource-level permissions.
  statement {
    sid       = "DescribeRules"
    actions   = ["ec2:DescribeSecurityGroupRules"]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = [local.region]
    }
  }

  statement {
    sid       = "RevokeOnTargetGroupOnly"
    actions   = ["ec2:RevokeSecurityGroupIngress"]
    resources = [local.target_sg_arn]
  }

  statement {
    sid       = "IncidentStateMachine"
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem"]
    resources = [aws_dynamodb_table.incidents.arn]
  }

  statement {
    sid       = "AsyncFailureDestination"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.lambda_failure_dlq.arn]
  }
}

resource "aws_iam_role_policy" "remediator" {
  name   = "${var.name_prefix}-remediator-least-privilege"
  role   = aws_iam_role.remediator.id
  policy = data.aws_iam_policy_document.remediator.json
}

# --------------------------------------------------------------- read API --

resource "aws_iam_role" "read_api" {
  name                 = "${var.name_prefix}-read-api-role"
  description          = "Execution role for the Aegis read-only API Lambda"
  assume_role_policy   = data.aws_iam_policy_document.lambda_assume.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "read_api" {
  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.read_api.arn}:*"]
  }

  # Query on the sanitized GSI only: the base table (with actor_arn/source_ip) is not readable.
  statement {
    sid       = "QuerySanitizedIndexOnly"
    actions   = ["dynamodb:Query"]
    resources = ["${aws_dynamodb_table.incidents.arn}/index/${local.gsi_name}"]
  }
}

resource "aws_iam_role_policy" "read_api" {
  name   = "${var.name_prefix}-read-api-least-privilege"
  role   = aws_iam_role.read_api.id
  policy = data.aws_iam_policy_document.read_api.json
}
