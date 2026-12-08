# The policy file is packaged inside the remediator zip so the function never
# fetches policy at runtime (no S3 dependency, no tampering window).
data "archive_file" "remediator" {
  type        = "zip"
  output_path = "${path.module}/build/remediator.zip"

  source {
    content  = file("${path.module}/../lambda/remediator/remediator.py")
    filename = "remediator.py"
  }

  source {
    content  = file("${path.module}/../lambda/remediator/policy_engine.py")
    filename = "policy_engine.py"
  }

  source {
    content  = file("${path.module}/../policies/sg_rules.json")
    filename = "policies/sg_rules.json"
  }
}

data "archive_file" "read_api" {
  type        = "zip"
  output_path = "${path.module}/build/read_api.zip"

  source {
    content  = file("${path.module}/../lambda/read_api/read_api.py")
    filename = "read_api.py"
  }
}

resource "aws_cloudwatch_log_group" "remediator" {
  #checkov:skip=CKV_AWS_158:KMS customer managed keys are prohibited by the cost constraints.
  #checkov:skip=CKV_AWS_338:7-day retention is a deliberate prototype cost/retention trade-off.
  name              = local.remediator_log_group
  retention_in_days = var.log_retention_days
}

resource "aws_cloudwatch_log_group" "read_api" {
  #checkov:skip=CKV_AWS_158:KMS customer managed keys are prohibited by the cost constraints.
  #checkov:skip=CKV_AWS_338:7-day retention is a deliberate prototype cost/retention trade-off.
  name              = local.read_api_log_group
  retention_in_days = var.log_retention_days
}

resource "aws_lambda_function" "remediator" {
  #checkov:skip=CKV_AWS_50:X-Ray is not a permitted service for this prototype.
  #checkov:skip=CKV_AWS_116:Async failures go to an on_failure destination (aegis-lambda-failure-dlq) instead of a legacy DLQ.
  #checkov:skip=CKV_AWS_117:Not VPC-attached: a VPC would require a NAT gateway or endpoints (prohibited/costly).
  #checkov:skip=CKV_AWS_173:Environment holds only non-secret identifiers; KMS customer managed keys are prohibited.
  #checkov:skip=CKV_AWS_272:Code signing requires AWS Signer; out of scope for the prototype.
  #checkov:skip=CKV_AWS_115:Reservation is configurable; unreserved by default because the account quota is 10 (see README).
  function_name                  = local.remediator_name
  description                    = "Revokes policy-violating ingress on aegis-target-sg"
  role                           = aws_iam_role.remediator.arn
  runtime                        = "python3.12"
  handler                        = "remediator.handler"
  filename                       = data.archive_file.remediator.output_path
  source_code_hash               = data.archive_file.remediator.output_base64sha256
  memory_size                    = 256
  timeout                        = 30
  reserved_concurrent_executions = var.remediator_reserved_concurrency
  architectures                  = ["arm64"]

  environment {
    variables = {
      TARGET_SG_ID        = aws_security_group.target.id
      INCIDENTS_TABLE     = aws_dynamodb_table.incidents.name
      REMEDIATOR_ROLE_ARN = aws_iam_role.remediator.arn
      LEASE_SECONDS       = tostring(var.lease_seconds)
    }
  }

  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.remediator.name
  }

  depends_on = [aws_iam_role_policy.remediator]
}

resource "aws_lambda_function_event_invoke_config" "remediator" {
  function_name                = aws_lambda_function.remediator.function_name
  maximum_retry_attempts       = 2
  maximum_event_age_in_seconds = 3600

  destination_config {
    on_failure {
      destination = aws_sqs_queue.lambda_failure_dlq.arn
    }
  }
}

resource "aws_lambda_function" "read_api" {
  #checkov:skip=CKV_AWS_50:X-Ray is not a permitted service for this prototype.
  #checkov:skip=CKV_AWS_116:Invoked synchronously via Function URL; a DLQ only applies to async invocations.
  #checkov:skip=CKV_AWS_117:Not VPC-attached: a VPC would require a NAT gateway or endpoints (prohibited/costly).
  #checkov:skip=CKV_AWS_173:Environment holds only non-secret identifiers; KMS customer managed keys are prohibited.
  #checkov:skip=CKV_AWS_272:Code signing requires AWS Signer; out of scope for the prototype.
  #checkov:skip=CKV_AWS_115:Reservation is configurable; unreserved by default because the account quota is 10 (see README).
  function_name                  = local.read_api_name
  description                    = "Read-only sanitized incident feed for the GitHub Pages dashboard"
  role                           = aws_iam_role.read_api.arn
  runtime                        = "python3.12"
  handler                        = "read_api.handler"
  filename                       = data.archive_file.read_api.output_path
  source_code_hash               = data.archive_file.read_api.output_base64sha256
  memory_size                    = 128
  timeout                        = 10
  reserved_concurrent_executions = var.read_api_reserved_concurrency
  architectures                  = ["arm64"]

  environment {
    variables = {
      INCIDENTS_TABLE = aws_dynamodb_table.incidents.name
      GSI_NAME        = local.gsi_name
    }
  }

  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.read_api.name
  }

  depends_on = [aws_iam_role_policy.read_api]
}

# Public, unauthenticated by design (read-only sanitized data). Abuse/cost exposure is
# bounded by Limit <= 20, the 10 s timeout and the account concurrency quota; see README.
resource "aws_lambda_function_url" "read_api" {
  #checkov:skip=CKV_AWS_258:Public read-only dashboard feed; exposure bounded by Limit <= 20 and sanitized GSI projection.
  function_name      = aws_lambda_function.read_api.function_name
  authorization_type = "NONE"

  cors {
    allow_origins  = [var.github_pages_origin]
    allow_methods  = ["GET"]
    allow_headers  = ["content-type"]
    expose_headers = []
    max_age        = 300
  }
}

# Since Oct 2025 a public Function URL also needs lambda:InvokeFunction; the condition limits it to calls via the URL.
resource "aws_lambda_permission" "read_api_url_invoke" {
  #checkov:skip=CKV_AWS_301:Public by design (read-only sanitized API); invoked_via_function_url limits it to the Function URL.
  statement_id             = "FunctionURLInvokeAllowPublicAccess"
  action                   = "lambda:InvokeFunction"
  function_name            = aws_lambda_function.read_api.function_name
  principal                = "*"
  invoked_via_function_url = true
}
