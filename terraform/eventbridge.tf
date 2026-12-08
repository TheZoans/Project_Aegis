resource "aws_cloudwatch_event_rule" "sg_changes" {
  name        = "${var.name_prefix}-target-sg-ingress-changes"
  description = "CloudTrail write events that add or modify ingress on aegis-target-sg"

  event_pattern = jsonencode({
    source        = ["aws.ec2"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["ec2.amazonaws.com"]
      errorCode   = [{ exists = false }]
      "$or" = [
        {
          eventName         = ["AuthorizeSecurityGroupIngress"]
          requestParameters = { groupId = [aws_security_group.target.id] }
        },
        {
          eventName = ["ModifySecurityGroupRules"]
          requestParameters = {
            ModifySecurityGroupRulesRequest = { GroupId = [aws_security_group.target.id] }
          }
        }
      ]
    }
  })
}

resource "aws_cloudwatch_event_target" "remediator" {
  rule      = aws_cloudwatch_event_rule.sg_changes.name
  target_id = "aegis-remediator"
  arn       = aws_lambda_function.remediator.arn

  retry_policy {
    maximum_event_age_in_seconds = 900
    maximum_retry_attempts       = 3
  }

  dead_letter_config {
    arn = aws_sqs_queue.eventbridge_dlq.arn
  }
}

resource "aws_lambda_permission" "eventbridge_invoke" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediator.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.sg_changes.arn
}
