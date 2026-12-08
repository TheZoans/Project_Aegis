output "target_security_group_id" {
  description = "ID of aegis-target-sg (used in the EventBridge pattern and Lambda env)."
  value       = aws_security_group.target.id
}

output "read_api_url" {
  description = "Public Function URL for the dashboard (paste into docs/config.js)."
  value       = aws_lambda_function_url.read_api.function_url
}

output "incidents_table_name" {
  description = "DynamoDB incident table name."
  value       = aws_dynamodb_table.incidents.name
}

output "remediator_function_name" {
  description = "Remediator Lambda function name."
  value       = aws_lambda_function.remediator.function_name
}

output "remediator_role_arn" {
  description = "Remediator execution role ARN (loop-guard identity)."
  value       = aws_iam_role.remediator.arn
}

output "eventbridge_rule_name" {
  description = "EventBridge rule matching target-SG ingress changes."
  value       = aws_cloudwatch_event_rule.sg_changes.name
}

output "eventbridge_dlq_url" {
  description = "URL of aegis-eventbridge-dlq (EventBridge delivery failures)."
  value       = aws_sqs_queue.eventbridge_dlq.id
}

output "lambda_failure_dlq_url" {
  description = "URL of aegis-lambda-failure-dlq (Lambda async on_failure destination)."
  value       = aws_sqs_queue.lambda_failure_dlq.id
}

output "cloudtrail_bucket" {
  description = "S3 bucket receiving CloudTrail logs (7-day lifecycle)."
  value       = aws_s3_bucket.trail.id
}

output "cloudtrail_name" {
  description = "Management write-only CloudTrail trail name."
  value       = aws_cloudtrail.management_write.name
}
