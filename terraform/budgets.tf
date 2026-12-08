# Budgets notifications are delayed (billing data refreshes several times a day)
# and are NOT a hard spending cap. See README "Cost guardrails".
resource "aws_budgets_budget" "monthly" {
  name         = "${var.name_prefix}-monthly-cost-guardrail"
  budget_type  = "COST"
  limit_amount = var.budget_limit_usd
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = tonumber(var.budget_limit_usd)
    threshold_type             = "ABSOLUTE_VALUE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.budget_alert_email]
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = tonumber(var.budget_limit_usd)
    threshold_type             = "ABSOLUTE_VALUE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.budget_alert_email]
  }
}
