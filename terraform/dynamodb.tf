resource "aws_dynamodb_table" "incidents" {
  #checkov:skip=CKV_AWS_28:PITR is billed per GB-month; prototype accepts loss of incident history (documented limitation).
  #checkov:skip=CKV_AWS_119:Encrypted with the AWS owned key; KMS customer managed keys are prohibited by the cost constraints.
  name         = local.incidents_table_name
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "incident_id"

  attribute {
    name = "incident_id"
    type = "S"
  }

  attribute {
    name = "pk"
    type = "S"
  }

  attribute {
    name = "sk"
    type = "S"
  }

  # Constant partition key "INCIDENT" is a deliberate low-volume prototype choice
  # (single hot partition; fine for < ~1000 writes/s). Projects only public fields.
  global_secondary_index {
    name               = local.gsi_name
    hash_key           = "pk"
    range_key          = "sk"
    projection_type    = "INCLUDE"
    non_key_attributes = local.public_incident_attrs
  }

  server_side_encryption {
    enabled = true
  }

  point_in_time_recovery {
    enabled = false
  }

  deletion_protection_enabled = false
}
