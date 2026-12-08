"""Aegis read API: strictly read-only, sanitized incident feed for the dashboard."""

import json
import logging
import os
from datetime import datetime, timezone
from decimal import Decimal

import boto3
from boto3.dynamodb.conditions import Key

logger = logging.getLogger()
logger.setLevel(logging.INFO)

MAX_LIMIT = 20
PUBLIC_FIELDS = (
    "incident_id",
    "detected_at",
    "remediated_at",
    "total_latency_ms",
    "api_event",
    "offending_rule_summary",
    "policy_version",
    "status",
)
BASE_HEADERS = {
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
}


def _response(status, body, extra_headers=None):
    return {"statusCode": status, "headers": {**BASE_HEADERS, **(extra_headers or {})}, "body": json.dumps(body)}


def _plain(value):
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    return value


def sanitize(item):
    return {field: _plain(item[field]) for field in PUBLIC_FIELDS if field in item}


def _method(event):
    http = (event.get("requestContext") or {}).get("http") or {}
    return str(http.get("method") or event.get("httpMethod") or "").upper()


def _limit(event):
    raw = (event.get("queryStringParameters") or {}).get("limit")
    if raw is None:
        return MAX_LIMIT
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise ValueError("limit must be an integer") from None
    return max(1, min(MAX_LIMIT, value))


def handler(event, context):
    event = event if isinstance(event, dict) else {}
    if _method(event) != "GET":
        return _response(405, {"error": "Method Not Allowed"}, {"Allow": "GET"})
    try:
        limit = _limit(event)
    except ValueError as exc:
        return _response(400, {"error": str(exc)})

    try:
        table = boto3.resource("dynamodb").Table(os.environ["INCIDENTS_TABLE"])
        result = table.query(
            IndexName=os.environ.get("GSI_NAME", "GSI_Chronological"),
            KeyConditionExpression=Key("pk").eq("INCIDENT"),
            ScanIndexForward=False,
            Limit=limit,
            ProjectionExpression=", ".join(f"#p{i}" for i in range(len(PUBLIC_FIELDS))),
            ExpressionAttributeNames={f"#p{i}": f for i, f in enumerate(PUBLIC_FIELDS)},
        )
    except Exception:
        logger.exception("incident query failed")
        return _response(500, {"error": "Internal error"})

    incidents = [sanitize(item) for item in result.get("Items", [])][:limit]
    return _response(200, {
        "source": "live",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "count": len(incidents),
        "incidents": incidents,
    })
