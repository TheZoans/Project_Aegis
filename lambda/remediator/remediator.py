"""Aegis remediator: revokes prohibited ingress rules on aegis-target-sg.

Order of operations (see README "Remediator state machine"):
  1. Self-loop guard on userIdentity.sessionContext.sessionIssuer.arn.
  2. Create the incident record (RECEIVED) and acquire a lease (-> ANALYZING)
     BEFORE the policy is loaded, so policy failures are recorded.
  3. Load + validate the packaged policy (fail closed).
  4. Re-read live rules, evaluate, revoke by SecurityGroupRuleId, re-read to verify.
  5. Terminal transition conditioned on lease_owner (fencing token).
"""

import json
import logging
import os
import time
import uuid
from datetime import datetime, timedelta, timezone

import boto3
from botocore.exceptions import ClientError

import policy_engine

logger = logging.getLogger()
logger.setLevel(logging.INFO)

RECEIVED = "RECEIVED"
ANALYZING = "ANALYZING"
VERIFIED_REMEDIATED = "VERIFIED_REMEDIATED"
NO_VIOLATION = "NO_VIOLATION"
REMEDIATION_FAILED = "REMEDIATION_FAILED"
TERMINAL_SKIP_STATES = {VERIFIED_REMEDIATED, NO_VIOLATION}
INCIDENT_PK = "INCIDENT"
HANDLED_EVENTS = {"AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules"}
NOT_FOUND_CODES = {"InvalidPermission.NotFound", "InvalidSecurityGroupRuleId.NotFound"}
MAX_ERROR_CHARS = 1000

_COLD_START = True


class LeaseLostError(Exception):
    """Another worker owns the incident lease; this worker must not write a result."""


class RemediationVerificationError(Exception):
    """Offending rules were still present after revocation."""


def _now():
    return datetime.now(timezone.utc)


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _parse_time(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
    except (AttributeError, ValueError):
        return None


def _ms(start, end):
    if start is None or end is None:
        return None
    return max(0, int((end - start).total_seconds() * 1000))


def _config():
    return {
        "target_sg_id": os.environ["TARGET_SG_ID"],
        "table": os.environ["INCIDENTS_TABLE"],
        "role_arn": os.environ.get("REMEDIATOR_ROLE_ARN", ""),
        "policy_path": os.environ.get(
            "POLICY_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "policies", "sg_rules.json")
        ),
        "lease_seconds": int(os.environ.get("LEASE_SECONDS", "90")),
    }


# ---------------------------------------------------------------- identity --

def _role_identity(arn):
    """Return (account, role_name) for an IAM role ARN or STS assumed-role ARN."""
    if not isinstance(arn, str) or not arn.startswith("arn:"):
        return None
    parts = arn.split(":", 5)
    if len(parts) != 6:
        return None
    service, account, resource = parts[2], parts[4], parts[5]
    if service == "iam" and resource.startswith("role/"):
        return account, resource.split("/")[-1]
    if service == "sts" and resource.startswith("assumed-role/"):
        segments = resource.split("/")
        if len(segments) >= 2:
            return account, segments[1]
    return None


def extract_actor_arn(detail):
    """Best-effort actor ARN. Prefers the session issuer (the role) over the session ARN."""
    identity = detail.get("userIdentity")
    if not isinstance(identity, dict):
        return "unknown"
    session_context = identity.get("sessionContext")
    if isinstance(session_context, dict):
        issuer = session_context.get("sessionIssuer")
        if isinstance(issuer, dict) and isinstance(issuer.get("arn"), str) and issuer["arn"]:
            return issuer["arn"]
    for key in ("arn", "invokedBy", "principalId"):
        if isinstance(identity.get(key), str) and identity[key]:
            return identity[key]
    return "unknown"


def is_self_invocation(detail, role_arn):
    own = _role_identity(role_arn)
    if own is None:
        return False
    identity = detail.get("userIdentity")
    if not isinstance(identity, dict):
        return False
    candidates = []
    session_context = identity.get("sessionContext")
    if isinstance(session_context, dict) and isinstance(session_context.get("sessionIssuer"), dict):
        candidates.append(session_context["sessionIssuer"].get("arn"))
    candidates.append(identity.get("arn"))
    return any(_role_identity(c) == own for c in candidates if c)


def extract_group_id(detail):
    params = detail.get("requestParameters")
    if not isinstance(params, dict):
        return None
    if params.get("groupId"):
        return params["groupId"]
    modify = params.get("ModifySecurityGroupRulesRequest")
    if isinstance(modify, dict):
        return modify.get("GroupId")
    return None


# ------------------------------------------------------------------ leases --

def _table(cfg):
    return boto3.resource("dynamodb").Table(cfg["table"])


def _is_conditional_failure(err):
    return err.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException"


def acquire_lease(table, incident, lease_seconds, now=None):
    """RECEIVED -> ANALYZING. Returns lease_owner, or None when this event must be skipped."""
    now = now or _now()
    try:
        table.put_item(
            Item={**incident, "status": RECEIVED, "received_at": _iso(now), "attempt_count": 0},
            ConditionExpression="attribute_not_exists(incident_id)",
        )
    except ClientError as err:
        if not _is_conditional_failure(err):
            raise

    lease_owner = str(uuid.uuid4())
    try:
        table.update_item(
            Key={"incident_id": incident["incident_id"]},
            UpdateExpression=(
                "SET #s = :analyzing, lease_owner = :owner, processing_started_at = :now, "
                "lease_expires_at = :exp, last_attempt_at = :now, "
                "attempt_count = if_not_exists(attempt_count, :zero) + :one"
            ),
            ConditionExpression=(
                "#s = :received OR #s = :failed OR (#s = :analyzing AND lease_expires_at < :now)"
            ),
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={
                ":analyzing": ANALYZING,
                ":received": RECEIVED,
                ":failed": REMEDIATION_FAILED,
                ":owner": lease_owner,
                ":now": _iso(now),
                ":exp": _iso(now + timedelta(seconds=lease_seconds)),
                ":zero": 0,
                ":one": 1,
            },
        )
    except ClientError as err:
        if _is_conditional_failure(err):
            return None
        raise
    return lease_owner


def assert_lease(table, incident_id, lease_owner, now=None):
    """Fence check immediately before a destructive action."""
    try:
        table.update_item(
            Key={"incident_id": incident_id},
            UpdateExpression="SET last_heartbeat_at = :now",
            ConditionExpression="lease_owner = :owner AND #s = :analyzing AND lease_expires_at > :now",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":owner": lease_owner, ":analyzing": ANALYZING, ":now": _iso(now or _now())},
        )
    except ClientError as err:
        if _is_conditional_failure(err):
            raise LeaseLostError(f"lease for {incident_id} is no longer held by {lease_owner}") from err
        raise


def finalize(table, incident_id, lease_owner, status, fields):
    """Terminal transition. Only the current lease owner may write a result."""
    values = {":status": status, ":owner": lease_owner, ":analyzing": ANALYZING}
    names = {"#s": "status"}
    sets = ["#s = :status"]
    for i, (key, value) in enumerate(sorted(fields.items())):
        if value is None:
            continue
        names[f"#f{i}"] = key
        values[f":v{i}"] = value
        sets.append(f"#f{i} = :v{i}")
    try:
        table.update_item(
            Key={"incident_id": incident_id},
            UpdateExpression="SET " + ", ".join(sets),
            ConditionExpression="lease_owner = :owner AND #s = :analyzing",
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
        )
    except ClientError as err:
        if _is_conditional_failure(err):
            raise LeaseLostError(f"cannot set {status} on {incident_id}: lease not held by {lease_owner}") from err
        raise


# --------------------------------------------------------------------- EC2 --

def describe_ingress_rules(ec2, group_id):
    rules = []
    paginator = ec2.get_paginator("describe_security_group_rules")
    for page in paginator.paginate(Filters=[{"Name": "group-id", "Values": [group_id]}]):
        rules.extend(r for r in page.get("SecurityGroupRules", []) if not r.get("IsEgress"))
    return rules


def revoke_rules(ec2, group_id, rule_ids):
    """Revoke by exact rule ID. Already-revoked rules are treated as success."""
    try:
        ec2.revoke_security_group_ingress(GroupId=group_id, SecurityGroupRuleIds=rule_ids)
        return
    except ClientError as err:
        if err.response.get("Error", {}).get("Code") not in NOT_FOUND_CODES:
            raise
    for rule_id in rule_ids:
        try:
            ec2.revoke_security_group_ingress(GroupId=group_id, SecurityGroupRuleIds=[rule_id])
        except ClientError as err:
            if err.response.get("Error", {}).get("Code") not in NOT_FOUND_CODES:
                raise
            logger.info(json.dumps({"msg": "rule already revoked", "rule_id": rule_id}))


# ----------------------------------------------------------------- handler --

def handler(event, context):
    global _COLD_START
    cold_start, _COLD_START = _COLD_START, False
    started = _now()
    started_mono = time.monotonic()
    cfg = _config()

    detail = event.get("detail") if isinstance(event, dict) else None
    if not isinstance(detail, dict) or not detail.get("eventID"):
        raise ValueError("event has no CloudTrail detail.eventID; cannot key incident")

    event_id = detail["eventID"]
    api_event = detail.get("eventName", "unknown")
    log_ctx = {"incident_id": event_id, "api_event": api_event, "cold_start": cold_start}

    if is_self_invocation(detail, cfg["role_arn"]):
        logger.info(json.dumps({**log_ctx, "msg": "self-initiated change ignored (loop guard)"}))
        return {"status": "SKIPPED_SELF", "incident_id": event_id}

    group_id = extract_group_id(detail)
    if api_event not in HANDLED_EVENTS or group_id != cfg["target_sg_id"]:
        logger.info(json.dumps({**log_ctx, "msg": "event out of scope", "group_id": group_id}))
        return {"status": "SKIPPED_OUT_OF_SCOPE", "incident_id": event_id}

    detected = _parse_time(detail.get("eventTime")) or started
    detected_at = _iso(detected)
    incident = {
        "incident_id": event_id,
        "pk": INCIDENT_PK,
        "sk": f"{detected_at}#{event_id}",
        "detected_at": detected_at,
        "api_event": api_event,
        "actor_arn": extract_actor_arn(detail),
        "source_ip": str(detail.get("sourceIPAddress", "unknown")),
        "request_id": str(detail.get("requestID", "")),
        "event_delivery_ms": _ms(detected, started),
    }

    table = _table(cfg)
    lease_owner = acquire_lease(table, incident, cfg["lease_seconds"], now=started)
    if lease_owner is None:
        current = table.get_item(Key={"incident_id": event_id}).get("Item", {})
        logger.info(json.dumps({**log_ctx, "msg": "skipped: terminal or actively leased", "status": current.get("status")}))
        return {"status": "SKIPPED_DUPLICATE", "incident_id": event_id, "current_status": current.get("status")}

    log_ctx["lease_owner"] = lease_owner
    policy_version = None
    try:
        policy = policy_engine.load_policy(cfg["policy_path"])
        policy_version = policy["policy_version"]

        ec2 = boto3.client("ec2")
        rules = describe_ingress_rules(ec2, group_id)
        violations, exempted = policy_engine.evaluate_rules(rules, policy)

        if not violations:
            note = f"no prohibited ingress ({len(rules)} rules evaluated"
            if exempted:
                note += "; exceptions: " + ",".join(sorted({e["exception_id"] for e in exempted}))
            note += ")"
            finished = _now()
            finalize(table, event_id, lease_owner, NO_VIOLATION, {
                "policy_version": policy_version,
                "offending_rule_summary": note,
                "remediated_at": _iso(finished),
                "remediation_exec_ms": int((time.monotonic() - started_mono) * 1000),
                "total_latency_ms": _ms(detected, finished),
                "cold_start": cold_start,
            })
            logger.info(json.dumps({**log_ctx, "msg": "no violation", "status": NO_VIOLATION}))
            return {"status": NO_VIOLATION, "incident_id": event_id}

        offending_ids = [v["rule"]["SecurityGroupRuleId"] for v in violations]
        summary = "; ".join(
            f"{policy_engine.summarize_rule(v['rule'])} [{','.join(v['deny_ids'])}]"
            + (f" (overrides exception {','.join(v['overridden_exceptions'])})" if v["overridden_exceptions"] else "")
            for v in violations
        )

        assert_lease(table, event_id, lease_owner)
        revoke_rules(ec2, group_id, offending_ids)

        remaining = {r["SecurityGroupRuleId"] for r in describe_ingress_rules(ec2, group_id)}
        still_present = [rid for rid in offending_ids if rid in remaining]
        if still_present:
            raise RemediationVerificationError(f"rules still present after revoke: {still_present}")

        finished = _now()
        finalize(table, event_id, lease_owner, VERIFIED_REMEDIATED, {
            "policy_version": policy_version,
            "offending_rule_id": ",".join(offending_ids),
            "offending_rule_summary": summary[:500],
            "remediated_at": _iso(finished),
            "remediation_exec_ms": int((time.monotonic() - started_mono) * 1000),
            "total_latency_ms": _ms(detected, finished),
            "cold_start": cold_start,
        })
        logger.info(json.dumps({**log_ctx, "msg": "remediated", "status": VERIFIED_REMEDIATED, "rule_ids": offending_ids}))
        return {"status": VERIFIED_REMEDIATED, "incident_id": event_id, "revoked_rule_ids": offending_ids}

    except LeaseLostError:
        logger.warning(json.dumps({**log_ctx, "msg": "lease lost; result not written"}))
        raise
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"[:MAX_ERROR_CHARS]
        logger.error(json.dumps({**log_ctx, "msg": "remediation failed", "error": error}))
        try:
            finalize(table, event_id, lease_owner, REMEDIATION_FAILED, {
                "policy_version": policy_version or "unknown",
                "offending_rule_summary": "remediation failed (see internal error_details)",
                "error_details": error,
                "remediation_exec_ms": int((time.monotonic() - started_mono) * 1000),
                "cold_start": cold_start,
            })
        except LeaseLostError:
            logger.warning(json.dumps({**log_ctx, "msg": "lease lost while recording failure"}))
        raise
