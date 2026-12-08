from datetime import datetime, timedelta, timezone

import pytest
from botocore.exceptions import ClientError

import remediator
from conftest import ACCOUNT, ROLE_ARN, authorize, ingress_ids, make_event


def item(table, event):
    return table.get_item(Key={"incident_id": event["detail"]["eventID"]}).get("Item")


@pytest.mark.parametrize("protocol,from_port,to_port,cidr,cidr6", [
    ("tcp", 22, 22, "0.0.0.0/0", None),
    ("tcp", 22, 22, None, "::/0"),
    ("tcp", 3389, 3389, "0.0.0.0/0", None),
    ("tcp", 3389, 3389, None, "::/0"),
    ("udp", 22, 22, "0.0.0.0/0", None),
    ("tcp", 20, 25, "0.0.0.0/0", None),
    ("-1", None, None, "0.0.0.0/0", None),
], ids=["ipv4-ssh", "ipv6-ssh", "ipv4-rdp", "ipv6-rdp", "udp-22", "range-20-25", "all-protocols"])
def test_violation_is_revoked_and_verified(aws, protocol, from_port, to_port, cidr, cidr6):
    ec2, sg, table = aws["ec2"], aws["sg_id"], aws["table"]
    keep = authorize(ec2, sg, "tcp", 443, 443, cidr="0.0.0.0/0")
    bad = authorize(ec2, sg, protocol, from_port, to_port, cidr=cidr, cidr6=cidr6)
    event = make_event(sg)

    result = remediator.handler(event, None)

    assert result["status"] == "VERIFIED_REMEDIATED"
    assert result["revoked_rule_ids"] == [bad]
    assert ingress_ids(ec2, sg) == {keep}
    rec = item(table, event)
    assert rec["status"] == "VERIFIED_REMEDIATED"
    assert rec["offending_rule_id"] == bad
    assert rec["policy_version"] == "1.0.0"
    assert rec["pk"] == "INCIDENT"
    assert rec["sk"] == f"{rec['detected_at']}#{event['detail']['eventID']}"
    assert rec["attempt_count"] == 1
    for field in ("remediated_at", "event_delivery_ms", "remediation_exec_ms", "total_latency_ms",
                  "actor_arn", "source_ip", "api_event", "offending_rule_summary", "lease_owner"):
        assert field in rec, field
    assert rec["actor_arn"] == f"arn:aws:iam::{ACCOUNT}:role/admin"


def test_modify_security_group_rules_event(aws):
    ec2, sg, table = aws["ec2"], aws["sg_id"], aws["table"]
    authorize(ec2, sg, "tcp", 22, 22, cidr="0.0.0.0/0")
    event = make_event(sg, event_name="ModifySecurityGroupRules")
    assert remediator.handler(event, None)["status"] == "VERIFIED_REMEDIATED"
    assert ingress_ids(ec2, sg) == set()


@pytest.mark.parametrize("cidr,port", [("203.0.113.0/24", 22), ("0.0.0.0/0", 443)], ids=["corp-exception", "public-https"])
def test_allowed_changes_are_no_violation(aws, cidr, port):
    ec2, sg, table = aws["ec2"], aws["sg_id"], aws["table"]
    rid = authorize(ec2, sg, "tcp", port, port, cidr=cidr)
    event = make_event(sg)
    assert remediator.handler(event, None)["status"] == "NO_VIOLATION"
    assert ingress_ids(ec2, sg) == {rid}
    rec = item(table, event)
    assert rec["status"] == "NO_VIOLATION"
    assert "offending_rule_id" not in rec
    if cidr.startswith("203"):
        assert "EXC-CORP-VPN-SSH" in rec["offending_rule_summary"]


@pytest.mark.parametrize("content", ["{not json", '{"policy_version": "1.0.0"}', '{"policy_version": "9.0.0"}', None],
                         ids=["malformed-json", "schema-invalid", "bad-version", "missing-file"])
def test_bad_policy_fails_closed(aws, tmp_path, monkeypatch, content):
    ec2, sg, table = aws["ec2"], aws["sg_id"], aws["table"]
    path = tmp_path / "sg_rules.json"
    if content is not None:
        path.write_text(content)
    monkeypatch.setenv("POLICY_PATH", str(path))
    bad = authorize(ec2, sg, "tcp", 22, 22, cidr="0.0.0.0/0")
    event = make_event(sg)

    with pytest.raises(Exception):
        remediator.handler(event, None)

    rec = item(table, event)
    assert rec["status"] == "REMEDIATION_FAILED"
    assert "PolicyError" in rec["error_details"]
    assert rec["policy_version"] == "unknown"
    assert bad in ingress_ids(ec2, sg)


def test_loop_guard_session_issuer(aws):
    ec2, sg, table = aws["ec2"], aws["sg_id"], aws["table"]
    bad = authorize(ec2, sg, "tcp", 22, 22, cidr="0.0.0.0/0")
    event = make_event(sg, issuer_arn=ROLE_ARN)
    assert remediator.handler(event, None)["status"] == "SKIPPED_SELF"
    assert item(table, event) is None
    assert bad in ingress_ids(ec2, sg)


def test_loop_guard_assumed_role_fallback(aws):
    sg, table = aws["sg_id"], aws["table"]
    identity = {"type": "AssumedRole", "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/aegis-remediator-role/session"}
    event = make_event(sg, user_identity=identity)
    assert remediator.handler(event, None)["status"] == "SKIPPED_SELF"
    assert item(table, event) is None


@pytest.mark.parametrize("identity", [
    {},
    {"type": "IAMUser", "arn": f"arn:aws:iam::{ACCOUNT}:user/bob"},
    {"type": "AssumedRole", "sessionContext": {"sessionIssuer": None}},
    {"type": "AssumedRole", "arn": f"arn:aws:sts::999999999999:assumed-role/aegis-remediator-role/x"},
], ids=["empty", "iam-user", "null-issuer", "same-name-other-account"])
def test_loop_guard_does_not_skip_others(aws, identity):
    ec2, sg = aws["ec2"], aws["sg_id"]
    authorize(ec2, sg, "tcp", 22, 22, cidr="0.0.0.0/0")
    assert remediator.handler(make_event(sg, user_identity=identity), None)["status"] == "VERIFIED_REMEDIATED"


def test_missing_user_identity_is_handled(aws):
    ec2, sg, table = aws["ec2"], aws["sg_id"], aws["table"]
    authorize(ec2, sg, "tcp", 22, 22, cidr="0.0.0.0/0")
    event = make_event(sg)
    del event["detail"]["userIdentity"]
    assert remediator.handler(event, None)["status"] == "VERIFIED_REMEDIATED"
    assert item(table, event)["actor_arn"] == "unknown"


def test_other_security_group_ignored(aws):
    ec2, table = aws["ec2"], aws["table"]
    event = make_event("sg-0000000000000000")
    assert remediator.handler(event, None)["status"] == "SKIPPED_OUT_OF_SCOPE"
    assert item(table, event) is None


def test_event_without_event_id_raises(aws):
    event = make_event(aws["sg_id"])
    del event["detail"]["eventID"]
    with pytest.raises(ValueError):
        remediator.handler(event, None)


# ---------------------------------------------------------- lease fencing --

def _iso(dt):
    return remediator._iso(dt)


def _seed(table, event, **fields):
    d = event["detail"]
    table.put_item(Item={"incident_id": d["eventID"], "pk": "INCIDENT", "sk": f"x#{d['eventID']}", **fields})


@pytest.mark.parametrize("status", ["VERIFIED_REMEDIATED", "NO_VIOLATION"])
def test_terminal_records_are_skipped(aws, status):
    ec2, sg, table = aws["ec2"], aws["sg_id"], aws["table"]
    bad = authorize(ec2, sg, "tcp", 22, 22, cidr="0.0.0.0/0")
    event = make_event(sg)
    _seed(table, event, status=status, lease_owner="old", attempt_count=1)
    result = remediator.handler(event, None)
    assert result["status"] == "SKIPPED_DUPLICATE"
    assert result["current_status"] == status
    assert item(table, event)["lease_owner"] == "old"
    assert bad in ingress_ids(ec2, sg)


def test_duplicate_delivery_processed_once(aws):
    ec2, sg, table = aws["ec2"], aws["sg_id"], aws["table"]
    authorize(ec2, sg, "tcp", 22, 22, cidr="0.0.0.0/0")
    event = make_event(sg)
    assert remediator.handler(event, None)["status"] == "VERIFIED_REMEDIATED"
    assert remediator.handler(event, None)["status"] == "SKIPPED_DUPLICATE"
    assert item(table, event)["attempt_count"] == 1


def test_active_lease_is_skipped(aws):
    ec2, sg, table = aws["ec2"], aws["sg_id"], aws["table"]
    authorize(ec2, sg, "tcp", 22, 22, cidr="0.0.0.0/0")
    event = make_event(sg)
    future = _iso(datetime.now(timezone.utc) + timedelta(minutes=5))
    _seed(table, event, status="ANALYZING", lease_owner="worker-a", lease_expires_at=future, attempt_count=1)
    assert remediator.handler(event, None)["status"] == "SKIPPED_DUPLICATE"
    assert item(table, event)["lease_owner"] == "worker-a"


def test_expired_lease_is_reclaimed(aws):
    ec2, sg, table = aws["ec2"], aws["sg_id"], aws["table"]
    authorize(ec2, sg, "tcp", 22, 22, cidr="0.0.0.0/0")
    event = make_event(sg)
    past = _iso(datetime.now(timezone.utc) - timedelta(minutes=5))
    _seed(table, event, status="ANALYZING", lease_owner="worker-a", lease_expires_at=past, attempt_count=1)
    assert remediator.handler(event, None)["status"] == "VERIFIED_REMEDIATED"
    rec = item(table, event)
    assert rec["lease_owner"] != "worker-a"
    assert rec["attempt_count"] == 2


def test_failed_record_is_retried(aws):
    ec2, sg, table = aws["ec2"], aws["sg_id"], aws["table"]
    authorize(ec2, sg, "tcp", 22, 22, cidr="0.0.0.0/0")
    event = make_event(sg)
    _seed(table, event, status="REMEDIATION_FAILED", lease_owner="worker-a", attempt_count=1, error_details="x")
    assert remediator.handler(event, None)["status"] == "VERIFIED_REMEDIATED"
    assert item(table, event)["attempt_count"] == 2


def test_stale_worker_cannot_overwrite_newer_result(aws):
    table = aws["table"]
    event = make_event(aws["sg_id"])
    incident = {"incident_id": event["detail"]["eventID"], "pk": "INCIDENT", "sk": "s", "detected_at": "d"}
    stale_owner = remediator.acquire_lease(table, incident, lease_seconds=90)
    table.update_item(Key={"incident_id": incident["incident_id"]}, UpdateExpression="SET lease_owner = :o",
                      ExpressionAttributeValues={":o": "newer-worker"})
    with pytest.raises(remediator.LeaseLostError):
        remediator.finalize(table, incident["incident_id"], stale_owner, "VERIFIED_REMEDIATED", {"remediated_at": "t"})
    with pytest.raises(remediator.LeaseLostError):
        remediator.assert_lease(table, incident["incident_id"], stale_owner)
    rec = table.get_item(Key={"incident_id": incident["incident_id"]})["Item"]
    assert rec["status"] == "ANALYZING"
    assert rec["lease_owner"] == "newer-worker"
    assert "remediated_at" not in rec


def test_newer_worker_result_not_clobbered_by_failure(aws):
    table = aws["table"]
    event = make_event(aws["sg_id"])
    incident = {"incident_id": event["detail"]["eventID"], "pk": "INCIDENT", "sk": "s", "detected_at": "d"}
    stale = remediator.acquire_lease(table, incident, lease_seconds=90)
    table.update_item(Key={"incident_id": incident["incident_id"]}, UpdateExpression="SET lease_owner = :o, #s = :v",
                      ExpressionAttributeNames={"#s": "status"},
                      ExpressionAttributeValues={":o": "newer", ":v": "VERIFIED_REMEDIATED"})
    with pytest.raises(remediator.LeaseLostError):
        remediator.finalize(table, incident["incident_id"], stale, "REMEDIATION_FAILED", {"error_details": "late"})
    assert table.get_item(Key={"incident_id": incident["incident_id"]})["Item"]["status"] == "VERIFIED_REMEDIATED"


def test_lease_lost_before_revoke_leaves_rule_and_raises(aws, monkeypatch):
    ec2, sg, table = aws["ec2"], aws["sg_id"], aws["table"]
    bad = authorize(ec2, sg, "tcp", 22, 22, cidr="0.0.0.0/0")
    event = make_event(sg)
    real_assert = remediator.assert_lease

    def steal(tbl, incident_id, owner, now=None):
        tbl.update_item(Key={"incident_id": incident_id}, UpdateExpression="SET lease_owner = :o",
                        ExpressionAttributeValues={":o": "thief"})
        return real_assert(tbl, incident_id, owner, now)

    monkeypatch.setattr(remediator, "assert_lease", steal)
    with pytest.raises(remediator.LeaseLostError):
        remediator.handler(event, None)
    assert bad in ingress_ids(ec2, sg)
    assert item(table, event)["status"] == "ANALYZING"


# --------------------------------------------------------- EC2 edge cases --

def test_already_revoked_rule_is_tolerated(aws, monkeypatch):
    ec2, sg, table = aws["ec2"], aws["sg_id"], aws["table"]
    authorize(ec2, sg, "tcp", 22, 22, cidr="0.0.0.0/0")
    event = make_event(sg)
    real_revoke = remediator.revoke_rules

    def race(client, group_id, rule_ids):
        client.revoke_security_group_ingress(GroupId=group_id, SecurityGroupRuleIds=rule_ids)
        return real_revoke(client, group_id, rule_ids)

    monkeypatch.setattr(remediator, "revoke_rules", race)
    assert remediator.handler(event, None)["status"] == "VERIFIED_REMEDIATED"


def test_verification_failure_records_failed(aws, monkeypatch):
    ec2, sg, table = aws["ec2"], aws["sg_id"], aws["table"]
    bad = authorize(ec2, sg, "tcp", 22, 22, cidr="0.0.0.0/0")
    event = make_event(sg)
    monkeypatch.setattr(remediator, "revoke_rules", lambda *a, **k: None)
    with pytest.raises(remediator.RemediationVerificationError):
        remediator.handler(event, None)
    rec = item(table, event)
    assert rec["status"] == "REMEDIATION_FAILED"
    assert bad in rec["error_details"]


def test_unexpected_revoke_error_records_failed(aws, monkeypatch):
    ec2, sg, table = aws["ec2"], aws["sg_id"], aws["table"]
    authorize(ec2, sg, "tcp", 22, 22, cidr="0.0.0.0/0")
    event = make_event(sg)

    def denied(*a, **k):
        raise ClientError({"Error": {"Code": "UnauthorizedOperation", "Message": "no"}}, "RevokeSecurityGroupIngress")

    monkeypatch.setattr(remediator, "revoke_rules", denied)
    with pytest.raises(ClientError):
        remediator.handler(event, None)
    assert "UnauthorizedOperation" in item(table, event)["error_details"]


def test_role_identity_parsing():
    assert remediator._role_identity("arn:aws:iam::1:role/path/x") == ("1", "x")
    assert remediator._role_identity("arn:aws:sts::1:assumed-role/x/s") == ("1", "x")
    assert remediator._role_identity("arn:aws:iam::1:user/x") is None
    assert remediator._role_identity(None) is None
    assert remediator._role_identity("garbage") is None
