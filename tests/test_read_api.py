import json

import pytest

import read_api

SENSITIVE = ("actor_arn", "source_ip", "lease_owner", "error_details", "offending_rule_id", "request_id")


def get_event(method="GET", qs=None):
    return {"requestContext": {"http": {"method": method}}, "queryStringParameters": qs}


def seed(table, n):
    for i in range(n):
        ts = f"2026-12-08T10:{i:02d}:00.000Z"
        table.put_item(Item={
            "incident_id": f"evt-{i:02d}", "pk": "INCIDENT", "sk": f"{ts}#evt-{i:02d}", "detected_at": ts,
            "remediated_at": ts, "total_latency_ms": 1000 + i, "api_event": "AuthorizeSecurityGroupIngress",
            "offending_rule_summary": "tcp/22 from 0.0.0.0/0", "policy_version": "1.0.0",
            "status": "VERIFIED_REMEDIATED", "actor_arn": "arn:aws:iam::1:role/secret", "source_ip": "198.51.100.7",
            "lease_owner": "uuid", "error_details": "stack trace", "offending_rule_id": "sgr-1", "request_id": "r",
        })


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", ""])
def test_non_get_rejected(method):
    resp = read_api.handler(get_event(method), None)
    assert resp["statusCode"] == 405
    assert resp["headers"]["Allow"] == "GET"


def test_returns_sanitized_newest_first(aws):
    seed(aws["table"], 3)
    resp = read_api.handler(get_event(), None)
    assert resp["statusCode"] == 200
    body = json.loads(resp["body"])
    assert body["source"] == "live"
    assert [i["incident_id"] for i in body["incidents"]] == ["evt-02", "evt-01", "evt-00"]
    for inc in body["incidents"]:
        assert set(inc) <= set(read_api.PUBLIC_FIELDS)
        for field in SENSITIVE:
            assert field not in inc
        assert isinstance(inc["total_latency_ms"], int)
    assert "198.51.100.7" not in resp["body"]
    assert "role/secret" not in resp["body"]
    assert "stack trace" not in resp["body"]


@pytest.mark.parametrize("qs,expected", [(None, 20), ({"limit": "5"}, 5), ({"limit": "500"}, 20), ({"limit": "0"}, 1),
                                         ({"limit": "-3"}, 1)])
def test_limit_is_bounded(aws, qs, expected):
    seed(aws["table"], 25)
    body = json.loads(read_api.handler(get_event(qs=qs), None)["body"])
    assert body["count"] == expected


def test_invalid_limit_is_400(aws):
    assert read_api.handler(get_event(qs={"limit": "abc"}), None)["statusCode"] == 400


def test_backend_error_is_generic(monkeypatch):
    monkeypatch.setenv("INCIDENTS_TABLE", "does-not-exist")
    from moto import mock_aws
    with mock_aws():
        resp = read_api.handler(get_event(), None)
    assert resp["statusCode"] == 500
    assert json.loads(resp["body"]) == {"error": "Internal error"}


def test_sanitize_whitelist():
    out = read_api.sanitize({"incident_id": "a", "actor_arn": "x", "status": "NO_VIOLATION"})
    assert out == {"incident_id": "a", "status": "NO_VIOLATION"}
