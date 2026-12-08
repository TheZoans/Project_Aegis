from decimal import Decimal

import pytest

import benchmark


def test_case_counts():
    assert len(benchmark.QUICK_CASES) == 5
    assert len(benchmark.EDGE_CASES) == 15
    assert {c["expect"] for c in benchmark.EDGE_CASES} == {"VERIFIED_REMEDIATED", "NO_VIOLATION"}


def test_edge_case_expectations_match_policy_engine():
    from datetime import date

    import policy_engine
    from conftest import POLICY_PATH

    policy = policy_engine.load_policy(POLICY_PATH)
    for spec in benchmark.EDGE_CASES + benchmark.QUICK_CASES:
        perm = spec["permission"]
        rule = {"SecurityGroupRuleId": "sgr-x", "IsEgress": False, "IpProtocol": perm["IpProtocol"],
                "FromPort": perm.get("FromPort", -1), "ToPort": perm.get("ToPort", -1)}
        if "IpRanges" in perm:
            rule["CidrIpv4"] = perm["IpRanges"][0]["CidrIp"]
        if "Ipv6Ranges" in perm:
            rule["CidrIpv6"] = perm["Ipv6Ranges"][0]["CidrIpv6"]
        violations, _ = policy_engine.evaluate_rules([rule], policy, today=date(2026, 12, 8))
        assert bool(violations) == (spec["expect"] == "VERIFIED_REMEDIATED"), spec["name"]


def test_percentiles():
    data = list(range(1, 101))
    assert benchmark.percentile(data, 50) == 50.5
    assert benchmark.percentile(data, 95) == 95.0
    assert benchmark.percentile([], 50) is None
    s = benchmark.summarize([5, None, 1, 3])
    assert s == {"n": 3, "min": 1, "p50": 3, "p95": 4.8, "max": 5}


def test_sanitize_incident_strips_internal_fields():
    out = benchmark.sanitize_incident({"incident_id": "a", "total_latency_ms": Decimal("12"), "actor_arn": "x",
                                       "source_ip": "1.2.3.4", "lease_owner": "u", "error_details": "e"})
    assert out == {"incident_id": "a", "total_latency_ms": 12}


def test_requires_confirm():
    with pytest.raises(SystemExit):
        benchmark.main(["--mode", "quick"])


def test_build_report_shape():
    r = {"case": "c", "expected": "NO_VIOLATION", "observed": "NO_VIOLATION", "passed": True, "missed": False,
         "stages_ms": {"api_to_verified_rule_removal": None, "api_to_dynamodb_observed": 900}, "cold_start": True,
         "attempt_count": 1}
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)
    rep = benchmark.build_report("quick", "us-east-1", now, now, {"quick": [r]}, {"throttles": 0}, {})
    assert rep["sample_size"] == 1
    assert rep["latency_ms"]["total"]["p50"] == 900
    assert rep["rates"] == {"success": 1.0, "failure": 0.0, "missed": 0.0}
    assert rep["invocations"] == {"cold": 1, "warm": 0}
