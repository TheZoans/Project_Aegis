import copy
import json
from datetime import date

import pytest

import policy_engine as pe
from conftest import POLICY_PATH


@pytest.fixture(scope="module")
def policy():
    return pe.load_policy(POLICY_PATH)


def rule(protocol, from_port=None, to_port=None, cidr=None, cidr6=None, egress=False, rid="sgr-1"):
    r = {"SecurityGroupRuleId": rid, "IsEgress": egress, "IpProtocol": protocol,
         "FromPort": -1 if from_port is None else from_port, "ToPort": -1 if to_port is None else to_port}
    if cidr:
        r["CidrIpv4"] = cidr
    if cidr6:
        r["CidrIpv6"] = cidr6
    return r


VIOLATING = [
    ("ipv4-ssh", rule("tcp", 22, 22, cidr="0.0.0.0/0"), "DENY-PUBLIC-ADMIN-PORTS"),
    ("ipv6-ssh", rule("tcp", 22, 22, cidr6="::/0"), "DENY-PUBLIC-ADMIN-PORTS"),
    ("ipv4-rdp", rule("tcp", 3389, 3389, cidr="0.0.0.0/0"), "DENY-PUBLIC-ADMIN-PORTS"),
    ("ipv6-rdp", rule("tcp", 3389, 3389, cidr6="::/0"), "DENY-PUBLIC-ADMIN-PORTS"),
    ("udp-22", rule("udp", 22, 22, cidr="0.0.0.0/0"), "DENY-PUBLIC-ADMIN-PORTS"),
    ("udp-3389-v6", rule("udp", 3389, 3389, cidr6="::/0"), "DENY-PUBLIC-ADMIN-PORTS"),
    ("range-20-25", rule("tcp", 20, 25, cidr="0.0.0.0/0"), "DENY-PUBLIC-ADMIN-PORTS"),
    ("range-3000-4000", rule("tcp", 3000, 4000, cidr6="::/0"), "DENY-PUBLIC-ADMIN-PORTS"),
    ("full-range", rule("tcp", 0, 65535, cidr="0.0.0.0/0"), "DENY-PUBLIC-ADMIN-PORTS"),
    ("numeric-proto-6", rule("6", 22, 22, cidr="0.0.0.0/0"), "DENY-PUBLIC-ADMIN-PORTS"),
    ("all-proto-public", rule("-1", cidr="0.0.0.0/0"), "DENY-ALL-PROTOCOLS"),
    ("all-proto-v6", rule("-1", cidr6="::/0"), "DENY-ALL-PROTOCOLS"),
    ("all-proto-private", rule("-1", cidr="10.0.0.0/8"), "DENY-ALL-PROTOCOLS"),
]

ALLOWED = [
    ("public-https", rule("tcp", 443, 443, cidr="0.0.0.0/0")),
    ("public-https-v6", rule("tcp", 443, 443, cidr6="::/0")),
    ("corp-ssh-exception", rule("tcp", 22, 22, cidr="203.0.113.0/24")),
    ("corp-ssh-subnet", rule("tcp", 22, 22, cidr="203.0.113.128/25")),
    ("private-ssh", rule("tcp", 22, 22, cidr="10.0.0.0/8")),
    ("adjacent-23-24", rule("tcp", 23, 24, cidr="0.0.0.0/0")),
    ("adjacent-3390", rule("tcp", 3390, 3390, cidr="0.0.0.0/0")),
    ("icmp-public", rule("icmp", 8, 0, cidr="0.0.0.0/0")),
    ("egress-ssh", rule("tcp", 22, 22, cidr="0.0.0.0/0", egress=True)),
    ("sg-reference", {"SecurityGroupRuleId": "sgr-r", "IsEgress": False, "IpProtocol": "-1", "FromPort": -1,
                      "ToPort": -1, "ReferencedGroupInfo": {"GroupId": "sg-other"}}),
]


@pytest.mark.parametrize("name,r,deny_id", VIOLATING, ids=[v[0] for v in VIOLATING])
def test_violations(policy, name, r, deny_id):
    violations, _ = pe.evaluate_rules([r], policy, today=date(2026, 12, 8))
    assert len(violations) == 1
    assert deny_id in violations[0]["deny_ids"]


@pytest.mark.parametrize("name,r", ALLOWED, ids=[a[0] for a in ALLOWED])
def test_allowed(policy, name, r):
    violations, _ = pe.evaluate_rules([r], policy, today=date(2026, 12, 8))
    assert violations == []


def test_public_all_protocols_matches_both_denies(policy):
    violations, _ = pe.evaluate_rules([rule("-1", cidr="0.0.0.0/0")], policy)
    assert set(violations[0]["deny_ids"]) == {"DENY-PUBLIC-ADMIN-PORTS", "DENY-ALL-PROTOCOLS"}


def test_exception_is_annotated(policy):
    _, exempted = pe.evaluate_rules([rule("tcp", 22, 22, cidr="203.0.113.0/24")], policy, today=date(2026, 12, 8))
    assert exempted[0]["exception_id"] == "EXC-CORP-VPN-SSH"


def test_deny_overrides_allow(policy):
    p = copy.deepcopy(policy)
    p["exceptions"].append({"id": "EXC-BAD-PUBLIC-SSH", "cidr": "0.0.0.0/0", "protocol": "tcp", "from_port": 22,
                            "to_port": 22, "justification": "x", "owner": "x", "approved_by": "x"})
    violations, exempted = pe.evaluate_rules([rule("tcp", 22, 22, cidr="0.0.0.0/0")], p)
    assert violations and violations[0]["overridden_exceptions"] == ["EXC-BAD-PUBLIC-SSH"]
    assert exempted == []


def test_expired_exception_not_applied(policy):
    _, exempted = pe.evaluate_rules([rule("tcp", 22, 22, cidr="203.0.113.0/24")], policy, today=date(2030, 1, 1))
    assert exempted == []


def test_summary_masks_non_public_cidr():
    assert pe.summarize_rule(rule("-1", cidr="10.1.2.0/24")) == "-1/all from <non-public-cidr>"
    assert pe.summarize_rule(rule("tcp", 20, 25, cidr="0.0.0.0/0")) == "tcp/20-25 from 0.0.0.0/0"


@pytest.mark.parametrize("mutate,match", [
    (lambda p: p.pop("policy_version"), "policy_version"),
    (lambda p: p.update(policy_version="2.0.0"), "unsupported"),
    (lambda p: p.update(policy_version="v1"), "semver"),
    (lambda p: p.update(precedence="allow-overrides-deny"), "precedence"),
    (lambda p: p.update(deny_rules=[]), "deny_rules"),
    (lambda p: p["deny_rules"][0].update(protocols=["icmp"]), "protocols"),
    (lambda p: p["deny_rules"][0].update(ports=[70000]), "ports"),
    (lambda p: p["deny_rules"][0].update(source_cidrs=["999.0.0.0/0"]), "CIDR"),
    (lambda p: p["exceptions"][0].pop("justification"), "justification"),
    (lambda p: p["exceptions"][0].update(cidr="not-a-cidr"), "cidr"),
    (lambda p: p["exceptions"][0].update(from_port=30, to_port=20), "from_port"),
    (lambda p: p["exceptions"][0].update(expires_at="soon"), "expires_at"),
    (lambda p: p["exceptions"][0].update(id="DENY-ALL-PROTOCOLS"), "duplicate"),
])
def test_schema_validation_rejects(policy, mutate, match):
    p = copy.deepcopy(policy)
    mutate(p)
    with pytest.raises(pe.PolicyError, match=match):
        pe.validate_policy(p)


def test_load_policy_errors(tmp_path):
    with pytest.raises(pe.PolicyError, match="not found"):
        pe.load_policy(str(tmp_path / "missing.json"))
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(pe.PolicyError, match="JSON"):
        pe.load_policy(str(bad))
    arr = tmp_path / "arr.json"
    arr.write_text(json.dumps([1, 2]))
    with pytest.raises(pe.PolicyError, match="object"):
        pe.load_policy(str(arr))
