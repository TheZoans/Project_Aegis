"""Pure policy evaluation for Security Group ingress rules (no AWS calls).

Precedence is deny-overrides-allow: a rule that matches any deny statement is a
violation even if an exception also matches it. Exceptions are an audited
allow-list; they annotate approved access but can never cancel a deny.
"""

import ipaddress
import json
import re
from datetime import date

SUPPORTED_POLICY_MAJOR = 1
_SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
_PROTOCOL_ALIASES = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6", "all": "-1"}
_VALID_DENY_PROTOCOLS = {"tcp", "udp", "-1"}
_PUBLIC_NETWORKS = (ipaddress.ip_network("0.0.0.0/0"), ipaddress.ip_network("::/0"))


class PolicyError(Exception):
    """Policy file is missing, malformed, or fails schema validation."""


def load_policy(path):
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except FileNotFoundError as exc:
        raise PolicyError(f"policy file not found: {path}") from exc
    except (OSError, ValueError) as exc:
        raise PolicyError(f"policy file unreadable or not valid JSON: {exc}") from exc
    validate_policy(raw)
    return raw


def _require(cond, msg):
    if not cond:
        raise PolicyError(msg)


def _is_port(value):
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 65535


def validate_policy(policy):
    _require(isinstance(policy, dict), "policy must be a JSON object")
    version = policy.get("policy_version")
    _require(isinstance(version, str), "policy_version must be a string")
    match = _SEMVER.match(version)
    _require(match is not None, f"policy_version '{version}' is not semver MAJOR.MINOR.PATCH")
    _require(
        int(match.group(1)) == SUPPORTED_POLICY_MAJOR,
        f"unsupported policy_version major {match.group(1)} (supported: {SUPPORTED_POLICY_MAJOR})",
    )
    _require(policy.get("precedence") == "deny-overrides-allow", "precedence must be 'deny-overrides-allow'")

    deny_rules = policy.get("deny_rules")
    _require(isinstance(deny_rules, list) and deny_rules, "deny_rules must be a non-empty list")
    seen = set()
    for rule in deny_rules:
        _require(isinstance(rule, dict), "each deny rule must be an object")
        rid = rule.get("id")
        _require(isinstance(rid, str) and rid, "deny rule id must be a non-empty string")
        _require(rid not in seen, f"duplicate rule id {rid}")
        seen.add(rid)
        protocols = rule.get("protocols")
        _require(
            isinstance(protocols, list) and protocols and set(protocols) <= _VALID_DENY_PROTOCOLS,
            f"{rid}: protocols must be a non-empty subset of {sorted(_VALID_DENY_PROTOCOLS)}",
        )
        if "ports" in rule:
            ports = rule["ports"]
            _require(isinstance(ports, list) and ports and all(_is_port(p) for p in ports), f"{rid}: ports must be a list of 0-65535 integers")
        sources = rule.get("source_cidrs")
        _require(isinstance(sources, list) and sources, f"{rid}: source_cidrs must be a non-empty list")
        for cidr in sources:
            if cidr != "*":
                try:
                    ipaddress.ip_network(cidr, strict=True)
                except (TypeError, ValueError) as exc:
                    raise PolicyError(f"{rid}: invalid source CIDR {cidr!r}") from exc

    exceptions = policy.get("exceptions", [])
    _require(isinstance(exceptions, list), "exceptions must be a list")
    for exc in exceptions:
        _require(isinstance(exc, dict), "each exception must be an object")
        eid = exc.get("id")
        _require(isinstance(eid, str) and eid, "exception id must be a non-empty string")
        _require(eid not in seen, f"duplicate rule id {eid}")
        seen.add(eid)
        for field in ("justification", "owner", "approved_by"):
            _require(isinstance(exc.get(field), str) and exc[field].strip(), f"{eid}: '{field}' metadata is required")
        try:
            ipaddress.ip_network(exc.get("cidr"), strict=True)
        except (TypeError, ValueError) as err:
            raise PolicyError(f"{eid}: invalid cidr {exc.get('cidr')!r}") from err
        _require(exc.get("protocol") in {"tcp", "udp"}, f"{eid}: protocol must be tcp or udp")
        _require(_is_port(exc.get("from_port")) and _is_port(exc.get("to_port")), f"{eid}: from_port/to_port must be 0-65535")
        _require(exc["from_port"] <= exc["to_port"], f"{eid}: from_port must be <= to_port")
        if "expires_at" in exc:
            try:
                date.fromisoformat(exc["expires_at"])
            except (TypeError, ValueError) as err:
                raise PolicyError(f"{eid}: expires_at must be YYYY-MM-DD") from err
    return policy


def normalize_protocol(protocol):
    proto = str(protocol).lower()
    return _PROTOCOL_ALIASES.get(proto, proto)


def _rule_network(rule):
    cidr = rule.get("CidrIpv4") or rule.get("CidrIpv6")
    if not cidr:
        return None
    try:
        return ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return None


def _port_range(rule):
    if normalize_protocol(rule.get("IpProtocol")) == "-1":
        return 0, 65535
    from_port, to_port = rule.get("FromPort"), rule.get("ToPort")
    if from_port is None or to_port is None or from_port == -1 or to_port == -1:
        return 0, 65535
    return int(from_port), int(to_port)


def _matches_deny(rule, deny):
    proto = normalize_protocol(rule.get("IpProtocol"))
    deny_protocols = set(deny["protocols"])
    if proto != "-1" and proto not in deny_protocols:
        return False
    if proto == "-1" and not deny_protocols & {"-1", "tcp", "udp"}:
        return False
    network = _rule_network(rule)
    if network is None:
        return False
    if "*" not in deny["source_cidrs"]:
        if not any(network == ipaddress.ip_network(c) for c in deny["source_cidrs"]):
            return False
    if "ports" in deny:
        low, high = _port_range(rule)
        if not any(low <= port <= high for port in deny["ports"]):
            return False
    return True


def _matches_exception(rule, exc, today):
    expires = exc.get("expires_at")
    if expires and date.fromisoformat(expires) < today:
        return False
    if normalize_protocol(rule.get("IpProtocol")) != exc["protocol"]:
        return False
    network = _rule_network(rule)
    exc_net = ipaddress.ip_network(exc["cidr"])
    if network is None or network.version != exc_net.version or not network.subnet_of(exc_net):
        return False
    low, high = _port_range(rule)
    return exc["from_port"] <= low and high <= exc["to_port"]


def is_public(rule):
    network = _rule_network(rule)
    return network is not None and network in _PUBLIC_NETWORKS


def summarize_rule(rule):
    """Human summary safe for the public dashboard: non-public CIDRs are masked."""
    proto = normalize_protocol(rule.get("IpProtocol"))
    if proto == "-1":
        ports = "all"
    else:
        low, high = _port_range(rule)
        ports = str(low) if low == high else f"{low}-{high}"
    if is_public(rule):
        source = rule.get("CidrIpv4") or rule.get("CidrIpv6")
    elif _rule_network(rule) is not None:
        source = "<non-public-cidr>"
    else:
        source = "<non-cidr-source>"
    return f"{proto}/{ports} from {source}"


def evaluate_rules(rules, policy, today=None):
    """Return (violations, exempted) for ingress rules.

    violations: list of dicts {rule, deny_ids, overridden_exceptions}
    exempted:   list of dicts {rule, exception_id} for non-violating rules covered by an exception
    """
    today = today or date.today()
    violations, exempted = [], []
    for rule in rules:
        if rule.get("IsEgress"):
            continue
        deny_ids = [d["id"] for d in policy["deny_rules"] if _matches_deny(rule, d)]
        exc_ids = [e["id"] for e in policy.get("exceptions", []) if _matches_exception(rule, e, today)]
        if deny_ids:
            violations.append({"rule": rule, "deny_ids": deny_ids, "overridden_exceptions": exc_ids})
        elif exc_ids:
            exempted.append({"rule": rule, "exception_id": exc_ids[0]})
    return violations, exempted
