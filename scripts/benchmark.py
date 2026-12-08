#!/usr/bin/env python3
"""Aegis live integration + benchmark suite (Stage 4 quick / Stage 5 full).

Event *generation* (EventGenerator) is separate from *measurement* (Measurer).
Each run tracks these stages independently:

  t0  client API call (AuthorizeSecurityGroupIngress)       client clock
  t1  CloudTrail event creation  (incident.detected_at)      CloudTrail eventTime (1 s granularity)
  t2  EventBridge -> Lambda start (t1 + event_delivery_ms)    Lambda clock
  t3  DynamoDB terminal state     (incident.remediated_at)    Lambda clock
  t4  verified EC2 rule removal   (describe poll observes rule gone)  client clock

Numbers are observed prototype measurements for one account/region at one
time; they are not SLA guarantees. Credentials are read only from the standard
AWS environment / profile chain and are never logged.

Usage:
  python scripts/benchmark.py --mode quick --confirm
  python scripts/benchmark.py --mode full  --confirm
"""

import argparse
import json
import math
import subprocess  # nosec B404 - fixed argv, no shell
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
PUBLIC_FIELDS = ("incident_id", "detected_at", "remediated_at", "total_latency_ms", "api_event",
                 "offending_rule_summary", "policy_version", "status")
TERMINAL = {"VERIFIED_REMEDIATED", "NO_VIOLATION", "REMEDIATION_FAILED"}
VR, NV = "VERIFIED_REMEDIATED", "NO_VIOLATION"
BENIGN_CIDR = "192.0.2.0/24"  # RFC 5737 TEST-NET-1


def case(name, protocol, from_port, to_port, expect, cidr=None, cidr6=None):
    perm = {"IpProtocol": protocol}
    if protocol != "-1":
        perm["FromPort"], perm["ToPort"] = from_port, to_port
    if cidr:
        perm["IpRanges"] = [{"CidrIp": cidr, "Description": "aegis-benchmark"}]
    if cidr6:
        perm["Ipv6Ranges"] = [{"CidrIpv6": cidr6, "Description": "aegis-benchmark"}]
    return {"name": name, "permission": perm, "expect": expect}


QUICK_CASES = [
    case("ipv4-ssh-public", "tcp", 22, 22, VR, cidr="0.0.0.0/0"),
    case("ipv6-rdp-public", "tcp", 3389, 3389, VR, cidr6="::/0"),
    case("range-20-25-public", "tcp", 20, 25, VR, cidr="0.0.0.0/0"),
    case("public-8443-allowed", "tcp", 8443, 8443, NV, cidr="0.0.0.0/0"),
    case("corp-ssh-exception", "tcp", 22, 22, NV, cidr="203.0.113.0/24"),
]

EDGE_CASES = [
    case("ipv4-ssh-public", "tcp", 22, 22, VR, cidr="0.0.0.0/0"),
    case("ipv6-ssh-public", "tcp", 22, 22, VR, cidr6="::/0"),
    case("ipv4-rdp-public", "tcp", 3389, 3389, VR, cidr="0.0.0.0/0"),
    case("ipv6-rdp-public", "tcp", 3389, 3389, VR, cidr6="::/0"),
    case("udp-22-public", "udp", 22, 22, VR, cidr="0.0.0.0/0"),
    case("udp-3389-ipv6", "udp", 3389, 3389, VR, cidr6="::/0"),
    case("range-20-25", "tcp", 20, 25, VR, cidr="0.0.0.0/0"),
    case("range-3000-4000-ipv6", "tcp", 3000, 4000, VR, cidr6="::/0"),
    case("all-protocols-public", "-1", None, None, VR, cidr="0.0.0.0/0"),
    case("all-protocols-private", "-1", None, None, VR, cidr="10.20.0.0/16"),
    case("public-8443", "tcp", 8443, 8443, NV, cidr="0.0.0.0/0"),
    case("corp-ssh-exception", "tcp", 22, 22, NV, cidr="203.0.113.0/24"),
    case("adjacent-23-24", "tcp", 23, 24, NV, cidr="0.0.0.0/0"),
    case("adjacent-3390", "tcp", 3390, 3390, NV, cidr="0.0.0.0/0"),
    case("private-ssh", "tcp", 22, 22, NV, cidr="10.0.0.0/8"),
]


# ------------------------------------------------------------------ stats --

def percentile(values, pct):
    """Linear-interpolated percentile (same method as numpy's default)."""
    data = sorted(v for v in values if v is not None)
    if not data:
        return None
    k = (len(data) - 1) * pct / 100.0
    lo, hi = math.floor(k), math.ceil(k)
    if lo == hi:
        return round(data[int(k)], 1)
    return round(data[lo] + (data[hi] - data[lo]) * (k - lo), 1)


def summarize(values):
    data = [v for v in values if v is not None]
    return {"n": len(data), "min": min(data) if data else None, "p50": percentile(data, 50),
            "p95": percentile(data, 95), "max": max(data) if data else None}


def sanitize_incident(item):
    out = {}
    for field in PUBLIC_FIELDS:
        if field in item:
            value = item[field]
            out[field] = int(value) if hasattr(value, "to_integral_value") else value
    return out


def utc_iso(dt=None):
    return (dt or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_iso(value):
    if not value:
        return None
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def ms_between(a, b):
    if a is None or b is None:
        return None
    return int((b - a).total_seconds() * 1000)


# ---------------------------------------------------------------- context --

def terraform_outputs(tf_dir):
    out = subprocess.run(["terraform", f"-chdir={tf_dir}", "output", "-json"],  # nosec B603 B607
                         check=True, capture_output=True, text=True).stdout
    return {k: v["value"] for k, v in json.loads(out).items()}


class Aws:
    def __init__(self, region, outputs):
        import boto3
        session = boto3.session.Session(region_name=region)
        self.region = session.region_name
        self.ec2 = session.client("ec2")
        self.sqs = session.client("sqs")
        self.lam = session.client("lambda")
        self.events = session.client("events")
        self.cw = session.client("cloudwatch")
        self.table = session.resource("dynamodb").Table(outputs["incidents_table_name"])
        self.sg_id = outputs["target_security_group_id"]
        self.function = outputs["remediator_function_name"]
        self.rule_name = outputs["eventbridge_rule_name"]
        self.eb_dlq = outputs["eventbridge_dlq_url"]
        self.fail_dlq = outputs["lambda_failure_dlq_url"]


# ------------------------------------------------------------- generation --

class EventGenerator:
    """Creates real CloudTrail management events by changing aegis-target-sg only."""

    def __init__(self, aws):
        self.aws = aws

    def open_rule(self, permission):
        t0 = datetime.now(timezone.utc)
        resp = self.aws.ec2.authorize_security_group_ingress(GroupId=self.aws.sg_id, IpPermissions=[permission])
        rule_id = resp["SecurityGroupRules"][0]["SecurityGroupRuleId"]
        return rule_id, resp["ResponseMetadata"]["RequestId"], t0

    def cleanup(self, rule_id):
        try:
            self.aws.ec2.revoke_security_group_ingress(GroupId=self.aws.sg_id, SecurityGroupRuleIds=[rule_id])
        except Exception:  # nosec B110 - already revoked by the remediator is the expected path
            pass


# ------------------------------------------------------------ measurement --

class Measurer:
    def __init__(self, aws, timeout_s):
        self.aws = aws
        self.timeout_s = timeout_s

    def wait_incident(self, request_id):
        """Poll for the incident created from this API request (matched on CloudTrail requestID)."""
        from boto3.dynamodb.conditions import Attr
        deadline = time.monotonic() + self.timeout_s
        last = None
        while time.monotonic() < deadline:
            kwargs = {"FilterExpression": Attr("request_id").eq(request_id), "ConsistentRead": True}
            while True:
                page = self.aws.table.scan(**kwargs)
                for item in page.get("Items", []):
                    last = item
                    if item.get("status") in TERMINAL:
                        return item, datetime.now(timezone.utc)
                if "LastEvaluatedKey" not in page:
                    break
                kwargs["ExclusiveStartKey"] = page["LastEvaluatedKey"]
            time.sleep(1)
        return last, None

    def wait_rule_gone(self, rule_id):
        deadline = time.monotonic() + self.timeout_s
        while time.monotonic() < deadline:
            rules = self.aws.ec2.describe_security_group_rules(
                Filters=[{"Name": "group-id", "Values": [self.aws.sg_id]}])["SecurityGroupRules"]
            if rule_id not in {r["SecurityGroupRuleId"] for r in rules}:
                return datetime.now(timezone.utc)
            time.sleep(0.5)
        return None

    def wait_dlq(self, queue_url, predicate, expected, timeout_s):
        found, deadline = [], time.monotonic() + timeout_s
        while time.monotonic() < deadline and len(found) < expected:
            resp = self.aws.sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=20,
                                                VisibilityTimeout=30)
            for msg in resp.get("Messages", []):
                if predicate(msg["Body"]):
                    found.append(msg)
                    self.aws.sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
        return found


def run_case(gen, meas, spec):
    rule_id, request_id, t0 = gen.open_rule(spec["permission"])
    try:
        item, t_state_seen = meas.wait_incident(request_id)
        t_removed = meas.wait_rule_gone(rule_id) if spec["expect"] == VR else None
    finally:
        if spec["expect"] != VR:
            gen.cleanup(rule_id)
    status = (item or {}).get("status")
    detected = parse_iso((item or {}).get("detected_at"))
    result = {
        "case": spec["name"], "expected": spec["expect"], "observed": status or "MISSED",
        "passed": status == spec["expect"] and (spec["expect"] != VR or t_removed is not None),
        "missed": item is None or status not in TERMINAL,
        "t0_api_call_utc": utc_iso(t0),
        "stages_ms": {
            "api_to_cloudtrail": ms_between(t0, detected),
            "eventbridge_to_lambda": _num((item or {}).get("event_delivery_ms")),
            "lambda_exec": _num((item or {}).get("remediation_exec_ms")),
            "cloudtrail_to_dynamodb_terminal": _num((item or {}).get("total_latency_ms")),
            "api_to_dynamodb_observed": ms_between(t0, t_state_seen),
            "api_to_verified_rule_removal": ms_between(t0, t_removed),
        },
        "cold_start": (item or {}).get("cold_start"),
        "attempt_count": _num((item or {}).get("attempt_count")),
    }
    return result


def _num(v):
    return int(v) if v is not None else None


# ------------------------------------------------------------------ suites --

def suite_cases(gen, meas, cases, label):
    results = []
    for i, spec in enumerate(cases, 1):
        r = run_case(gen, meas, spec)
        results.append(r)
        print(f"[{label} {i}/{len(cases)}] {r['case']}: expected {r['expected']} observed {r['observed']} "
              f"total={r['stages_ms']['api_to_verified_rule_removal'] or r['stages_ms']['api_to_dynamodb_observed']}ms")
    return results


def suite_duplicates(aws, n):
    """Deliver the same synthetic CloudTrail-shaped event twice; the second must be skipped."""
    results = []
    for i in range(n):
        event_id = f"aegis-dup-test-{uuid.uuid4()}"
        payload = {"source": "aws.ec2", "detail-type": "AWS API Call via CloudTrail", "detail": {
            "eventID": event_id, "eventTime": utc_iso(), "eventName": "AuthorizeSecurityGroupIngress",
            "eventSource": "ec2.amazonaws.com", "sourceIPAddress": "benchmark", "requestID": f"dup-{i}",
            "userIdentity": {"type": "Benchmark"}, "requestParameters": {"groupId": aws.sg_id}}}
        outcomes = []
        for _ in range(2):
            resp = aws.lam.invoke(FunctionName=aws.function, InvocationType="RequestResponse",
                                  Payload=json.dumps(payload).encode())
            outcomes.append(json.loads(resp["Payload"].read() or b"{}").get("status"))
        item = aws.table.get_item(Key={"incident_id": event_id}, ConsistentRead=True).get("Item", {})
        ok = outcomes[0] in TERMINAL and outcomes[1] == "SKIPPED_DUPLICATE" and int(item.get("attempt_count", 0)) == 1
        results.append({"case": f"duplicate-{i + 1}", "first": outcomes[0], "second": outcomes[1],
                        "attempt_count": _num(item.get("attempt_count")), "passed": ok})
        aws.table.delete_item(Key={"incident_id": event_id})
        print(f"[duplicate {i + 1}/{n}] first={outcomes[0]} second={outcomes[1]} passed={ok}")
    return results


def suite_failure_injection(aws, gen, meas, n_lambda, n_eventbridge, timeout_s):
    """Controlled failure injection. Clearly separated from benchmark latency results."""
    results = []

    # 1. Lambda execution failure -> 2 async retries -> aegis-lambda-failure-dlq
    tokens = [f"aegis-inject-{uuid.uuid4()}" for _ in range(n_lambda)]
    for token in tokens:
        aws.lam.invoke(FunctionName=aws.function, InvocationType="Event",
                       Payload=json.dumps({"aegis_failure_injection": token, "detail": {}}).encode())
    found = meas.wait_dlq(aws.fail_dlq, lambda body: any(t in body for t in tokens), n_lambda, timeout_s)
    bodies = " ".join(m["Body"] for m in found)
    for token in tokens:
        results.append({"case": "lambda-execution-failure", "token": token, "dlq": "aegis-lambda-failure-dlq",
                        "arrived": token in bodies, "passed": token in bodies})

    # 2. EventBridge delivery failure: temporarily remove the invoke permission, make a benign
    #    (policy-compliant) change, and confirm EventBridge dead-letters it. Permission is always restored.
    rule_arn = aws.events.describe_rule(Name=aws.rule_name)["Arn"]
    request_ids, rule_ids = [], []
    aws.lam.remove_permission(FunctionName=aws.function, StatementId="AllowEventBridgeInvoke")
    try:
        time.sleep(10)
        for i in range(n_eventbridge):
            perm = {"IpProtocol": "tcp", "FromPort": 8443 + i, "ToPort": 8443 + i,
                    "IpRanges": [{"CidrIp": BENIGN_CIDR, "Description": "aegis-failure-injection"}]}
            rule_id, req, _ = gen.open_rule(perm)
            rule_ids.append(rule_id)
            request_ids.append(req)
        found = meas.wait_dlq(aws.eb_dlq, lambda body: any(r in body for r in request_ids), n_eventbridge, timeout_s)
    finally:
        aws.lam.add_permission(FunctionName=aws.function, StatementId="AllowEventBridgeInvoke",
                               Action="lambda:InvokeFunction", Principal="events.amazonaws.com", SourceArn=rule_arn)
        for rule_id in rule_ids:
            gen.cleanup(rule_id)
    bodies = " ".join(m["Body"] for m in found)
    for req in request_ids:
        results.append({"case": "eventbridge-delivery-failure", "request_id": req, "dlq": "aegis-eventbridge-dlq",
                        "arrived": req in bodies, "passed": req in bodies})
    for r in results:
        print(f"[failure-injection] {r['case']} -> {r['dlq']}: arrived={r['arrived']}")
    return results


def verify_infrastructure(aws):
    checks = {}
    for name, url in (("aegis-eventbridge-dlq", aws.eb_dlq), ("aegis-lambda-failure-dlq", aws.fail_dlq)):
        attrs = aws.sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["MessageRetentionPeriod"])["Attributes"]
        checks[f"{name}_retention_14d"] = attrs["MessageRetentionPeriod"] == "1209600"
    cfg = aws.lam.get_function_event_invoke_config(FunctionName=aws.function)
    checks["lambda_max_retry_2"] = cfg.get("MaximumRetryAttempts") == 2
    checks["lambda_on_failure_dlq"] = "lambda-failure-dlq" in json.dumps(cfg.get("DestinationConfig", {}))
    conc = aws.lam.get_function_concurrency(FunctionName=aws.function)
    checks["remediator_reserved_concurrency"] = conc.get("ReservedConcurrentExecutions", "unreserved")
    targets = aws.events.list_targets_by_rule(Rule=aws.rule_name)["Targets"]
    checks["eventbridge_target_dlq"] = any("eventbridge-dlq" in t.get("DeadLetterConfig", {}).get("Arn", "") for t in targets)
    rules = aws.ec2.describe_security_group_rules(Filters=[{"Name": "group-id", "Values": [aws.sg_id]}])["SecurityGroupRules"]
    checks["target_sg_ingress_rule_count"] = sum(1 for r in rules if not r["IsEgress"])
    return checks


def lambda_metrics(aws, start, end):
    out = {}
    for metric in ("Invocations", "Throttles", "Errors"):
        try:
            resp = aws.cw.get_metric_statistics(
                Namespace="AWS/Lambda", MetricName=metric, Dimensions=[{"Name": "FunctionName", "Value": aws.function}],
                StartTime=start - timedelta(minutes=1), EndTime=end + timedelta(minutes=5), Period=3600,
                Statistics=["Sum"])
            out[metric.lower()] = int(sum(p["Sum"] for p in resp.get("Datapoints", [])))
        except Exception as exc:  # metrics are best-effort
            out[metric.lower()] = f"unavailable: {type(exc).__name__}"
    return out


def export_snapshot(aws):
    from boto3.dynamodb.conditions import Key
    resp = aws.table.query(IndexName="GSI_Chronological", KeyConditionExpression=Key("pk").eq("INCIDENT"),
                           ScanIndexForward=False, Limit=20)
    incidents = [sanitize_incident(i) for i in resp.get("Items", [])]
    snap = {"source": "snapshot", "synthetic": False, "generated_at": utc_iso(), "region": aws.region,
            "count": len(incidents), "incidents": incidents}
    (DOCS / "incidents_snapshot.json").write_text(json.dumps(snap, indent=2) + "\n")


def build_report(mode, region, started, finished, results, metrics, infra):
    bench = results.get("benchmark", results.get("quick", []))
    total = [r["stages_ms"]["api_to_verified_rule_removal"] or r["stages_ms"]["api_to_dynamodb_observed"] for r in bench]
    stage_keys = bench[0]["stages_ms"].keys() if bench else []
    n = len(bench)
    return {
        "schema_version": "1.0", "status": "MEASURED", "mode": mode, "region": region,
        "generated_at": utc_iso(finished), "started_at": utc_iso(started), "sample_size": n,
        "test_conditions": "Sequential runs against one aegis-target-sg; one change in flight at a time; remediator "
                           "concurrency unreserved (account quota 10); CloudTrail eventTime has 1 s granularity; client and AWS clocks "
                           "not synchronized. Observed prototype numbers, not an SLA.",
        "latency_ms": {"total": summarize(total), **{k: summarize([r["stages_ms"][k] for r in bench]) for k in stage_keys}},
        "invocations": {"cold": sum(1 for r in bench if r.get("cold_start") is True),
                        "warm": sum(1 for r in bench if r.get("cold_start") is False)},
        "throttles": metrics.get("throttles"), "lambda_metrics": metrics,
        "retries_observed": sum(1 for r in bench if (r.get("attempt_count") or 1) > 1),
        "rates": {"success": round(sum(r["passed"] for r in bench) / n, 4) if n else None,
                  "failure": round(sum((not r["passed"]) and not r["missed"] for r in bench) / n, 4) if n else None,
                  "missed": round(sum(r["missed"] for r in bench) / n, 4) if n else None},
        "suites": {name: {"n": len(rs), "passed": sum(1 for r in rs if r.get("passed"))} for name, rs in results.items()},
        "infrastructure_checks": infra,
    }


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--mode", choices=["quick", "full"], required=True)
    p.add_argument("--region", default=None, help="defaults to AWS_REGION/AWS_DEFAULT_REGION")
    p.add_argument("--terraform-dir", default=str(ROOT / "terraform"))
    p.add_argument("--runs", type=int, default=100, help="sequential benchmark runs in full mode")
    p.add_argument("--timeout", type=int, default=180, help="per-case wait in seconds")
    p.add_argument("--dlq-timeout", type=int, default=1200, help="failure-injection DLQ wait in seconds")
    p.add_argument("--confirm", action="store_true", help="required: this modifies aegis-target-sg in a live account")
    p.add_argument("--no-export", action="store_true", help="do not write docs/*.json")
    args = p.parse_args(argv)

    if not args.confirm:
        p.error("refusing to run without --confirm (creates and revokes real rules on aegis-target-sg)")

    aws = Aws(args.region, terraform_outputs(args.terraform_dir))
    gen, meas = EventGenerator(aws), Measurer(aws, args.timeout)
    started = datetime.now(timezone.utc)
    infra = verify_infrastructure(aws)
    print("infrastructure checks:", json.dumps(infra))

    results = {}
    if args.mode == "quick":
        results["quick"] = suite_cases(gen, meas, QUICK_CASES, "quick")
    else:
        results["benchmark"] = suite_cases(gen, meas, [QUICK_CASES[0]] * args.runs, "benchmark")
        results["policy_edge_cases"] = suite_cases(gen, meas, EDGE_CASES, "edge")
        results["duplicate_events"] = suite_duplicates(aws, 10)
        results["controlled_failure_injection"] = suite_failure_injection(aws, gen, meas, 5, 5, args.dlq_timeout)
    finished = datetime.now(timezone.utc)

    report = build_report(args.mode, aws.region, started, finished, results, lambda_metrics(aws, started, finished), infra)
    print(json.dumps({k: report[k] for k in ("mode", "region", "sample_size", "latency_ms", "rates", "suites")}, indent=2))
    if not args.no_export:
        (DOCS / "benchmark_results.json").write_text(json.dumps(report, indent=2) + "\n")
        export_snapshot(aws)
        print(f"exported {DOCS / 'benchmark_results.json'} and {DOCS / 'incidents_snapshot.json'}")
    all_passed = all(r.get("passed") for rs in results.values() for r in rs)
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
