import os
import sys
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

ROOT = Path(__file__).resolve().parents[1]
for sub in ("lambda/remediator", "lambda/read_api", "scripts"):
    sys.path.insert(0, str(ROOT / sub))

REGION = "us-east-1"
ACCOUNT = "123456789012"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/aegis-remediator-role"
TABLE = "aegis-incidents"
POLICY_PATH = str(ROOT / "policies" / "sg_rules.json")


@pytest.fixture(autouse=True)
def aws_env(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setenv("INCIDENTS_TABLE", TABLE)
    monkeypatch.setenv("GSI_NAME", "GSI_Chronological")
    monkeypatch.setenv("REMEDIATOR_ROLE_ARN", ROLE_ARN)
    monkeypatch.setenv("POLICY_PATH", POLICY_PATH)
    monkeypatch.setenv("LEASE_SECONDS", "90")


@pytest.fixture
def aws(monkeypatch):
    with mock_aws():
        ec2 = boto3.client("ec2", region_name=REGION)
        vpc_id = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
        sg_id = ec2.create_security_group(GroupName="aegis-target-sg", Description="target", VpcId=vpc_id)["GroupId"]
        monkeypatch.setenv("TARGET_SG_ID", sg_id)
        ddb = boto3.resource("dynamodb", region_name=REGION)
        table = ddb.create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "incident_id", "KeyType": "HASH"}],
            AttributeDefinitions=[
                {"AttributeName": "incident_id", "AttributeType": "S"},
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
            ],
            GlobalSecondaryIndexes=[{
                "IndexName": "GSI_Chronological",
                "KeySchema": [
                    {"AttributeName": "pk", "KeyType": "HASH"},
                    {"AttributeName": "sk", "KeyType": "RANGE"},
                ],
                "Projection": {
                    "ProjectionType": "INCLUDE",
                    "NonKeyAttributes": [
                        "detected_at", "remediated_at", "total_latency_ms", "api_event",
                        "offending_rule_summary", "policy_version", "status",
                    ],
                },
            }],
        )
        yield {"ec2": ec2, "sg_id": sg_id, "table": table}


_counter = {"n": 0}


def make_event(sg_id, event_name="AuthorizeSecurityGroupIngress", issuer_arn=None, user_identity=None, event_id=None,
               event_time="2026-12-08T22:00:00Z"):
    _counter["n"] += 1
    if user_identity is None:
        user_identity = {
            "type": "AssumedRole",
            "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/admin/alice",
            "sessionContext": {"sessionIssuer": {"type": "Role", "arn": issuer_arn or f"arn:aws:iam::{ACCOUNT}:role/admin"}},
        }
    if event_name == "ModifySecurityGroupRules":
        params = {"ModifySecurityGroupRulesRequest": {"GroupId": sg_id}}
    else:
        params = {"groupId": sg_id}
    return {
        "version": "0",
        "source": "aws.ec2",
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventID": event_id or f"evt-{_counter['n']:06d}",
            "eventTime": event_time,
            "eventName": event_name,
            "eventSource": "ec2.amazonaws.com",
            "sourceIPAddress": "192.0.2.10",
            "requestID": f"req-{_counter['n']}",
            "userIdentity": user_identity,
            "requestParameters": params,
        },
    }


def authorize(ec2, sg_id, protocol, from_port=None, to_port=None, cidr=None, cidr6=None):
    perm = {"IpProtocol": protocol}
    if from_port is not None:
        perm["FromPort"], perm["ToPort"] = from_port, to_port
    if cidr:
        perm["IpRanges"] = [{"CidrIp": cidr}]
    if cidr6:
        perm["Ipv6Ranges"] = [{"CidrIpv6": cidr6}]
    resp = ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[perm])
    return resp["SecurityGroupRules"][0]["SecurityGroupRuleId"]


def ingress_ids(ec2, sg_id):
    rules = ec2.describe_security_group_rules(Filters=[{"Name": "group-id", "Values": [sg_id]}])["SecurityGroupRules"]
    return {r["SecurityGroupRuleId"] for r in rules if not r["IsEgress"]}
