# Project Aegis v3: Policy-Driven AWS Self-Healing Security Prototype

**[Explore the live dashboard](https://thezoans.github.io/Project_Aegis/)** — Try browser-only policy simulations and view the read-only incident feed, with an offline snapshot fallback.

Aegis watches one Security Group (`aegis-target-sg`). If someone adds an ingress rule that breaks the declarative policy in [`policies/sg_rules.json`](policies/sg_rules.json), Aegis revokes that exact rule, confirms it is gone, and records the incident in DynamoDB. A sanitized, read-only dashboard on GitHub Pages ([`docs/`](docs/)) shows the incident log. When the live API can't be reached, the dashboard falls back to a committed offline snapshot.

> **Prototype.** It is built for a single account and a single target group, at low volume and low cost. See [Prototype limitations](#prototype-limitations).

## Contents
- [Architecture](#architecture)
- [Repository layout](#repository-layout)
- [Policy model](#policy-model)
- [Remediator state machine](#remediator-state-machine)
- [Read API and dashboard](#read-api-and-dashboard)
- [Cost guardrails](#cost-guardrails)
- [Deploy (staged)](#deploy-staged)
- [DLQ replay procedures](#dlq-replay-procedures)
- [Benchmark methodology](#benchmark-methodology)
- [Threat model](#threat-model)
- [Public Function URL: abuse and cost exposure](#public-function-url-abuse-and-cost-exposure)
- [Concurrency quota trade-off](#concurrency-quota-trade-off)
- [Teardown and post-teardown verification](#teardown-and-post-teardown-verification)
- [Prototype limitations](#prototype-limitations)
- [Local verification and CI](#local-verification-and-ci)

## Architecture

```
 ingress change on aegis-target-sg
        │  (AuthorizeSecurityGroupIngress / ModifySecurityGroupRules)
        ▼
 CloudTrail (1 trail, management events, WriteOnly, log validation) ──► S3 (BPA, SSE-S3, 7-day lifecycle)
        │
        ▼
 EventBridge rule (exact sg-xxxxxxxx ID; failed API calls with errorCode dropped)
        │  retry 3x / 15 min ──── delivery failure ──► SQS aegis-eventbridge-dlq (14 d)
        ▼
 Lambda aegis-remediator (py3.12, 256 MB, 30 s, concurrency unreserved*)
        │  async retries 2 ────── execution failure ─► SQS aegis-lambda-failure-dlq (14 d, on_failure destination)
        │  1. loop guard  2. lease (RECEIVED→ANALYZING)  3. load policy (fail closed)
        │  4. describe rules → evaluate → revoke by SecurityGroupRuleId → describe again (verify)
        ▼
 DynamoDB aegis-incidents (PK incident_id = CloudTrail eventID)
        └─ GSI_Chronological (pk="INCIDENT", sk=detected_at#eventID, projects public fields only)
                 ▲
                 │ Query only (index ARN), Limit ≤ 20
 Lambda aegis-read-api (py3.12, 128 MB, 10 s, concurrency unreserved*) ◄── Function URL (AuthType NONE, CORS = Pages origin, GET)
                 ▲
                 │ fetch (4 s timeout) → fallback docs/incidents_snapshot.json
 GitHub Pages dashboard (docs/)  [LIVE AWS API | OFFLINE SNAPSHOT badge]
```

\* See [Concurrency quota trade-off](#concurrency-quota-trade-off).

Only these AWS services are used: VPC Security Groups, S3, CloudTrail, EventBridge, Lambda, DynamoDB, SQS, CloudWatch Logs, AWS Budgets, and IAM. The stack creates **no** EC2 instances, NAT Gateways, KMS customer-managed keys, or GuardDuty detectors.

## Repository layout

| Path | Purpose |
|---|---|
| `terraform/main.tf` | Providers, locals, `aegis-target-sg` (no inline rules), plus separate `aws_vpc_security_group_ingress_rule` and `aws_vpc_security_group_egress_rule` resources |
| `terraform/variables.tf` | Inputs (`budget_alert_email` and `github_pages_origin` are required) |
| `terraform/iam.tf` | Least-privilege roles for the remediator and the read API |
| `terraform/cloudtrail.tf` | Hardened log bucket and the management write-only trail |
| `terraform/eventbridge.tf` | Rule filtered on the SG ID, Lambda target with retry policy and DLQ |
| `terraform/lambda.tf` | Both functions, zip packaging (policy included), log groups, async `on_failure`, Function URL |
| `terraform/dynamodb.tf` | `aegis-incidents` table and `GSI_Chronological` |
| `terraform/sqs.tf` | `aegis-eventbridge-dlq` and `aegis-lambda-failure-dlq` |
| `terraform/budgets.tf` | $0.50 ACTUAL and $0.50 FORECASTED alerts |
| `terraform/outputs.tf` | SG ID, Function URL, table, DLQ URLs, and more |
| `policies/sg_rules.json` | Versioned declarative policy (`policy_version: "1.0.0"`) |
| `lambda/remediator/` | `remediator.py` (handler and state machine), `policy_engine.py` (pure evaluation) |
| `lambda/read_api/` | `read_api.py` (GET-only, sanitized, bounded) |
| `tests/` | `pytest` + `moto` unit tests |
| `scripts/benchmark.py` | Live integration and benchmark suite (`--mode quick` or `full`) |
| `docs/` | Static dark-mode dashboard for GitHub Pages |
| `.github/workflows/security.yml` | fmt, validate, tflint, checkov, bandit, pip-audit, and pytest on every push and PR (no cloud credentials) |

## Policy model

`policies/sg_rules.json` is the only source of policy. Terraform packages it into the remediator zip as `policies/sg_rules.json`, so the function never reads policy from the network at runtime.

- **Precedence is deny-overrides-allow.** A rule that matches any `deny_rules` entry is a violation, even when an `exceptions` entry also matches it. In that case the incident summary records the overridden exception.
- **`DENY-PUBLIC-ADMIN-PORTS`** denies TCP or UDP from `0.0.0.0/0` or `::/0` when the rule's port range *overlaps* 22 or 3389 (for example `22`, `3389`, `20-25`, or `0-65535`). Numeric protocols are normalized (`6` becomes `tcp`, `17` becomes `udp`).
- **`DENY-ALL-PROTOCOLS`** denies `ip_protocol = "-1"` from **any CIDR**, private ones included. All-traffic rules are never acceptable on the target group. Security-group-reference and prefix-list sources are out of scope for this deny.
- **Exceptions** are an audited allow-list: CIDR, protocol, and port range, plus required `justification`, `owner`, and `approved_by`, and optional `ticket` and `expires_at`. An expired exception is ignored. Exceptions annotate approved access (for example, corporate VPN SSH ends as `NO_VIOLATION` with `EXC-CORP-VPN-SSH` in the summary). They can never cancel a deny.
- **Validation is fail-closed.** The remediator rejects the policy when it is not valid JSON, when `policy_version` is not semver with major `1`, when `precedence` is not `deny-overrides-allow`, or when a deny or exception is malformed. In each case the incident becomes `REMEDIATION_FAILED`, the function raises an error so the failure is visible in the DLQ, and no rules are touched.

To change the policy, edit the JSON, bump `policy_version`, run `pytest`, then `terraform apply`. The zip hash changes, so Lambda is redeployed.

## Remediator state machine

The states are `RECEIVED → ANALYZING → VERIFIED_REMEDIATED | NO_VIOLATION | REMEDIATION_FAILED`.

1. **Scope and loop guard.** The handler reads `userIdentity.sessionContext.sessionIssuer.arn` and falls back to `userIdentity.arn`, converting an `sts::…:assumed-role/<name>/…` ARN to its role. If the account and role name match `REMEDIATOR_ROLE_ARN`, it returns `SKIPPED_SELF` without writing anything. A missing or odd `userIdentity` never crashes the handler; it is treated as "not self". Events for any other SG are ignored (defense in depth on top of the EventBridge filter). An event with no `eventID` raises, so it lands in the DLQ.
2. **Incident record and lease, before the policy is loaded.** A `PutItem` with `attribute_not_exists` creates `RECEIVED`. A conditional `UpdateItem` then moves it to `ANALYZING` and sets a fresh UUID `lease_owner`, `processing_started_at`, `lease_expires_at` (now + `LEASE_SECONDS`, default 90 s, which is more than the 30 s timeout), `last_attempt_at`, and `attempt_count += 1`. A lease can be acquired only when the status is `RECEIVED`, `REMEDIATION_FAILED` (a retry), or `ANALYZING` with an **expired** lease. `VERIFIED_REMEDIATED`, `NO_VIOLATION`, and active leases return `SKIPPED_DUPLICATE`.
3. **Policy.** The handler loads and validates the packaged policy and fails closed (see above).
4. **State-based inspection.** `describe_security_group_rules` re-reads the live rules *right before* evaluation, because the event payload is never trusted for rule state. With zero violations, the incident goes to `NO_VIOLATION`.
5. **Fenced revoke.** A conditional heartbeat (`lease_owner = :me AND status = ANALYZING AND lease not expired`) runs right before `revoke_security_group_ingress(GroupId, SecurityGroupRuleIds=[…])`. `InvalidPermission.NotFound` and `InvalidSecurityGroupRuleId.NotFound` count as already revoked; on those errors the batch is retried per rule.
6. **Closed-loop verification.** The handler calls `describe_security_group_rules` again. If any offending rule is still present, it raises `RemediationVerificationError` and records `REMEDIATION_FAILED`. Otherwise the incident becomes `VERIFIED_REMEDIATED`.
7. **Fencing.** Every terminal write is conditioned on `lease_owner = :current_owner AND status = ANALYZING`. A worker whose lease expired gets `LeaseLostError` and cannot overwrite a newer worker's result.

The remediator's concurrency is currently unreserved (see [Concurrency quota trade-off](#concurrency-quota-trade-off)), so two events can be processed at the same time. Correctness does not depend on serialization: each incident is fenced by its lease, and each invocation re-reads live rules and treats already-revoked rules as success.

**Forensic schema** (base table): `incident_id`, `pk`, `sk`, `policy_version`, `detected_at`, `remediated_at`, `event_delivery_ms`, `remediation_exec_ms`, `total_latency_ms`, `actor_arn`, `source_ip`, `api_event`, `offending_rule_id`, `offending_rule_summary`, `status`, `lease_owner`, `attempt_count`, `error_details`, and also `received_at`, `processing_started_at`, `lease_expires_at`, `last_attempt_at`, `request_id` (CloudTrail `requestID`, used by the benchmark for correlation), and `cold_start`. All times are UTC ISO-8601 with millisecond precision. `offending_rule_summary` masks non-public CIDRs as `<non-public-cidr>`.

**GSI_Chronological** uses the constant partition key `pk = "INCIDENT"`. This is a deliberate low-volume prototype choice: one partition, newest-first reads with `ScanIndexForward=false`, and no need to scan. Its projection is `INCLUDE` with only the public dashboard fields.

## Read API and dashboard

`aegis-read-api` is strictly read-only:
- Any method other than `GET` returns `405` with `Allow: GET`. CORS preflight is answered by the Function URL CORS configuration itself.
- `limit` is clamped to `1..20` (default 20). A non-integer `limit` returns `400`.
- It runs `Query` on `GSI_Chronological` with `ScanIndexForward=false`, a `ProjectionExpression` of public fields, and a server-side whitelist. The IAM role may only `dynamodb:Query` the **index ARN**. It cannot read the base table, which holds `actor_arn` and `source_ip`.
- It returns only `incident_id`, `detected_at`, `remediated_at`, `total_latency_ms`, `api_event`, `offending_rule_summary`, `policy_version`, and `status`. Errors return a generic `{"error": "Internal error"}`.

Dashboard (`docs/`): plain HTML, CSS, and JS with no third-party scripts, a strict CSP (`connect-src 'self' https://*.on.aws`), and all values rendered via `textContent`. `apiUrl` in `docs/config.js` holds the deployed Function URL (`terraform output -raw read_api_url`); a public Function URL needs both `lambda:InvokeFunctionUrl` and `lambda:InvokeFunction` (the latter scoped with `invoked_via_function_url`). The badge shows **LIVE AWS API** when the API answers within 4 s and **OFFLINE SNAPSHOT** otherwise. In the offline case the page loads `docs/incidents_snapshot.json`. Both JSON files are exported by `scripts/benchmark.py` from the live stack (sanitized, public fields only).

## Cost guardrails

- `aws_budgets_budget` sets a monthly **$0.50 ACTUAL** alert **and** a **$0.50 FORECASTED** alert, sent by email.
  **These are delayed notifications, not hard spending caps.** Billing data refreshes a few times a day, so charges can exceed $0.50 before the email arrives, and AWS does not stop any resource when the budget is breached.
- CloudTrail: one trail with management events only, `WriteOnly`. The first copy of management events is free, and S3 storage is bounded by the **7-day lifecycle expiration**. Noncurrent versions expire after 1 day, and incomplete multipart uploads are aborted after 1 day. *Retention trade-off:* 7 days keeps storage near zero but limits forensic look-back. The authoritative incident record is DynamoDB.
- All `aws_cloudwatch_log_group` resources use `retention_in_days = 7`. They are created by Terraform so Lambda never creates a log group with unlimited retention.
- DynamoDB on-demand billing, SQS with SSE-SQS, and Lambda on arm64 are all well within free-tier volumes at prototype load.
- There are no KMS CMKs, no NAT, no VPC endpoints, no EC2, and no GuardDuty. Checkov findings that only a CMK, VPC, X-Ray, or replication could satisfy are skipped **inline with a justification** next to the resource.

## Deploy (staged)

Credentials come **only** from the pre-configured environment (`AWS_PROFILE`, or `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`/`AWS_SESSION_TOKEN`). Never write them into files, tfvars, shell history, logs, or Git.

1. **Stage 1–2 (local).** See [Local verification and CI](#local-verification-and-ci).
2. **Stage 3 (plan review).**
   ```bash
   cd terraform
   cp terraform.tfvars.example terraform.tfvars   # edit email + Pages origin; *.tfvars is git-ignored
   terraform init
   terraform plan -out=aegis.tfplan
   terraform show -no-color aegis.tfplan > plan.txt   # review every resource and IAM statement
   ```
   Stop here for explicit approval before `terraform apply aegis.tfplan`.
   Reserved concurrency is off by default. See [Concurrency quota trade-off](#concurrency-quota-trade-off).
3. **Stage 4 (quick validation, after approval).** Run `python scripts/benchmark.py --mode quick --confirm`. This runs 5 functional tests and checks the infrastructure: DLQ retention, async retries and destination, the remediator's concurrency setting, the EventBridge DLQ, and the SG rule count.
4. **Stage 5 (separate approval).** Run `python scripts/benchmark.py --mode full --confirm`, then publish the code and `docs/` artifacts to GitHub and enable Pages from `/docs`.

## DLQ replay procedures

Both queues keep messages for 14 days. Inspect before you replay: a replayed message for an incident already in `VERIFIED_REMEDIATED` or `NO_VIOLATION` is skipped by the lease logic, so replay is idempotent.

**`aegis-eventbridge-dlq`** (EventBridge could not deliver to Lambda). The message body is the original event. SQS attributes `ERROR_CODE` and `ERROR_MESSAGE` give the reason.
```bash
Q=$(terraform -chdir=terraform output -raw eventbridge_dlq_url)
FN=$(terraform -chdir=terraform output -raw remediator_function_name)
aws sqs receive-message --queue-url "$Q" --max-number-of-messages 1 --message-attribute-names All \
  --visibility-timeout 120 > msg.json
jq -r '.Messages[0].Body' msg.json > event.json          # original EventBridge event
aws lambda invoke --function-name "$FN" --payload fileb://event.json out.json && cat out.json
aws sqs delete-message --queue-url "$Q" --receipt-handle "$(jq -r '.Messages[0].ReceiptHandle' msg.json)"
```

**`aegis-lambda-failure-dlq`** (execution, IAM, or DynamoDB failure after 2 async retries). The body is a Lambda destination record. The original event is in `.requestPayload`, and the error is in `.responsePayload` and `.requestContext.condition`.
```bash
Q=$(terraform -chdir=terraform output -raw lambda_failure_dlq_url)
aws sqs receive-message --queue-url "$Q" --max-number-of-messages 1 --visibility-timeout 120 > msg.json
jq -r '.Messages[0].Body' msg.json | jq '.requestContext, .responsePayload'   # why it failed
jq -r '.Messages[0].Body' msg.json | jq '.requestPayload' > event.json
# Fix the root cause first (policy, IAM, table). Then:
aws lambda invoke --function-name "$FN" --payload fileb://event.json out.json && cat out.json
aws sqs delete-message --queue-url "$Q" --receipt-handle "$(jq -r '.Messages[0].ReceiptHandle' msg.json)"
```
A replay of an incident in `REMEDIATION_FAILED` reclaims its lease and increments `attempt_count`. Because the remediator re-reads live SG state, replaying an old event remediates whatever is violating *now* and never re-applies the old event's rule.

## Benchmark methodology

`scripts/benchmark.py` keeps **event generation** (the `EventGenerator` class makes real `AuthorizeSecurityGroupIngress` calls on `aegis-target-sg` only) separate from **measurement** (the `Measurer` class polls DynamoDB, EC2, and SQS). For each run it records each stage on its own:

| Stage | Source |
|---|---|
| API call → CloudTrail event (`detected_at`) | client clock vs CloudTrail `eventTime` (1 s granularity) |
| EventBridge → Lambda start (`event_delivery_ms`) | Lambda |
| Lambda execution (`remediation_exec_ms`) | Lambda monotonic clock |
| CloudTrail event → DynamoDB terminal state (`total_latency_ms`) | Lambda |
| API call → terminal state observed in DynamoDB | client poll |
| API call → rule verified gone via `describe_security_group_rules` | client poll (0.5 s) |

Runs are correlated by CloudTrail `requestID`, which equals the EC2 API response's `RequestId`.

- `--mode quick` runs 5 functional tests (3 violations and 2 allowed changes) plus infrastructure checks.
- `--mode full` runs 100 sequential benchmark runs (n=100, IPv4 SSH open/close), 15 policy edge cases, and 10 duplicate-event tests (the same synthetic event is invoked twice; the second must be `SKIPPED_DUPLICATE` with `attempt_count == 1`, and the synthetic records are deleted afterward). It also runs 10 **separately labeled controlled failure-injection** tests:
  - 5 Lambda execution failures: async payloads without `eventID`. After 2 retries each one must arrive in `aegis-lambda-failure-dlq`.
  - 5 EventBridge delivery failures: the `AllowEventBridgeInvoke` permission is removed temporarily, then *policy-compliant* rules (tcp/8443+ from TEST-NET-1) are added. Each event must arrive in `aegis-eventbridge-dlq`. The permission is restored in `finally`. If the script is killed in that window, run `terraform apply` to restore it.
- The report records the sample size, AWS region, test conditions, UTC timestamps, cold and warm invocations, throttles (CloudWatch `AWS/Lambda Throttles`), retries, min/p50/p95/max per stage, and success, failure, and missed rates. It is exported to `docs/benchmark_results.json`. The sanitized newest 20 incidents go to `docs/incidents_snapshot.json`.
- **No SLA is claimed.** Results describe one account, one region, and one time window. Sequential runs mean no load testing. CloudTrail-to-EventBridge delivery is best-effort and typically takes seconds to minutes, so outliers are expected.
- The script refuses to run without `--confirm`.

## Threat model

Assets: the target SG's ingress posture, the integrity of the incident record, remediator privileges, and the cost envelope.

| # | Attack scenario | Impact | Preventive | Detective | Recovery | Residual risk |
|---|---|---|---|---|---|---|
| T1 | Operator or compromised principal opens 22/3389 or all-traffic to the internet on `aegis-target-sg` | Exposure of admin ports | IAM hygiene outside Aegis | CloudTrail → EventBridge on exact SG ID | Rule revoked by ID, verified, `VERIFIED_REMEDIATED` | Exposure window = CloudTrail delivery + execution (seconds–minutes); a very fast attacker may connect in that window |
| T2 | Remediator triggers on its own revoke (loop) | Wasted invocations, cost | Event pattern only matches Authorize/Modify, not Revoke | `SKIPPED_SELF` log line | n/a | An attacker who can assume the remediator role is also skipped (role is Lambda-only trust, `aws:SourceAccount` condition) |
| T3 | Duplicate or out-of-order event delivery, concurrent retries | Double revoke, overwritten result | `eventID` key, conditional lease, fencing token on every terminal write, live re-read before each revoke | `attempt_count`, `SKIPPED_DUPLICATE` logs | Expired leases reclaimable | Clock skew between Lambda instances affects lease expiry only by milliseconds |
| T4 | Policy file deleted, corrupted, or downgraded | Silent allow | Policy packaged in the zip (no runtime fetch); schema and version validated | `REMEDIATION_FAILED` + DLQ message | Fix policy, redeploy, replay DLQ | An attacker with `lambda:UpdateFunctionCode` can replace both code and policy; that permission must stay restricted |
| T5 | Remediator role abused for wider damage | Changes to other SGs or data | Revoke limited to the target SG ARN; DynamoDB limited to one table; no wildcard write actions | CloudTrail | Rotate/disable role | `DescribeSecurityGroupRules` needs `*` (AWS limitation; read-only, region-scoped) |
| T6 | Data leak via public dashboard/API | Exposes actor ARNs, IPs, internal errors | GSI projects public fields only; read role may only Query the index; handler whitelist; summary masks private CIDRs | Tests assert sensitive fields absent | n/a | Incident IDs, timings, and public-CIDR summaries are public by design |
| T7 | Function URL abuse (flooding) | Cost, throttling of dashboard | Account concurrency quota (10), Limit ≤ 20, 10 s timeout, GET only, budget alerts | Budgets (delayed), CloudWatch Logs | Delete the Function URL (`terraform apply` with it removed) | See next section; CORS is not access control |
| T8 | EventBridge or Lambda outage or misconfiguration | Violation not remediated | Retry policies; two DLQs | DLQ depth; `REMEDIATION_FAILED` | DLQ replay runbook | No alarm on DLQ depth (CloudWatch alarms/SNS not in permitted services); check manually |
| T9 | CloudTrail disabled/stopped by attacker | Blind spot | Trail is managed by Terraform | `StopLogging` is itself a CloudTrail event (not auto-remediated) | Re-apply Terraform | Aegis does not self-protect its trail |
| T10 | Log tampering in S3 | Forensic loss | Block Public Access, BucketOwnerEnforced, TLS-only policy, versioning, log-file validation (digests) | `aws cloudtrail validate-logs` | Versioned objects (1 day) | 7-day expiry limits look-back; no Object Lock |
| T11 | Change via a path the pattern misses (e.g. a new API, or `RevokeSecurityGroupEgress` + egress abuse, or SG replaced) | Unremediated exposure | Pattern covers Authorize/Modify ingress | Next matching event triggers a full re-read of all rules | Manual review | Egress rules and other SGs are out of scope |
| T12 | Cost runaway | Bill above $0.50 | Account concurrency quota, 7-day retention, no costly services | ACTUAL + FORECASTED budget alerts | `terraform destroy` | Budgets are not caps; notifications can lag by hours |

## Public Function URL: abuse and cost exposure

The read API is **unauthenticated** (`AuthType = NONE`) on purpose, so a static site can call it. CORS restricts which *browsers* may read responses, but it does **not** stop `curl` or bots from calling the URL directly. Exposure is bounded as follows:
- **Concurrency.** Reserved concurrency is currently off, so a flood can use the whole account quota of 10 concurrent executions. Excess requests are throttled (HTTP 429, no cost). A flood can also throttle the remediator, because both share that quota. Once the quota is raised, set `read_api_reserved_concurrency = 2` to cap the API on its own.
- **Per-request cost.** 128 MB, a single `Query` with `Limit ≤ 20` on a small GSI, and typically less than 100 ms. A sustained flood at the full 10-execution quota for a whole month could reach tens of millions of requests: beyond the Lambda free tier, on the order of tens of USD. The budget alerts fire in that case (with a delay).
- **Data.** Only sanitized fields are served. There is no write path, and the role cannot write.
- **Kill switch.** Remove `aws_lambda_function_url.read_api` (or `terraform destroy`). The dashboard degrades to **OFFLINE SNAPSHOT** automatically.

## Concurrency quota trade-off

The spec reserves 1 execution for the remediator and 2 for the read API. This account's Lambda concurrency quota is **10**, and AWS requires at least 10 executions to stay unreserved, so any reservation makes `terraform apply` fail with `InvalidParameterValueException`. Both reservations are therefore variables that default to `-1` (unreserved):

| | Reserved (spec) | Unreserved (current) |
|---|---|---|
| Remediator | Serialized (1 at a time) | Parallel invocations possible; still safe through lease fencing and the live re-read |
| Read API flood | Capped at 2 executions | Can use all 10 and throttle the remediator in the same account |
| Worst-case cost | Single-digit USD per month | About 5x higher; budget alerts are still delayed |

To restore the spec, request a quota increase (Service Quotas → AWS Lambda → *Concurrent executions*, code `L-B99A9384`, for example to 1000; it's free). Then set `remediator_reserved_concurrency = 1` and `read_api_reserved_concurrency = 2` and run `terraform apply`.

## Teardown and post-teardown verification

```bash
cd terraform
terraform destroy            # S3 bucket uses force_destroy; SG uses revoke_rules_on_delete
```
Then confirm that nothing billable remains (expected output is empty or "not found"):
```bash
R=eu-north-1   # your region
aws cloudtrail describe-trails --region $R --query "trailList[?starts_with(Name,'aegis')].Name"
aws s3api list-buckets --query "Buckets[?starts_with(Name,'aegis-cloudtrail')].Name"
aws lambda list-functions --region $R --query "Functions[?starts_with(FunctionName,'aegis')].FunctionName"
aws dynamodb list-tables --region $R --query "TableNames[?starts_with(@,'aegis')]"
aws sqs list-queues --region $R --queue-name-prefix aegis
aws events list-rules --region $R --name-prefix aegis --query "Rules[].Name"
aws ec2 describe-security-groups --region $R --filters Name=group-name,Values=aegis-target-sg --query "SecurityGroups[].GroupId"
aws logs describe-log-groups --region $R --log-group-name-prefix /aws/lambda/aegis --query "logGroups[].logGroupName"
aws iam list-roles --query "Roles[?starts_with(RoleName,'aegis')].RoleName"
aws budgets describe-budgets --account-id "$(aws sts get-caller-identity --query Account --output text)" \
  --query "Budgets[?starts_with(BudgetName,'aegis')].BudgetName"
```
Lambda can recreate `/aws/lambda/aegis-*` log groups if a function runs during destroy. Delete any that remain with `aws logs delete-log-group`. Delete local state (`terraform.tfstate*`) only after verification.

## Prototype limitations

- One account, one region, one Security Group, ingress only. Egress, other SGs, NACLs, and prefix-list or SG-reference sources are not evaluated (except that all-protocol rules are denied for any CIDR).
- Public means exactly `0.0.0.0/0` or `::/0`. Very broad CIDRs such as `0.0.0.0/1` are not treated as public.
- Detection depends on CloudTrail → EventBridge delivery, which is best-effort with no latency guarantee. A missed event is caught only by the next matching change, because nothing reconciles periodically.
- There are no CloudWatch alarms or SNS (not permitted services). You have to check DLQ depth and `REMEDIATION_FAILED` records yourself.
- The constant GSI partition key suits low volume only. PITR is disabled, and incident history can be lost if the table is deleted.
- SSE uses AWS-owned or S3-managed keys (no CMKs). Logs are kept for only 7 days.
- Budgets are delayed alerts, not caps.
- Benchmark numbers describe a single sequential run set and are not an SLA.

## Local verification and CI

```bash
python3.12 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt checkov
(cd terraform && terraform fmt -check -recursive && terraform init -backend=false && terraform validate \
   && tflint --init && tflint)
checkov -d terraform/ --framework terraform --quiet --compact
bandit -r lambda/
pip-audit -r requirements-dev.txt
pytest
```
`.github/workflows/security.yml` runs the same checks on every push and pull request. It uses `permissions: contents: read` and never uses cloud credentials.
