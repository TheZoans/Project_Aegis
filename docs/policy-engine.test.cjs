"use strict";
// Run from any directory: node docs/policy-engine.test.cjs
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const engine = require("./policy-engine.js");
const policy = JSON.parse(fs.readFileSync(path.join(__dirname, "sg_rules.json")));
const clone = () => structuredClone(policy);
const input = (proto, ports, cidr) => engine.fromInput(proto, ports, cidr);
const decide = (proto, ports, cidr, p = policy, today) => engine.evaluate(input(proto, ports, cidr), p, today);

test("committed mirror is byte-for-byte identical to the backend policy", () => {
  assert.equal(fs.readFileSync(path.join(__dirname, "sg_rules.json"), "utf8"), fs.readFileSync(path.join(__dirname, "../policies/sg_rules.json"), "utf8"));
});
test("presets: IPv4 SSH, IPv6 RDP, overlapping range, loaded exception, HTTPS", () => {
  assert.equal(decide("tcp", "22", "0.0.0.0/0").decision, "DENY");
  assert.equal(decide("tcp", "3389", "::/0").decision, "DENY");
  assert.equal(decide("tcp", "20-25", "0.0.0.0/0").decision, "DENY");
  const e = policy.exceptions[0];
  assert.deepEqual(decide(e.protocol, String(e.from_port), e.cidr).exceptionIds, [e.id]);
  assert.equal(decide("tcp", "443", "0.0.0.0/0").decision, "ALLOW");
});
test("CIDR equality for deny, subnet containment for exceptions, both IP families", () => {
  assert.equal(decide("udp", "22", "0.0.0.0/0").decision, "DENY");
  assert.equal(decide("tcp", "22", "0.0.0.0/1").decision, "ALLOW");
  assert.equal(decide("tcp", "22", "0:0:0:0:0:0:0:0/0").decision, "DENY");
  assert.equal(decide("-1", "", "10.0.0.0/8").decision, "DENY");
  assert.equal(decide("tcp", "22", "203.0.113.42/32").exceptionIds[0], policy.exceptions[0].id);
  assert.equal(decide("tcp", "20-25", policy.exceptions[0].cidr).exceptionIds.length, 0);
  const p = clone(); p.exceptions[0].cidr = "2001:db8::/32";
  assert.equal(decide("tcp", "22", "2001:db8::abcd/128", p).exceptionIds[0], p.exceptions[0].id);
  assert.equal(decide("tcp", "22", "2001:db9::/32", p).exceptionIds.length, 0);
});
test("deny overrides matching exception; expiry inclusive on the expiry date", () => {
  const p = clone(); const e = p.exceptions[0]; e.cidr = "0.0.0.0/0";
  const result = decide("tcp", "22", "0.0.0.0/0", p);
  assert.equal(result.decision, "DENY"); assert.deepEqual(result.overriddenExceptions, [e.id]);
  e.cidr = "203.0.113.0/24"; e.expires_at = "2026-01-01";
  assert.equal(decide("tcp", "22", e.cidr, p, "2026-01-01").exceptionIds.length, 1);
  assert.equal(decide("tcp", "22", e.cidr, p, "2026-01-02").exceptionIds.length, 0);
});
test("reject malformed policies without hardcoded fallback", () => {
  for (const mutate of [
    p => { p.policy_version = "2.0.0"; }, p => { p.precedence = "allow-overrides-deny"; },
    p => { p.deny_rules = []; }, p => { p.deny_rules[0].ports = [true]; },
    p => { p.deny_rules[0].source_cidrs = ["1.2.3.4/24"]; },
    p => { p.exceptions[0].owner = ""; }, p => { p.exceptions[0].expires_at = "2026-02-30"; },
    p => { p.exceptions[0].id = p.deny_rules[0].id; }
  ]) { const p = clone(); mutate(p); assert.throws(() => engine.validate(p)); }
});
test("reject invalid custom input; All ignores irrelevant ports", () => {
  for (const [proto, ports, cidr] of [["tcp", "65536", "::/0"], ["tcp", "25-20", "::/0"], ["tcp", "22", "999.1.1.1/0"], ["tcp", "22", ":::1/0"], ["tcp", "22", "::/129"], ["tcp", "22", "1.2.3.4"], ["udp", "-1", "::/0"]]) {
    assert.throws(() => input(proto, ports, cidr));
  }
  assert.equal(decide("-1", "ignored", "::/0").decision, "DENY");
});
test("differential parity with real Python backend across protocol/range/CIDR boundaries", () => {
  const cases = [];
  const policies = [policy];
  const overridden = clone(); overridden.exceptions[0].cidr = "0.0.0.0/0"; policies.push(overridden);
  const ipv6 = clone(); ipv6.exceptions[0].cidr = "2001:db8::/32"; policies.push(ipv6);
  for (const p of policies) for (const proto of ["tcp", "udp", "-1", "6", "17", "all", "icmp"]) {
    for (const [low, high] of [[0, 65535], [20, 21], [20, 22], [22, 22], [23, 25], [443, 443], [3388, 3389], [3390, 65535], [-1, -1], [null, null]]) {
      for (const cidr of ["0.0.0.0/0", "0.0.0.0/1", "::/0", "0:0:0:0:0:0:0:0/0", "10.0.0.1/8", "203.0.113.1/32", "2001:db8::1/128", "::ffff:192.0.2.1/128"]) {
        const r = { IpProtocol: proto, FromPort: low, ToPort: high, [cidr.includes(":") ? "CidrIpv6" : "CidrIpv4"]: cidr };
        cases.push({ policy: p, rule: r });
      }
    }
  }
  const python = spawnSync("python3", ["-c", [
    "import sys,json", "sys.path.insert(0,'lambda/remediator')", "from policy_engine import evaluate_rules", "from datetime import date",
    "out=[]", "for c in json.load(sys.stdin):",
    " v,e=evaluate_rules([c['rule']],c['policy'],date(2026,12,8))",
    " out.append({'decision':'DENY' if v else 'ALLOW','denyIds':v[0]['deny_ids'] if v else [],'exceptionIds':[e[0]['exception_id']] if e else [],'overriddenExceptions':v[0]['overridden_exceptions'] if v else []})",
    "print(json.dumps(out))"
  ].join("\n")], { cwd: path.join(__dirname, ".."), input: JSON.stringify(cases), encoding: "utf8", maxBuffer: 8 * 1024 * 1024 });
  assert.equal(python.status, 0, python.stderr);
  const expected = JSON.parse(python.stdout);
  cases.forEach((c, i) => assert.deepEqual(engine.evaluate(c.rule, c.policy, "2026-12-08"), expected[i], JSON.stringify(c.rule)));
  console.log("Python parity checked for " + cases.length + " policy/rule combinations.");
});
