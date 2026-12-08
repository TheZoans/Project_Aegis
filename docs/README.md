# Aegis dashboard

Static GitHub Pages frontend (Settings → Pages → Deploy from branch → `/docs`).
No build step or frontend dependencies. For a local preview run
`python3 -m http.server 8000 --directory docs` from the repository root.
The existing `config.js` Function URL is GET-only. CORS permits the configured
Pages origin; local previews can legitimately show the offline snapshot.

## Policy integrity

The browser loads the real `policies/sg_rules.json` from GitHub at page open.
If that request is unavailable, it loads the byte-identical `docs/sg_rules.json`
mirror. An invalid response never silently falls back to another policy.
If neither file can be loaded and validated, evaluation is disabled with
**Policy Unavailable**. The displayed policy version and source identify the
loaded policy; this is not a live view of the deployed Lambda's policy.

After changing the backend policy, sync its mirror:
`cp policies/sg_rules.json docs/sg_rules.json`.
Run `node --test docs/policy-engine.test.cjs` to check mirror integrity,
validation, boundary cases and differential parity with the actual Python
evaluator (Python standard library only; no AWS credentials required).
These tests remain under `docs/` to keep this change frontend-only.

## Evidence and modes

- **Browser Simulation**: presets animate an illustrative response; no AWS writes.
- **Local Policy Evaluation**: custom rules use deny precedence, exact deny CIDR
  equality, exception subnet containment, inclusive port overlap and UTC expiry.
- **Live AWS API / Offline Snapshot**: actual sanitized feed, never simulated records.
- Benchmark data comes only from `benchmark_results.json`; invalid/missing
  evidence shows **Benchmark pending**. Stage windows overlap and must not be
  summed. Negative API-to-CloudTrail times are clock/precision artifacts and
  are labeled explicitly rather than silently clamped.
- The unit-test count refers to the repository's Python suite; the live run
  count is derived from benchmark suite totals, including separately controlled
  failure-injection checks. Benchmark success rate refers only to its benchmark
  suite, not to all historical Lambda invocations.

The dashboard has no analytics, external libraries, or write API calls.
