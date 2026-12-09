"use strict";

(function () {
  const cfg = window.AEGIS_CONFIG || {}, engine = window.AegisPolicy;
  const $ = id => document.getElementById(id);
  const known = new Set(["VERIFIED_REMEDIATED", "NO_VIOLATION", "REMEDIATION_FAILED"]);
  const policyUrl = "https://raw.githubusercontent.com/TheZoans/Project_Aegis/main/policies/sg_rules.json";
  let policy = null, incidents = [], filter = "All", simulationId = 0;
  function el(tag, text, cls) {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (cls) node.className = cls;
    return node;
  }
  async function fetchJson(url, timeoutMs = 4000) {
    const ctrl = new AbortController(), timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const response = await fetch(url, { method: "GET", signal: ctrl.signal, cache: "no-store", credentials: "omit" });
      if (!response.ok) throw new Error("HTTP " + response.status);
      return await response.json();
    } finally { clearTimeout(timer); }
  }
  const fmtMs = value => Number.isFinite(value) ? (Math.abs(value) >= 1000 ? (value / 1000).toFixed(2) + " s" : value.toLocaleString("en-US", { maximumFractionDigits: 1 }) + " ms") : "—";
  const statusPill = status => el("span", status, "status " + (known.has(status) ? status : "other"));

  async function loadPolicy() {
    try {
      // Local committed mirror makes /docs-root previews work offline without 404s.
      // Prefer the current source policy; never replace an invalid policy with an older one.
      let data, source;
      try { data = await fetchJson(policyUrl); source = "Repository policy"; }
      catch (error) {
        if (error instanceof SyntaxError) throw new Error("Repository policy is not valid JSON.");
        data = await fetchJson("sg_rules.json"); source = "Committed policy mirror";
      }
      policy = engine.validate(data);
      $("policy-status").textContent = source + " · v" + policy.policy_version + " · " + policy.precedence + " · Loaded at page open";
      $("rule-inputs").disabled = false;
      renderPresets();
    } catch (error) {
      policy = null;
      $("policy-status").className = "policy-status unavailable";
      $("policy-status").textContent = "Policy Unavailable — " + error.message + " Evaluation is disabled; no hardcoded rules are used. Reload to retry.";
      $("presets").append(el("p", "Scenarios require a valid policy.", "note"));
    }
  }

  function renderPresets() {
    const scenarios = [
      ["Open Public SSH", "tcp", "22", "0.0.0.0/0"],
      ["Open IPv6 RDP", "tcp", "3389", "::/0"],
      ["Overlapping Port Range", "tcp", "20-25", "0.0.0.0/0"]
    ];
    const withPrefix = cidr => cidr.includes("/") ? cidr : cidr + "/" + engine.network(cidr).bits;
    const exception = (policy.exceptions || []).find(exc => {
      const candidate = engine.fromInput(exc.protocol, exc.from_port + "-" + exc.to_port, withPrefix(exc.cidr));
      return engine.evaluate(candidate, policy).exceptionIds.includes(exc.id);
    });
    scenarios.push(exception ? ["Documented Exception Scenario", exception.protocol, exception.from_port === exception.to_port ? String(exception.from_port) : exception.from_port + "-" + exception.to_port, withPrefix(exception.cidr), exception.id] : ["Documented Exception Scenario", null, null, null, "No active, non-overridden exception"]);
    scenarios.push(["Public HTTPS", "tcp", "443", "0.0.0.0/0"]);
    scenarios.forEach(([title, proto, ports, cidr, note], index) => {
      const button = el("button", undefined, "preset");
      button.type = "button"; button.disabled = !proto; button.setAttribute("aria-pressed", "false");
      button.append(el("span", String(index + 1).padStart(2, "0"), "preset-number"));
      const copy = el("span", undefined, "preset-copy");
      copy.append(el("strong", title), el("small", proto ? proto.toUpperCase() + " / " + ports + " · " + cidr + (note ? " · " + note : "") : note));
      button.append(copy, el("span", "↗", "preset-arrow"));
      button.addEventListener("click", () => {
        document.querySelectorAll(".preset").forEach(b => b.setAttribute("aria-pressed", String(b === button)));
        $("protocol").value = proto; $("ports").value = ports; $("cidr").value = cidr;
        $("ports").disabled = proto === "-1";
        showEvaluation(engine.fromInput(proto, ports, cidr), "Browser Simulation");
      });
      $("presets").append(button);
    });
  }

  function explanation(rule, result) {
    const [low, high] = engine.ports(rule);
    if (result.decision === "DENY") {
      const matches = policy.deny_rules.filter(d => result.denyIds.includes(d.id));
      const overlap = [...new Set(matches.flatMap(d => d.ports || []).filter(p => low <= p && p <= high))];
      let text = engine.normalize(rule.IpProtocol) === "-1" ? "All-protocol traffic matches a deny statement for this source." :
        overlap.length ? (low === high ? "Port " + low + " matches prohibited port " : "Port range " + low + "–" + high + " overlaps prohibited port ") + overlap.join(", ") + " for this source." :
        "This protocol and source match a deny statement.";
      if (result.overriddenExceptions.length) text += " Deny overrides exception " + result.overriddenExceptions.join(", ") + ".";
      return text;
    }
    if (result.exceptionIds.length) return "Within the documented exception's CIDR, protocol and full port range. No deny statement matches.";
    return "No deny statement matches this rule. The backend permits unmatched ingress; no exception is required.";
  }
  function detail(label, text) {
    const box = el("div"); box.append(el("div", label, "decision-label"), el("p", text)); return box;
  }
  function showEvaluation(rule, mode) {
    if (!policy) return;
    $("input-error").textContent = "";
    const result = engine.evaluate(rule, policy), denied = result.decision === "DENY", target = $("evaluation");
    const top = el("div", undefined, "decision-top"), decision = el("div");
    decision.append(el("div", mode.toUpperCase() + " · POLICY DECISION", "decision-label"), el("div", result.decision + (denied ? " · Blocked by policy" : " · Allowed by policy"), "decision-value " + (denied ? "deny" : "allow")));
    top.append(decision, statusPill(denied ? "VERIFIED_REMEDIATED" : "NO_VIOLATION"));
    const grid = el("div", undefined, "decision-grid");
    grid.append(detail("MATCHED RULE / EXCEPTION ID", [...result.denyIds, ...result.exceptionIds].join(", ") || "None · backend default allow"), detail("WHY THIS DECISION?", explanation(rule, result)));
    if (result.exceptionIds.length) {
      const exc = policy.exceptions.find(e => e.id === result.exceptionIds[0]);
      grid.append(detail("DOCUMENTED APPROVAL", "Owner: " + exc.owner + " · Approved by: " + exc.approved_by + (exc.ticket ? " · Ticket: " + exc.ticket : "") + (exc.expires_at ? " · Expires: " + exc.expires_at : "")), detail("JUSTIFICATION", exc.justification));
    }
    target.replaceChildren(top, grid, el("p", "Simulated pipeline result only. No AWS request is made by this evaluation.", "chart-note"));
    animatePipeline(denied);
  }
  async function animatePipeline(denied) {
    const current = ++simulationId, steps = [...$("pipeline").children];
    steps.forEach(s => { s.className = ""; s.removeAttribute("aria-current"); });
    steps[3].textContent = denied ? "Lambda Revocation" : "Revocation skipped";
    steps[4].textContent = denied ? "Verified" : "NO_VIOLATION";
    $("pipeline-note").textContent = "Illustrative browser walkthrough in progress. Not a measured AWS execution.";
    for (let i = 0; i < steps.length; i++) {
      if (!window.matchMedia("(prefers-reduced-motion: reduce)").matches) await new Promise(resolve => setTimeout(resolve, 200));
      if (current !== simulationId) return;
      steps[i].className = !denied && i === 3 ? "skipped" : "complete";
      steps.forEach(s => s.removeAttribute("aria-current"));
      steps[i].setAttribute("aria-current", "step");
    }
    $("pipeline-note").textContent = denied ? "Simulated VERIFIED_REMEDIATED: acquire fenced lease → revoke the exact rule → describe again to confirm removal." : "Simulated NO_VIOLATION: policy permits this rule; revocation is skipped and access is unchanged.";
  }
  $("rule-form").addEventListener("submit", event => {
    event.preventDefault();
    try {
      const rule = engine.fromInput($("protocol").value, $("ports").value, $("cidr").value.trim());
      document.querySelectorAll(".preset").forEach(b => b.setAttribute("aria-pressed", "false"));
      showEvaluation(rule, "Local Policy Evaluation");
    } catch (error) {
      // Remove a previous decision rather than leaving a stale ALLOW beside invalid input.
      ++simulationId;
      $("input-error").textContent = error.message;
      $("evaluation").replaceChildren(el("p", "Rule not evaluated — correct the input above.", "note"));
      [...$("pipeline").children].forEach(s => { s.className = ""; s.removeAttribute("aria-current"); });
      $("pipeline-note").textContent = "Invalid input. No simulated pipeline was run.";
    }
  });
  $("protocol").addEventListener("change", () => { $("ports").disabled = $("protocol").value === "-1"; });

  function validBenchmark(b) {
    if (!b || b.status !== "MEASURED" || !Number.isInteger(b.sample_size) || b.sample_size <= 0 || typeof b.region !== "string" || !b.region.trim()) return false;
    if (!b.latency_ms || !b.latency_ms.total || !b.rates || !Number.isFinite(b.rates.success) || b.rates.success < 0 || b.rates.success > 1) return false;
    const stages = Object.values(b.latency_ms);
    const empty = s => s && s.n === 0 && ["min", "p50", "p95", "max"].every(k => s[k] === null);
    return stages.length > 1 && stages.every(s => empty(s) || (s && Number.isInteger(s.n) && s.n > 0 && ["min", "p50", "p95", "max"].every(k => Number.isFinite(s[k])) && s.min <= s.p50 && s.p50 <= s.p95 && s.p95 <= s.max)) && (empty(b.latency_ms.total) || b.latency_ms.total.min >= 0);
  }
  function renderBenchmark(b) {
    if (!validBenchmark(b)) {
      $("benchmark-badge").textContent = "BENCHMARK PENDING";
      $("b-note").textContent = "Benchmark pending: no valid measured report is available.";
      $("stage-chart").replaceChildren(el("p", "Benchmark pending", "note"));
      return;
    }
    const total = b.latency_ms.total;
    $("benchmark-badge").className = "badge live"; $("benchmark-badge").textContent = "MEASURED AWS RUNS";
    $("b-n").textContent = "n=" + b.sample_size; $("b-region").textContent = b.region;
    $("b-p50").textContent = fmtMs(total.p50); $("b-p95").textContent = fmtMs(total.p95);
    $("b-success").textContent = (b.rates.success * 100).toFixed(1) + "%";
    $("b-range").textContent = total.n ? fmtMs(total.min) + " – " + fmtMs(total.max) : "No latency samples";
    $("b-note").textContent = (b.test_conditions || "Observed prototype measurements, not an SLA.") + (b.generated_at ? " Report: " + b.generated_at + "." : "");
    const suites = b.suites && Object.values(b.suites);
    if (suites && suites.length && suites.every(s => Number.isInteger(s.n) && Number.isInteger(s.passed) && s.n >= 0 && s.passed >= 0 && s.passed <= s.n)) {
      const count = suites.reduce((n, s) => n + s.n, 0), passed = suites.reduce((n, s) => n + s.passed, 0);
      $("suite-count").textContent = passed + "/" + count + " live validation / benchmark runs passed";
    }
    const labels = { api_to_cloudtrail: "API → CloudTrail", eventbridge_to_lambda: "EventBridge → Lambda", lambda_exec: "Lambda execution", cloudtrail_to_dynamodb_terminal: "CloudTrail → terminal record", api_to_dynamodb_observed: "API → observed record", api_to_verified_rule_removal: "API → verified removal" };
    const stages = Object.entries(b.latency_ms).filter(([key]) => key !== "total"), max = Math.max(1, ...stages.map(([, stage]) => Math.abs(stage.p50 || 0)));
    for (const [key, stage] of stages) {
      const row = el("div", undefined, "stage-row" + (stage.p50 < 0 ? " negative" : ""));
      const name = labels[key] || key.replaceAll("_", " ");
      if (stage.n === 0) {
        row.append(el("span", name, "stage-name"), el("span", "No samples", "chart-note"), el("span", "—", "stage-number"));
        $("stage-chart").append(row);
        continue;
      }
      const meter = el("meter", undefined, "bar-track");
      meter.min = 0; meter.max = max; meter.value = Math.abs(stage.p50);
      meter.setAttribute("aria-label", name + ": " + stage.p50 + " milliseconds" + (stage.p50 < 0 ? " (negative clock offset)" : ""));
      row.append(el("span", name, "stage-name"), meter, el("span", stage.p50.toLocaleString("en-US", { maximumFractionDigits: 1 }) + " ms", "stage-number"));
      $("stage-chart").append(row);
    }
    $("stage-chart").append(el("p", "Independent measurement windows, not additive stages. Total outcome latency uses verified removal when present, otherwise incident-record observation (including allowed cases). Negative API → CloudTrail values reflect clock skew and 1-second event timestamp precision; amber bars show their absolute magnitude.", "chart-note"));
  }

  const architecture = [
    ["aegis-target-sg", "01 / CHANGE SURFACE", "The single monitored Security Group. Aegis evaluates CIDR-based ingress, including changed rules.", "Egress and other groups are out of scope. Exact rule IDs prevent unrelated rules from being revoked."],
    ["CloudTrail", "02 / AUDIT SIGNAL", "Captures management write events for ingress changes and keeps an audit trail in S3.", "Delivery is best-effort, not a latency guarantee. There is no periodic reconciliation for a missed event."],
    ["EventBridge", "03 / ROUTING", "Filters successful ingress changes to the exact target group and invokes the remediator.", "Delivery retries are bounded; exhausted deliveries go to the EventBridge SQS DLQ."],
    ["Remediator Lambda", "04 / ENFORCEMENT", "Loads policy, evaluates current rules, revokes violations by SecurityGroupRuleId and describes them again to verify removal.", "Invalid policy fails closed without touching rules. Execution failures retry, then reach the Lambda failure DLQ."],
    ["DynamoDB + Lease Lock", "05 / FENCED OWNERSHIP", "An incident record and conditional lease fence concurrent workers. Terminal states record the verified outcome.", "Expired leases can be taken over; stale owners cannot overwrite a new owner's state."],
    ["SQS DLQs", "06 / FAILURE RECOVERY", "Separate queues retain exhausted EventBridge deliveries and Lambda execution failures for inspection and replay.", "Failures require operator attention. Replay is deliberate and idempotent; this prototype has no CloudWatch alarms."],
    ["Read-Only Function URL", "07 / VISIBILITY", "The read API queries a bounded chronological index and returns only sanitized public incident fields.", "GET-only, with a timeout and origin-restricted CORS. If unavailable, this page uses the committed offline snapshot."]
  ];
  architecture.forEach(([name, stage, role, failure], i) => {
    const button = el("button", undefined, "arch-node");
    button.type = "button"; button.setAttribute("aria-pressed", "false"); button.setAttribute("aria-controls", "architecture-detail");
    button.append(el("span", stage), el("strong", name));
    button.addEventListener("click", () => {
      document.querySelectorAll(".arch-node").forEach(n => n.setAttribute("aria-pressed", String(n === button)));
      $("architecture-detail").replaceChildren(el("h3", name), el("p", role), el("p", "Failure handling & scope: " + failure));
    });
    $("architecture-nodes").append(button);
    if (i === 0) button.click();
  });

  function timestamp(value) {
    const td = el("td", undefined, "timestamp"), date = new Date(typeof value === "string" ? value : NaN);
    if (!Number.isFinite(date.getTime())) { td.textContent = "—"; return td; }
    const time = el("time", date.toISOString().replace("T", " ").slice(0, 19) + "Z");
    time.dateTime = date.toISOString();
    const seconds = Math.round((date.getTime() - Date.now()) / 1000), abs = Math.abs(seconds);
    const [divisor, unit] = abs >= 86400 ? [86400, "day"] : abs >= 3600 ? [3600, "hour"] : abs >= 60 ? [60, "minute"] : [1, "second"];
    td.append(time, el("small", new Intl.RelativeTimeFormat("en", { numeric: "auto" }).format(Math.round(seconds / divisor), unit)));
    return td;
  }
  function cell(value, cls) { return el("td", value == null || value === "" ? "—" : String(value), cls); }
  function renderIncidents() {
    const body = $("incidents"), selected = incidents.filter(i => filter === "All" || i.status === filter);
    body.replaceChildren();
    if (!selected.length) {
      const row = el("tr"), td = cell(incidents.length ? "No incidents match this filter." : "No incidents recorded yet.");
      td.colSpan = 8; row.append(td); body.append(row);
    }
    for (const inc of selected) {
      const row = el("tr"), status = cell(""); status.replaceChildren(statusPill(String(inc.status || "UNKNOWN")));
      // Only this public-field allowlist is ever rendered. Use textContent, never HTML.
      row.append(status, timestamp(inc.detected_at), timestamp(inc.remediated_at), cell(fmtMs(inc.total_latency_ms)), cell(inc.api_event), cell(inc.offending_rule_summary, "mono"), cell(inc.policy_version), cell(inc.incident_id, "mono"));
      body.append(row);
    }
  }
  function validateFeed(data) {
    if (!data || !Array.isArray(data.incidents) || !data.incidents.every(i => i && typeof i === "object" && !Array.isArray(i))) throw new Error("Invalid incident response.");
    return data;
  }
  async function refreshFeed() {
    const button = $("refresh-feed"); if (button.disabled) return;
    button.disabled = true; button.textContent = "Refreshing…";
    $("source-badge").className = "badge loading"; $("source-badge").textContent = "CONNECTING…";
    $("incidents").setAttribute("aria-busy", "true");
    let data = null, live = false;
    try {
      if (cfg.apiUrl) {
        try { data = validateFeed(await fetchJson(cfg.apiUrl.replace(/\/+$/, "") + "/?limit=20", cfg.apiTimeoutMs || 4000)); live = true; }
        catch { /* Expected transport/CORS/timeout errors are reflected in the source badge. */ }
      }
      if (!data) data = validateFeed(await fetchJson("incidents_snapshot.json"));
      incidents = data.incidents.slice(0, 20);
      $("source-badge").className = "badge " + (live ? "live" : "offline");
      $("source-badge").textContent = live ? "LIVE AWS API" : "OFFLINE SNAPSHOT";
      $("i-note").textContent = (live ? "Live read API · newest first · max 20." : "Live API unavailable · committed offline snapshot.") +
        (data.generated_at ? " Data generated " + String(data.generated_at) + "." : "") + (data.synthetic ? " Synthetic examples — not real incidents." : "");
    } catch {
      incidents = [];
      $("source-badge").className = "badge offline"; $("source-badge").textContent = "DATA UNAVAILABLE";
      $("i-note").textContent = "Live API and snapshot unavailable. Try Refresh Live Feed again.";
    } finally {
      renderIncidents();
      if (!data) $("incidents").firstChild.firstChild.textContent = "Incident data unavailable.";
      $("last-updated").textContent = (data ? "Last updated: " : "Last attempted: ") + new Date().toISOString().slice(11, 19) + " UTC";
      $("incidents").removeAttribute("aria-busy"); button.disabled = false; button.textContent = "↻ Refresh Live Feed";
    }
  }
  document.querySelectorAll("[data-filter]").forEach(button => button.addEventListener("click", () => {
    filter = button.dataset.filter;
    document.querySelectorAll("[data-filter]").forEach(b => b.setAttribute("aria-pressed", String(b === button)));
    renderIncidents();
  }));
  $("refresh-feed").addEventListener("click", refreshFeed);
  loadPolicy();
  fetchJson("benchmark_results.json").then(renderBenchmark).catch(() => renderBenchmark(null));
  refreshFeed();
})();
