"use strict";

(function () {
  const cfg = window.AEGIS_CONFIG || {};
  const KNOWN = new Set(["VERIFIED_REMEDIATED", "NO_VIOLATION", "REMEDIATION_FAILED"]);
  const $ = (id) => document.getElementById(id);

  function setBadge(live) {
    const badge = $("source-badge");
    badge.className = "badge " + (live ? "live" : "offline");
    badge.textContent = live ? "LIVE AWS API" : "OFFLINE SNAPSHOT";
  }

  async function fetchJson(url, timeoutMs) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const resp = await fetch(url, { signal: ctrl.signal, cache: "no-store", credentials: "omit" });
      if (!resp.ok) throw new Error("HTTP " + resp.status);
      return await resp.json();
    } finally {
      clearTimeout(timer);
    }
  }

  function fmtMs(v) {
    if (typeof v !== "number") return "—";
    return v >= 1000 ? (v / 1000).toFixed(2) + " s" : v + " ms";
  }

  function cell(text, cls) {
    const td = document.createElement("td");
    if (cls) td.className = cls;
    td.textContent = text == null || text === "" ? "—" : String(text);
    return td;
  }

  function renderIncidents(data, live) {
    const body = $("incidents");
    body.replaceChildren();
    const items = Array.isArray(data && data.incidents) ? data.incidents.slice(0, 20) : [];
    if (!items.length) {
      const tr = document.createElement("tr");
      tr.appendChild(cell("No incidents recorded yet."));
      tr.firstChild.colSpan = 8;
      body.appendChild(tr);
    }
    for (const inc of items) {
      const tr = document.createElement("tr");
      const statusTd = document.createElement("td");
      const pill = document.createElement("span");
      const status = String(inc.status || "UNKNOWN");
      pill.className = "status " + (KNOWN.has(status) ? status : "other");
      pill.textContent = status;
      statusTd.appendChild(pill);
      tr.appendChild(statusTd);
      tr.appendChild(cell(inc.detected_at, "mono"));
      tr.appendChild(cell(inc.remediated_at, "mono"));
      tr.appendChild(cell(fmtMs(inc.total_latency_ms)));
      tr.appendChild(cell(inc.api_event));
      tr.appendChild(cell(inc.offending_rule_summary, "mono"));
      tr.appendChild(cell(inc.policy_version));
      tr.appendChild(cell(inc.incident_id, "mono"));
      body.appendChild(tr);
    }
    let note = live ? "Live from the read API (newest first, max 20)." : "Offline snapshot.";
    if (data && data.generated_at) note += " Generated " + data.generated_at + ".";
    if (data && data.synthetic) note += " Synthetic examples — not real incidents.";
    $("i-note").textContent = note;
  }

  function renderBenchmark(b) {
    const total = (b && b.latency_ms && b.latency_ms.total) || {};
    const rates = (b && b.rates) || {};
    $("b-n").textContent = b && b.sample_size ? "n=" + b.sample_size : "—";
    $("b-region").textContent = (b && b.region) || "—";
    $("b-p50").textContent = fmtMs(total.p50);
    $("b-p95").textContent = fmtMs(total.p95);
    $("b-max").textContent = fmtMs(total.max);
    $("b-success").textContent = typeof rates.success === "number" ? (rates.success * 100).toFixed(1) + "%" : "—";
    let note = "Observed prototype measurements, not an SLA.";
    if (!b || b.status === "PENDING") note = "Benchmark pending: no live run has been published yet.";
    else if (b.generated_at) note += " Run " + b.generated_at + " (" + (b.mode || "?") + " mode).";
    $("b-note").textContent = note;
  }

  async function main() {
    fetchJson("benchmark_results.json", 4000).then(renderBenchmark).catch(() => renderBenchmark(null));

    if (cfg.apiUrl) {
      try {
        const url = cfg.apiUrl.replace(/\/+$/, "") + "/?limit=20";
        const data = await fetchJson(url, cfg.apiTimeoutMs || 4000);
        setBadge(true);
        renderIncidents(data, true);
        return;
      } catch (err) {
        console.warn("Live API unavailable, using snapshot:", err.message);
      }
    }
    setBadge(false);
    try {
      renderIncidents(await fetchJson("incidents_snapshot.json", 4000), false);
    } catch (err) {
      renderIncidents(null, false);
      $("i-note").textContent = "Snapshot unavailable.";
    }
  }

  main();
})();
