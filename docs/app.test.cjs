"use strict";
// Dependency-free controller regression tests; real browser checks complement these.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");
const engine = require("./policy-engine.js");
const read = name => fs.readFileSync(path.join(__dirname, name), "utf8");
const policy = () => JSON.parse(read("sg_rules.json"));
const benchmark = () => JSON.parse(read("benchmark_results.json"));
class Element {
  constructor(tag) { this.tagName = tag; this.children = []; this.attrs = {}; this.listeners = {}; this.disabled = false; this._text = ""; }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() { return this._text + this.children.map(n => n.textContent).join(" "); }
  get firstChild() { return this.children[0]; }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = nodes; this._text = ""; }
  setAttribute(key, value) { this.attrs[key] = value; }
  removeAttribute(key) { delete this.attrs[key]; }
  addEventListener(key, listener) { this.listeners[key] = listener; }
  click() { this.listeners.click?.(); }
}
async function boot({ raw = policy(), mirror = policy(), report = benchmark() } = {}) {
  const ids = new Map(), requests = [];
  const document = { getElementById(id) {
    if (!ids.has(id)) ids.set(id, new Element("div"));
    return ids.get(id);
  }, createElement: tag => new Element(tag), querySelectorAll: () => [] };
  document.getElementById("rule-inputs").disabled = true;
  document.getElementById("pipeline").append(...Array.from({ length: 5 }, () => new Element("li")));
  const context = {
    document, AbortController, setTimeout, clearTimeout, Intl, console, SyntaxError,
    window: { AegisPolicy: engine, AEGIS_CONFIG: {}, matchMedia: () => ({ matches: true }) },
    fetch: async url => {
      requests.push(url);
      let data = url.startsWith("https:") ? raw : url === "sg_rules.json" ? mirror : url === "benchmark_results.json" ? report : { incidents: [] };
      if (data === "unavailable") throw new TypeError("offline");
      return { ok: true, json: async () => typeof data === "string" ? JSON.parse(data) : data };
    }
  };
  vm.runInNewContext(read("app.js"), context);
  for (let i = 0; i < 4; i++) await new Promise(setImmediate);
  return { get: id => ids.get(id), requests };
}
test("malformed repository JSON disables evaluation without reading the mirror", async () => {
  const app = await boot({ raw: "{ malformed" });
  assert.match(app.get("policy-status").textContent, /Policy Unavailable/);
  assert.equal(app.get("rule-inputs").disabled, true);
  assert.ok(!app.requests.includes("sg_rules.json"));
});
test("transport failure uses committed mirror, but failure of both sources disables", async () => {
  const app = await boot({ raw: "unavailable" });
  assert.match(app.get("policy-status").textContent, /Committed policy mirror/);
  assert.equal(app.get("presets").children.length, 5);
  const missing = await boot({ raw: "unavailable", mirror: "unavailable" });
  assert.match(missing.get("policy-status").textContent, /Policy Unavailable/);
});
test("single-host IPv4 and IPv6 exceptions remain usable presets", async () => {
  for (const cidr of ["203.0.113.4", "2001:db8::4"]) {
    const raw = policy(); raw.exceptions[0].cidr = cidr;
    const app = await boot({ raw });
    assert.equal(app.get("presets").children.length, 5);
    assert.equal(app.get("rule-inputs").disabled, false);
    app.get("presets").children[3].click();
    assert.match(app.get("evaluation").textContent, /ALLOW/);
    assert.match(app.get("evaluation").textContent, new RegExp(raw.exceptions[0].id));
  }
});
test("measured failures with empty stages stay visible; malformed evidence is pending", async () => {
  const report = benchmark(); report.rates.success = 0;
  report.latency_ms.api_to_verified_rule_removal = { n: 0, min: null, p50: null, p95: null, max: null };
  const app = await boot({ report });
  assert.equal(app.get("b-success").textContent, "0.0%");
  assert.equal(app.get("benchmark-badge").textContent, "MEASURED AWS RUNS");
  assert.match(app.get("stage-chart").textContent, /No samples/);
  assert.match(app.get("stage-chart").textContent, /otherwise incident-record observation/);
  const invalid = benchmark(); invalid.latency_ms.lambda_exec.p50 = "made up";
  const bad = await boot({ report: invalid });
  assert.match(bad.get("b-note").textContent, /Benchmark pending/);
});
