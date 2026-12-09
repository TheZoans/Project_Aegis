"use strict";

// Pure local counterpart of lambda/remediator/policy_engine.py. No network or AWS writes.
(function (root) {
  const requireValue = (condition, message) => { if (!condition) throw new Error(message); };
  const isPort = value => Number.isInteger(value) && value >= 0 && value <= 65535;
  const normalize = value => ({ "6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6", all: "-1" }[String(value).toLowerCase()] || String(value).toLowerCase());

  function network(cidr, strict = false) {
    requireValue(typeof cidr === "string" && cidr.length > 0 && cidr.trim() === cidr, "Enter a valid IPv4 or IPv6 CIDR.");
    const pieces = cidr.split("/");
    requireValue(pieces.length <= 2, "CIDR has more than one prefix.");
    let address = pieces[0], bits, value = 0n;
    if (!address.includes(":")) {
      const octets = address.split(".");
      requireValue(octets.length === 4 && octets.every(o => /^(0|[1-9][0-9]{0,2})$/.test(o) && Number(o) <= 255), "Invalid IPv4 address.");
      bits = 32;
      for (const octet of octets) value = (value << 8n) + BigInt(octet);
    } else {
      bits = 128;
      if (address.includes(".")) {
        const index = address.lastIndexOf(":");
        const ipv4 = network(address.slice(index + 1));
        requireValue(ipv4.bits === 32, "Invalid embedded IPv4.");
        address = address.slice(0, index + 1) + (ipv4.value >> 16n).toString(16) + ":" + (ipv4.value & 65535n).toString(16);
      }
      const halves = address.split("::");
      requireValue(halves.length <= 2, "Invalid IPv6 compression.");
      const left = halves[0] ? halves[0].split(":") : [];
      const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
      const missing = 8 - left.length - right.length;
      requireValue(halves.length === 2 ? missing >= 1 : left.length === 8, "Invalid IPv6 address.");
      const groups = halves.length === 2 ? [...left, ...Array(missing).fill("0"), ...right] : left;
      requireValue(groups.length === 8 && groups.every(g => /^[0-9a-fA-F]{1,4}$/.test(g)), "Invalid IPv6 address.");
      for (const group of groups) value = (value << 16n) + BigInt("0x" + group);
    }
    let prefix = bits;
    if (pieces.length === 2) {
      if (bits === 32 && pieces[1].includes(".")) {
        const mask = network(pieces[1]);
        const binary = mask.value.toString(2).padStart(32, "0");
        requireValue(/^1*0*$/.test(binary) || /^0*1*$/.test(binary), "Invalid IPv4 netmask.");
        prefix = binary.startsWith("1") || mask.value === 0n ? binary.split("0")[0].length : binary.split("1")[0].length;
      } else {
        requireValue(/^[0-9]+$/.test(pieces[1]), "Invalid CIDR prefix.");
        prefix = Number(pieces[1]);
      }
    }
    requireValue(prefix >= 0 && prefix <= bits, "CIDR prefix is out of range.");
    const shift = BigInt(bits - prefix);
    const base = (value >> shift) << shift;
    requireValue(!strict || base === value, "Policy CIDR has host bits set.");
    return { bits, prefix, value: base };
  }

  function expiryDate(value) {
    requireValue(typeof value === "string", "Exception expiry must be an ISO date.");
    // Python date.fromisoformat accepts calendar dates in extended or basic form.
    const match = /^(\d{4})-?(\d{2})-?(\d{2})$/.exec(value);
    requireValue(match, "Exception expiry must be YYYY-MM-DD.");
    const [, year, month, day] = match;
    const date = new Date(0);
    date.setUTCFullYear(Number(year), Number(month) - 1, Number(day));
    date.setUTCHours(0, 0, 0, 0);
    requireValue(Number(year) >= 1 && date.getUTCFullYear() === Number(year) && date.getUTCMonth() === Number(month) - 1 && date.getUTCDate() === Number(day), "Invalid exception expiry date.");
    return date.toISOString().slice(0, 10);
  }

  function validate(policy) {
    requireValue(policy && typeof policy === "object" && !Array.isArray(policy), "Policy must be an object.");
    requireValue(typeof policy.policy_version === "string" && /^1\.\d+\.\d+$/.test(policy.policy_version), "Unsupported or invalid policy version.");
    requireValue(policy.precedence === "deny-overrides-allow", "Policy precedence must be deny-overrides-allow.");
    requireValue(Array.isArray(policy.deny_rules) && policy.deny_rules.length, "Policy requires deny rules.");
    const seen = new Set();
    const identity = rule => {
      requireValue(rule && typeof rule === "object" && !Array.isArray(rule) && typeof rule.id === "string" && rule.id.length && !seen.has(rule.id), "Missing or duplicate policy rule ID.");
      seen.add(rule.id);
    };
    for (const rule of policy.deny_rules) {
      identity(rule);
      requireValue(Array.isArray(rule.protocols) && rule.protocols.length && rule.protocols.every(p => ["tcp", "udp", "-1"].includes(p)), rule.id + ": invalid protocols.");
      if ("ports" in rule) requireValue(Array.isArray(rule.ports) && rule.ports.length && rule.ports.every(isPort), rule.id + ": invalid ports.");
      requireValue(Array.isArray(rule.source_cidrs) && rule.source_cidrs.length, rule.id + ": missing sources.");
      for (const cidr of rule.source_cidrs) if (cidr !== "*") network(cidr, true);
    }
    requireValue(policy.exceptions === undefined || Array.isArray(policy.exceptions), "Exceptions must be a list.");
    for (const exception of policy.exceptions || []) {
      identity(exception);
      for (const key of ["justification", "owner", "approved_by"]) requireValue(typeof exception[key] === "string" && exception[key].trim(), exception.id + ": missing " + key + ".");
      network(exception.cidr, true);
      requireValue(["tcp", "udp"].includes(exception.protocol), exception.id + ": invalid protocol.");
      requireValue(isPort(exception.from_port) && isPort(exception.to_port) && exception.from_port <= exception.to_port, exception.id + ": invalid port range.");
      if ("expires_at" in exception) expiryDate(exception.expires_at);
    }
    return policy;
  }

  function ports(rule) {
    if (normalize(rule.IpProtocol) === "-1" || rule.FromPort == null || rule.ToPort == null || rule.FromPort === -1 || rule.ToPort === -1) return [0, 65535];
    return [Number(rule.FromPort), Number(rule.ToPort)];
  }

  function evaluate(rule, policy, today = new Date().toISOString().slice(0, 10)) {
    validate(policy);
    if (rule.IsEgress) return { decision: "ALLOW", denyIds: [], exceptionIds: [], overriddenExceptions: [] };
    const protocol = normalize(rule.IpProtocol), [low, high] = ports(rule);
    let source;
    try { source = network(rule.CidrIpv4 || rule.CidrIpv6); } catch { source = null; }
    const denies = policy.deny_rules.filter(deny => {
      if (protocol !== "-1" && !deny.protocols.includes(protocol)) return false;
      if (!source) return false;
      if (!deny.source_cidrs.includes("*") && !deny.source_cidrs.some(c => {
        const net = network(c);
        return source.bits === net.bits && source.prefix === net.prefix && source.value === net.value;
      })) return false;
      return !deny.ports || deny.ports.some(p => low <= p && p <= high);
    });
    const exceptions = (policy.exceptions || []).filter(exc => {
      if (exc.expires_at && expiryDate(exc.expires_at) < today) return false;
      if (protocol !== exc.protocol || !source) return false;
      const net = network(exc.cidr), shift = BigInt(net.bits - net.prefix);
      return source.bits === net.bits && source.prefix >= net.prefix && ((source.value >> shift) << shift) === net.value && exc.from_port <= low && high <= exc.to_port;
    });
    return { decision: denies.length ? "DENY" : "ALLOW", denyIds: denies.map(d => d.id), exceptionIds: denies.length ? [] : exceptions.slice(0, 1).map(e => e.id), overriddenExceptions: denies.length ? exceptions.map(e => e.id) : [] };
  }

  function fromInput(protocol, portText, cidr) {
    requireValue(["tcp", "udp", "-1"].includes(protocol), "Choose TCP, UDP or All.");
    requireValue(typeof cidr === "string" && cidr.includes("/"), "Source must include a CIDR prefix, for example /32 or /128.");
    const source = network(cidr);
    let low = 0, high = 65535;
    if (protocol !== "-1") {
      const match = /^([0-9]+)(?:\s*-\s*([0-9]+))?$/.exec(portText.trim());
      requireValue(match, "Enter a port or range, for example 22 or 20-25.");
      low = Number(match[1]); high = Number(match[2] || match[1]);
      requireValue(isPort(low) && isPort(high) && low <= high, "Ports must be 0–65535, with the lower port first.");
    }
    return { IpProtocol: protocol, FromPort: low, ToPort: high, [source.bits === 32 ? "CidrIpv4" : "CidrIpv6"]: cidr };
  }
  const api = Object.freeze({ network, validate, evaluate, fromInput, normalize, ports });
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.AegisPolicy = api;
})(typeof window === "undefined" ? globalThis : window);
