"use strict";

// Shared bits of the value-free exports (v3 M9 exports hub).

const BANNER = "Reconstructed from what a browser observed (observe-only); not official. Examples are synthesized, never copied from traffic.";

function provenance(bundle, extra) {
  const s = (bundle && bundle.scan) || {};
  const a = s.authorization || {};
  return Object.assign({
    scanId: s.id || null, target: s.target || null, startedAt: s.startedAt || null,
    tool: bundle && bundle.tool ? "reverse-scanner " + (bundle.tool.version || "?") : "reverse-scanner",
    authorization: a.host ? { host: a.host, basis: a.basis || null, expires: a.expires || null, scope: a.scope || null } : null,
    note: BANNER,
  }, extra || {});
}

// Every channel seen across passes, deduplicated by host + templated path.
function channelsOf(bundle) {
  const { templatePath } = require("../model/ids");
  const m = new Map();
  for (const p of (bundle && bundle.passes) || []) for (const c of (p.evidence && p.evidence.channels) || []) {
    let u; try { u = new URL(c.url); } catch (e) { continue; }
    const key = u.host + templatePath(u.pathname);
    const x = m.get(key) || { key, scheme: u.protocol.replace(":", ""), host: u.host, path: templatePath(u.pathname), kind: c.kind || "websocket", sent: 0, received: 0, keys: new Set(), records: [], states: new Set() };
    x.sent += c.sent || 0; x.received += c.received || 0;
    for (const k of c.keys || []) if (x.keys.size < 60) x.keys.add(k);
    if (c.decoded && c.decoded.records) for (const r of c.decoded.records) if (x.records.length < 300) x.records.push(r);
    const st = p.evidence.role && p.evidence.role.state; if (st) x.states.add(st);
    m.set(key, x);
  }
  return Array.from(m.values());
}

const safeVar = (s) => String(s || "").toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "").slice(0, 60) || "host";

module.exports = { BANNER, provenance, channelsOf, safeVar };
