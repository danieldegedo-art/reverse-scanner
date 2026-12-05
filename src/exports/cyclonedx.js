"use strict";

// CycloneDX 1.7 BOM (v3 M9): the client-side libraries the target ships
// (SBOM, from the static analyzer's signatures) plus the third-party
// services the page talks to (SaaS BOM, from vendors and third-party hosts
// in the knowledge graph). Value-free; every component carries evidence of
// how it was identified and a confidence.

const crypto = require("crypto");
const { registrableDomain } = require("../shared/psl");
const { provenance } = require("./common");

const NPM_NAME = /^(@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/;
const CONF = { CONFIRMED: 0.95, INFERRED: 0.6, UNKNOWN: 0.3, CONTRADICTED: 0.2 };

function uuidv4() { const b = crypto.randomBytes(16); b[6] = (b[6] & 0x0f) | 0x40; b[8] = (b[8] & 0x3f) | 0x80; const h = b.toString("hex"); return h.slice(0, 8) + "-" + h.slice(8, 12) + "-" + h.slice(12, 16) + "-" + h.slice(16, 20) + "-" + h.slice(20); }

function buildCycloneDx(bundle, opts) {
  const b = bundle || {}, o = opts || {};
  const target = b.scan && b.scan.target;
  let host = "target"; try { host = new URL(target).hostname; } catch (e) {}
  const reg = registrableDomain(host);
  const nodes = (b.graph && b.graph.nodes) || [];
  const libs = (b.facts && b.facts.static && b.facts.static.libraries) || [];
  const components = [], vulnerabilities = [], services = [];
  const seen = new Set();
  for (const l of libs) {
    const ref = "lib:" + l.name + "@" + (l.version || "unknown");
    if (seen.has(ref)) continue; seen.add(ref);
    const c = { type: "library", "bom-ref": ref, name: l.name, version: l.version || undefined, scope: "required" };
    if (NPM_NAME.test(l.name) && l.version) c.purl = "pkg:npm/" + l.name.replace(/^@/, "%40") + "@" + encodeURIComponent(l.version);
    c.evidence = { identity: [{ field: "version", confidence: l.version ? 0.8 : 0.4, methods: (l.via || []).slice(0, 3).map((v) => ({ technique: /probe/.test(v) ? "instrumentation" : /filename|url/.test(v) ? "filename" : "source-code-analysis", confidence: 0.8, value: String(v).slice(0, 80) })) }] };
    c.properties = [{ name: "rs:observed", value: "shipped to the browser by the target" }];
    components.push(c);
    for (const v of l.vulns || []) {
      const id = (v.cve && v.cve[0]) || v.ghsa || null;
      if (!id) continue;
      vulnerabilities.push({ id, source: { name: /^CVE-/.test(id) ? "NVD" : "GitHub" }, ratings: [{ severity: String(v.severity || "unknown").toLowerCase(), method: "other" }], description: v.summary || undefined, cwes: (v.cwe || []).map((x) => parseInt(String(x).replace(/\D/g, ""), 10)).filter((n) => n > 0), affects: [{ ref }], analysis: { state: "in_triage", detail: "version match against the retire.js database; reachability not assessed" } });
    }
  }
  for (const t of nodes.filter((n) => n.type === "Technology" && n.label !== "UNKNOWN")) {
    const ref = "tech:" + t.key;
    if (seen.has(ref)) continue; seen.add(ref);
    components.push({ type: t.attrs && t.attrs.layer === "frontend" ? "framework" : "platform", "bom-ref": ref, name: t.attrs && t.attrs.name ? t.attrs.name : t.key, version: (t.attrs && t.attrs.version) || undefined, properties: [{ name: "rs:label", value: t.label }, { name: "rs:layer", value: (t.attrs && t.attrs.layer) || "unknown" }], evidence: { identity: [{ field: "name", confidence: CONF[t.label] || 0.3, methods: [{ technique: "other", confidence: CONF[t.label] || 0.3, value: "knowledge-graph claim fusion" }] }] } });
  }
  // WebAssembly modules the page loaded (hash, toolchain, languages).
  for (const m of ((b.facts && b.facts.wasm && b.facts.wasm.modules) || []).slice(0, 50)) {
    const ref = "wasm:" + (m.sha256 || m.key);
    if (seen.has(ref)) continue; seen.add(ref);
    const name = (m.url && m.url.split("/").pop()) || "module.wasm";
    components.push({ type: "file", "bom-ref": ref, name, hashes: m.sha256 ? [{ alg: "SHA-256", content: m.sha256 }] : undefined, properties: [{ name: "rs:kind", value: "webassembly " + (m.kind || "module") }, { name: "rs:url", value: m.url || "" }, { name: "rs:size", value: String(m.size || 0) }].concat(m.toolchains.map((t) => ({ name: "rs:toolchain", value: t })), m.languages.map((l) => ({ name: "rs:language", value: l })), m.libraries.map((l) => ({ name: "rs:embedded-library", value: l.name }))) });
  }
  // SaaS BOM: vendors, then third-party hosts grouped by registrable domain.
  const opsByHost = {};
  for (const op of (b.facts && b.facts.api && b.facts.api.operations) || []) if (!op.firstParty) opsByHost[op.host] = (opsByHost[op.host] || 0) + 1;
  for (const v of nodes.filter((n) => n.type === "Vendor" && n.label !== "UNKNOWN")) {
    services.push({ "bom-ref": "vendor:" + v.key, name: (v.attrs && v.attrs.name) || v.key, group: (v.attrs && v.attrs.category) || undefined, endpoints: ((v.attrs && v.attrs.hosts) || []).slice(0, 20).map((h) => "https://" + h), "x-trust-boundary": true, trustZone: "third-party", properties: [{ name: "rs:label", value: v.label }] });
  }
  const groups = new Map();
  for (const h of nodes.filter((n) => n.type === "Host" && n.attrs && n.attrs.firstParty === false)) {
    const hn = h.key.replace(/:\d+$/, "");
    const rd = registrableDomain(hn) || hn;
    if (rd === reg) continue;
    const g = groups.get(rd) || { hosts: [], ops: 0 };
    g.hosts.push(h.key); g.ops += opsByHost[h.key] || 0; groups.set(rd, g);
  }
  for (const [rd, g] of groups) {
    if (services.some((s) => (s.endpoints || []).some((e) => e.includes(rd)))) continue;
    services.push({ "bom-ref": "host:" + rd, name: rd, endpoints: g.hosts.slice(0, 20).map((h) => "https://" + h), "x-trust-boundary": true, trustZone: "third-party", properties: [{ name: "rs:apiOperations", value: String(g.ops) }, { name: "rs:note", value: "third-party host the page contacted (integration facts only)" }] });
  }
  const doc = {
    bomFormat: "CycloneDX", specVersion: "1.7", serialNumber: "urn:uuid:" + (o.uuid || uuidv4()), version: 1,
    metadata: {
      timestamp: o.now || new Date().toISOString(),
      tools: { components: [{ type: "application", name: "reverse-scanner", version: (b.tool && b.tool.version) || undefined }] },
      component: { type: "application", "bom-ref": "target", name: host, description: "Client-side view of " + host + " (reconstructed, not official)" },
      properties: [{ name: "rs:provenance", value: JSON.stringify(provenance(b)) }],
    },
    components, services,
    dependencies: [{ ref: "target", dependsOn: components.map((c) => c["bom-ref"]).concat(services.map((s) => s["bom-ref"])) }],
  };
  if (vulnerabilities.length) doc.vulnerabilities = vulnerabilities;
  return doc;
}

module.exports = { buildCycloneDx };
