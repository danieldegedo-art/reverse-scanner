"use strict";

// Decoder plugin registry (v3 M4 contract). Pure, deterministic, bounded.
// The body worker calls decodeBody() for every captured body and
// decodeFrames() for batches of WebSocket / SSE frames. Decoders see raw bytes
// IN MEMORY (inside the worker) and return VALUE-FREE records only:
// identifiers (operation / event / table / field names that pass
// publish.mayPublishIdentifier), types, shapes, counts, per-run keyed
// fingerprints. Never values, IDs, free text, tokens.
//
// Plugin:
//   { id: "graphql", version: 1,
//     transports: ["http-body", "http-req", "ws-text", "ws-binary", "sse"],
//     sniff(meta, head) -> 0..1,            // cheap; meta = { url, method, mime, status,
//                                           //   wsProtocol, headers (kept values only), dir }
//     decode(input, ctx) -> { records: [...], state?, stats? } }
//   input: { text, buf, meta }    ctx: { budget, fpKey, state }
// A decoder runs when sniff() >= 0.5. Each decoder has an op budget (ctx.budget.take(n)
// throws BudgetExceeded); exhausting it marks the result truncated. A decoder
// that throws never breaks the body: its error is recorded in stats.
// Records: { decoder, kind, ...fields }   (kind e.g. "graphql.operation")

const DECODERS = [];
const BUDGET_OPS = 2e6;

class BudgetExceeded extends Error {}
function makeBudget(ops) {
  let left = ops || BUDGET_OPS;
  return { take(n) { left -= (n || 1); if (left < 0) throw new BudgetExceeded("decoder budget exhausted"); }, left: () => left };
}

function register(plugin) {
  if (!plugin || !plugin.id || typeof plugin.decode !== "function" || typeof plugin.sniff !== "function") throw new Error("invalid decoder plugin");
  if (DECODERS.some((d) => d.id === plugin.id)) return;
  DECODERS.push(plugin);
}

// Safety net for the value-free contract: every string in a record must be a
// publishable identifier (publish.mayPublishIdentifier), a short enum-like
// token, or a typed placeholder; anything else becomes "[value:len=N]".
function sanitize(v, depth) {
  if (depth > 8) return null;
  if (typeof v === "string") {
    const { mayPublishIdentifier } = require("../redact/publish");
    if (/^\[(value|text|ident|key|REDACTED)[:\]]/.test(v) || /^\{[a-z0-9_]+\}$/i.test(v)) return v;
    if (/^(sh|hmac-sha256|ep):[0-9a-f]{6,64}$/.test(v)) return v;
    if (mayPublishIdentifier(v) && v.length <= 120) return v;
    return "[value:len=" + v.length + "]";
  }
  if (Array.isArray(v)) return v.slice(0, 200).map((x) => sanitize(x, depth + 1));
  if (v && typeof v === "object") { const o = {}; for (const k of Object.keys(v).slice(0, 100)) o[k] = sanitize(v[k], depth + 1); return o; }
  return v;
}

let loaded = false;
function run(transport, input, opts) {
  if (!loaded) { loaded = true; loadBuiltins(); }
  const o = opts || {};
  const meta = input.meta || {};
  const head = input.text != null ? String(input.text).slice(0, 512) : input.buf ? input.buf.subarray(0, 512) : "";
  const records = [], stats = {};
  for (const d of DECODERS) {
    if (d.transports && !d.transports.includes(transport)) continue;
    let score = 0;
    try { score = d.sniff(meta, head) || 0; } catch (e) { score = 0; }
    if (score < 0.5) continue;
    const ctx = { budget: makeBudget(o.budgetOps), fpKey: o.fpKey || null, state: (o.state || {})[d.id] || null, transport };
    try {
      const r = d.decode(input, ctx) || {};
      for (const rec of (r.records || []).slice(0, 500)) records.push(sanitize(Object.assign({ decoder: d.id }, rec), 0));
      stats[d.id] = Object.assign({ score: Math.round(score * 100) / 100, records: (r.records || []).length }, r.stats || {});
      if (r.state !== undefined && o.state) o.state[d.id] = r.state;
    } catch (e) {
      stats[d.id] = { score, error: e instanceof BudgetExceeded ? "budget exhausted" : String(e && e.message || e).slice(0, 160), truncated: e instanceof BudgetExceeded };
    }
  }
  return { records, stats };
}

// One HTTP body (response) or request body.
function decodeBody(input, opts) { return run(input.meta && input.meta.dir === "request" ? "http-req" : (input.meta && /event-stream/i.test(input.meta.mime || "") ? "sse" : "http-body"), input, opts); }
// A batch of frames of one socket: frames = [{ dir: "sent"|"received", text?, b64? }]
function decodeFrames(frames, meta, opts) {
  const records = [], stats = {};
  for (const f of (frames || []).slice(0, 2000)) {
    const input = { text: f.text != null ? f.text : null, buf: f.b64 ? Buffer.from(f.b64, "base64") : null, meta: Object.assign({}, meta, { dir: f.dir }, f.event !== undefined ? { event: f.event } : {}) };
    const r = run(f.b64 ? "ws-binary" : "ws-text", input, opts);
    records.push(...r.records);
    for (const [k, v] of Object.entries(r.stats)) { const s = stats[k] || (stats[k] = { frames: 0, records: 0 }); s.frames++; s.records += v.records || 0; if (v.error) s.error = v.error; }
  }
  return { records: records.slice(0, 2000), stats };
}

function list() { return DECODERS.map((d) => ({ id: d.id, version: d.version || 1, transports: d.transports || [] })); }

// Built-in decoders register themselves here (static list, no dynamic loading).
function loadBuiltins() {
  for (const m of BUILTINS) { try { register(require(m)); } catch (e) { /* a missing decoder module is reported by tests */ } }
}
// Decoder modules (src/protocols/<name>.js), each exporting one plugin.
const BUILTINS = ["./graphql", "./realtime", "./postgrest", "./trpc", "./jsonrpc", "./firestore", "./flight", "./ai-stream", "../infra/body-signals", "./flags", "./prices", "./protobuf", "./pocketbase", "./openapi-doc"];

module.exports = { register, decodeBody, decodeFrames, list, loadBuiltins, makeBudget, sanitize, BudgetExceeded, BUILTINS };
