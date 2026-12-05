"use strict";

// Bench fixture "procedural RPC twin" (v3 M11): a seeded generator draws an
// RPC backend - tRPC routers (queries over GET, batched with ?batch=1;
// mutations over POST; some with superjson envelopes) and JSON-RPC 2.0
// methods (single calls, batches, notifications, error results) - and the
// truth from the same definitions. Arguments carry runtime values only.

const { html, json, send } = require("../server");
const { makeCanaries } = require("../../lib/canary");

const C = makeCanaries("m11rpc");
const SEED = process.env.RS_BENCH_SEED ? Number(process.env.RS_BENCH_SEED) : 0x2bc0ffee;
function rng(seed) { let a = seed >>> 0; return () => { a = (a + 0x6d2b79f5) >>> 0; let t = a; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
const R = rng(SEED);
const pick = (xs) => xs[Math.floor(R() * xs.length)];

const ROUTERS = ["project", "task", "comment", "label", "member", "invite", "billing", "usage", "notification", "search"];
const QUERIES = ["list", "byId", "count", "recent", "stats", "search"];
const MUTATIONS = ["create", "update", "archive", "restore", "reorder", "remove"];
const TRPC = [];
for (const r of ROUTERS) {
  const qs = QUERIES.slice().sort(() => R() - 0.5).slice(0, 2 + Math.floor(R() * 2));
  const ms = MUTATIONS.slice().sort(() => R() - 0.5).slice(0, 1 + Math.floor(R() * 2));
  for (const q of qs) TRPC.push({ proc: r + "." + q, type: "query", superjson: R() < 0.4 });
  for (const m of ms) TRPC.push({ proc: r + "." + m, type: "mutation", superjson: R() < 0.4 });
}
const NS = ["wallet", "account", "ledger", "market", "order", "position", "alert", "report"];
const VERBS = ["get", "list", "set", "cancel", "subscribe", "quote", "close", "open"];
const JRPC = [];
for (const ns of NS) for (const v of VERBS.slice().sort(() => R() - 0.5).slice(0, 4)) JRPC.push({ method: ns + "." + v + pick(["", "Status", "Summary", "Limits"]), error: R() < 0.15, notify: R() < 0.1 });
// Unique method names.
const seen = new Set(); for (let j = JRPC.length - 1; j >= 0; j--) { if (seen.has(JRPC[j].method)) JRPC.splice(j, 1); else seen.add(JRPC[j].method); }

const PAGE_JS = `
(async () => {
  const seed = await (await fetch("/seed.json")).json();
  const T = ${JSON.stringify(TRPC)};
  const J = ${JSON.stringify(JRPC)};
  const wrap = (sj, v) => (sj ? { json: v, meta: { values: {} } } : v);
  // tRPC queries, batched three at a time.
  const qs = T.filter((t) => t.type === "query");
  for (let i = 0; i < qs.length; i += 3) {
    const b = qs.slice(i, i + 3);
    const input = {}; b.forEach((t, k) => { input[k] = wrap(t.superjson, { owner: seed.email, limit: 20 }); });
    await (await fetch("/api/trpc/" + b.map((t) => t.proc).join(",") + "?batch=1&input=" + encodeURIComponent(JSON.stringify(input)))).text();
  }
  for (const t of T.filter((x) => x.type === "mutation")) await (await fetch("/api/trpc/" + t.proc, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(wrap(t.superjson, { id: seed.id, title: seed.text })) })).text();
  // JSON-RPC: singles, then one batch of the rest.
  let id = 1;
  const call = (m) => (m.notify ? { jsonrpc: "2.0", method: m.method, params: { account: seed.id } } : { jsonrpc: "2.0", method: m.method, params: { account: seed.id, note: seed.text }, id: id++ });
  const half = Math.ceil(J.length / 2);
  for (const m of J.slice(0, half)) await (await fetch("/rpc", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(call(m)) })).text();
  await (await fetch("/rpc", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(J.slice(half).map(call)) })).text();
  document.title = "RPC twin done";
})();`;

function trpcResult(t) { const data = { items: [{ id: C.uuid7, name: C.search }], total: 1 }; return { result: { data: t.superjson ? { json: data, meta: { values: {} } } : data } }; }
function jrpcResult(m, id) { return m.error ? { jsonrpc: "2.0", error: { code: -32602, message: "Invalid params for " + C.email }, id } : { jsonrpc: "2.0", result: { ok: true, balance: 1234, owner: C.email }, id }; }

module.exports = {
  hosts: ["rpc.rsbench.test"],
  BENCH: { host: "rpc.rsbench.test", path: "/" },
  CANARIES: { email: C.email, uuid7: C.uuid7, search: C.search },
  TRUTH: {
    sockets: {},
    trpc: Object.fromEntries(TRPC.map((t) => [t.proc, t.type])),
    jsonrpc: JRPC.map((m) => m.method),
  },
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    if (p === "/") return html(res, "<!doctype html><html><head><title>RPC twin</title></head><body><h1>rpc</h1><script src=\"/app.js\"></script></body></html>");
    if (p === "/app.js") return send(res, 200, "application/javascript", PAGE_JS);
    if (p === "/seed.json") return json(res, { email: C.email, id: C.uuid7, text: C.article });
    const m = /^\/api\/trpc\/([^/]+)$/.exec(p);
    if (m) {
      const procs = decodeURIComponent(m[1]).split(",").map((x) => TRPC.find((t) => t.proc === x)).filter(Boolean);
      if (!procs.length) return json(res, { error: { json: { message: "No procedure", code: -32004, data: { code: "NOT_FOUND", httpStatus: 404 } } } }, 404);
      if (ctx.url.searchParams.get("batch") === "1") return json(res, procs.map(trpcResult));
      return json(res, trpcResult(procs[0]));
    }
    if (p === "/rpc" && req.method === "POST") {
      let v; try { v = JSON.parse(ctx.body.toString("utf-8")); } catch (e) { return json(res, { jsonrpc: "2.0", error: { code: -32700, message: "Parse error" }, id: null }); }
      const one = (x) => { const mm = JRPC.find((j) => j.method === x.method); return x.id == null ? null : mm ? jrpcResult(mm, x.id) : { jsonrpc: "2.0", error: { code: -32601, message: "Method not found" }, id: x.id }; };
      if (Array.isArray(v)) return json(res, v.map(one).filter(Boolean));
      const r = one(v); return r ? json(res, r) : send(res, 204, "text/plain", "");
    }
    return send(res, 404, "text/plain", "not found");
  },
};
