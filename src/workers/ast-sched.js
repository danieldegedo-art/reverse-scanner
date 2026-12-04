"use strict";

// Scheduler for the "AST islands" stage (v3 M5): a SECOND worker, started
// lazily on the first script worth parsing, so the body worker(s) never wait
// on a parse. One parse at a time; every limit is disclosed per script:
//
//   - per-scan time budget (caps.astBudgetMs) and per-file budget
//     (min(remaining, caps.astPerFileMaxMs); the stage itself scales the
//     file budget with size, 2 s + 400 ms/MB),
//   - bounded queue (count, bytes, wait time): over a bound = "skipped",
//   - one analysis per body sha256 per scan (the same bundle is fetched by
//     every pass): later copies are "memo" records pointing at the first,
//   - triage: only scripts where the tokenizer pass saw request / GraphQL
//     anchors (or Relay artifacts) are parsed.
// Worker heap is capped (resourceLimits); a crash or timeout = "failed".
// Raw text lives in memory only until its parse finishes.

const { Pool } = require("./pool");

const DEFAULTS = {
  astBudgetMs: 25000, astPerFileMaxMs: 8000, astQueueMax: 24, astQueueBytes: 48 * 1024 * 1024,
  astQueueWaitMs: 20000, astTimeoutMs: 30000, astHeapMb: 768, maxJsBodyBytes: 12 * 1024 * 1024,
};

const isJsRecord = (rec) => !!rec && (rec.resourceType === "script" || /javascript|ecmascript/i.test(rec.mimeType || "")) && !/css/i.test(rec.mimeType || "");

// Capture cap for one body: script bodies get caps.maxJsBodyBytes (the AST
// stage needs whole bundles), everything else caps.maxBodyBytes.
function bodyCap(caps, rec) {
  return isJsRecord(rec) && caps.maxJsBodyBytes ? Math.max(caps.maxBodyBytes, caps.maxJsBodyBytes) : caps.maxBodyBytes;
}

function hasAnchors(st, text) {
  if (st && ((st.endpoints && st.endpoints.length) || (st.graphql && ((st.graphql.ops && st.graphql.ops.length) || st.graphql.persisted || (st.graphql.operationNames && st.graphql.operationNames.length))))) return true;
  return typeof text === "string" && (text.indexOf("operationKind") >= 0 || text.indexOf("OperationDefinition") >= 0);
}

class AstScheduler {
  constructor(caps, opts) {
    const c = Object.assign({}, DEFAULTS);
    for (const k of Object.keys(DEFAULTS)) if (caps && caps[k] != null) c[k] = caps[k];
    this.caps = c;
    this.opts = opts || {};
    this.pool = null;
    this.queue = [];
    this.queuedBytes = 0;
    this.running = false;
    this.spent = 0;
    this.memo = new Map(); // sha256 -> status of the first analysis
    this.inflight = new Map(); // sha256 -> promise
    this.stats = { submitted: 0, analyzed: 0, memo: 0, skipped: {}, failed: 0, ms: 0, started: false };
    this.closed = false;
  }

  _pool() {
    if (!this.pool) {
      this.stats.started = true;
      this.pool = this.opts.pool || new Pool({ size: 1, timeoutMs: this.caps.astTimeoutMs, unref: true, workerOptions: { resourceLimits: { maxOldGenerationSizeMb: this.caps.astHeapMb } } });
    }
    return this.pool;
  }

  _skip(reason) { this.stats.skipped[reason] = (this.stats.skipped[reason] || 0) + 1; return Promise.resolve({ v: 1, status: "skipped", reason }); }

  // job: { text, sha256, truncated, static } -> Promise<result>
  submit(job) {
    this.stats.submitted++;
    const text = job.text;
    if (this.closed) return this._skip("scan ended");
    if (typeof text !== "string" || !text.length) return this._skip("no text");
    if (!hasAnchors(job.static, text)) return this._skip("no request or GraphQL anchors in the tokenizer pass");
    const sha = job.sha256 || null;
    if (sha && (this.memo.has(sha) || this.inflight.has(sha))) {
      this.stats.memo++;
      const first = this.memo.get(sha);
      if (first) return Promise.resolve({ v: 1, status: "memo", sha256: sha, of: first });
      return this.inflight.get(sha).then((r) => ({ v: 1, status: "memo", sha256: sha, of: r && r.status }));
    }
    if (this.spent >= this.caps.astBudgetMs) return this._skip("scan AST time budget exhausted (" + this.caps.astBudgetMs + " ms)");
    if (this.queue.length >= this.caps.astQueueMax) return this._skip("AST queue full (" + this.caps.astQueueMax + " scripts)");
    if (this.queuedBytes + text.length > this.caps.astQueueBytes) return this._skip("AST queue bytes cap (" + this.caps.astQueueBytes + ")");
    const p = new Promise((resolve) => {
      this.queue.push({ text, sha, truncated: !!job.truncated, at: Date.now(), resolve });
      this.queuedBytes += text.length;
    });
    if (sha) this.inflight.set(sha, p);
    this._pump();
    return p;
  }

  _pump() {
    if (this.running || !this.queue.length) return;
    const job = this.queue.shift();
    this.queuedBytes -= job.text.length;
    const finish = (r) => {
      if (job.sha) { this.memo.set(job.sha, r.status); this.inflight.delete(job.sha); }
      job.text = null;
      job.resolve(r);
      this.running = false;
      this._pump();
    };
    if (Date.now() - job.at > this.caps.astQueueWaitMs) { this.stats.skipped["waited over " + this.caps.astQueueWaitMs + " ms in the AST queue"] = (this.stats.skipped["waited over " + this.caps.astQueueWaitMs + " ms in the AST queue"] || 0) + 1; return finish({ v: 1, status: "skipped", reason: "waited over " + this.caps.astQueueWaitMs + " ms in the AST queue" }); }
    const remaining = this.caps.astBudgetMs - this.spent;
    if (remaining <= 0 || this.closed) { const reason = this.closed ? "scan ended" : "scan AST time budget exhausted (" + this.caps.astBudgetMs + " ms)"; this.stats.skipped[reason] = (this.stats.skipped[reason] || 0) + 1; return finish({ v: 1, status: "skipped", reason }); }
    this.running = true;
    const t0 = Date.now();
    const budgetMs = Math.min(remaining, this.caps.astPerFileMaxMs);
    Promise.resolve(this._pool().run({ op: "ast", text: job.text, budgetMs, maxBytes: this.caps.maxJsBodyBytes, truncated: job.truncated }))
      .then((r) => {
        const ms = Date.now() - t0;
        this.spent += Math.max(ms, (r && r.ms) || 0);
        this.stats.ms += ms;
        if (!r || r.error) { this.stats.failed++; return finish({ v: 1, status: "failed", reason: String((r && r.error) || "no result").slice(0, 120), ms }); }
        this.stats.analyzed++;
        finish(r);
      }, (e) => { this.stats.failed++; finish({ v: 1, status: "failed", reason: String(e && e.message || e).slice(0, 120) }); });
  }

  close() {
    this.closed = true;
    for (const j of this.queue.splice(0)) { j.text = null; j.resolve({ v: 1, status: "skipped", reason: "scan ended" }); }
    this.queuedBytes = 0;
    const p = this.pool && !this.opts.pool ? this.pool.close() : Promise.resolve();
    this.pool = null;
    return p;
  }
}

// One scheduler per scan context, created on first use; closing the
// context's pool closes it too.
const byCtx = new WeakMap();
function forContext(ctx) {
  let s = byCtx.get(ctx);
  if (!s) {
    s = new AstScheduler(ctx.caps || {}, { pool: ctx.astPool || null });
    byCtx.set(ctx, s);
    const pool = ctx.pool;
    if (pool && typeof pool.close === "function" && !pool.__astWrapped) {
      const orig = pool.close.bind(pool);
      pool.close = () => Promise.all([Promise.resolve(orig()), s.close()]).then((x) => x[0]);
      pool.__astWrapped = true;
    }
  }
  return s;
}

// pass.js hook, called with the body-worker result while the raw text is
// still in memory. Returns a promise of the value-free record to journal as
// rs.jsintel, or null (not a script / analysis disabled / body failed).
function submitFor(ctx, a) {
  if (!ctx || !a || !isJsRecord(a.rec) || (ctx.caps && ctx.caps.astIntel === false)) return null;
  if (!a.body || a.body.error) return null;
  const text = a.text != null ? String(a.text) : a.b64 ? Buffer.from(String(a.b64), "base64").toString("utf-8") : null;
  const sha = a.body.sha256 || null;
  return forContext(ctx).submit({ text, sha256: sha, truncated: !!a.truncated, static: a.body.static || null })
    .then((r) => Object.assign({ sha256: sha }, r), (e) => ({ sha256: sha, v: 1, status: "failed", reason: String(e && e.message || e).slice(0, 120) }));
}

module.exports = { AstScheduler, forContext, submitFor, bodyCap, isJsRecord, hasAnchors, DEFAULTS };
