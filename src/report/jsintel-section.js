"use strict";

// Report block for v3 M5 JS code intelligence (facts.jsintel): the API
// surface and GraphQL schema decoded from client code, joined with what the
// scan observed. Printed at the end of section 7. Everything here is
// value-free at source (templates, names, types, counts).

const { redactUrl } = require("../redact/mask");
const pad = (s, n) => { s = String(s); return s.length >= n ? s : s + " ".repeat(n - s.length); };
const mb = (n) => (n / 1048576).toFixed(n >= 10485760 ? 0 : 1) + " MB";
const list = (a, n) => a.slice(0, n).join(",") + (a.length > n ? ",+" + (a.length - n) : "");

function render(push, ji) {
  if (!ji || !ji.stage || ji.stage.status === "no script bodies") return;
  const st = ji.stage, c = st.counts || {};
  push("");
  push("  JS code intelligence (AST of client code" + (st.parser ? ", " + st.parser : "") + "; endpoints found here were NOT requested by the scanner):");
  const wb = ji.workbox;
  if (wb) push("    Service worker (Workbox) in " + wb.scripts + " script(s): " + wb.precache + " precache entr" + (wb.precache === 1 ? "y" : "ies") + (Object.keys(wb.strategies).length ? "; strategies " + Object.entries(wb.strategies).map(([k, n]) => k + " x" + n).join(", ") : "") + (wb.routes.length ? "; runtime routes: " + wb.routes.slice(0, 8).join("  ") : "") + ".");
  if (st.status === "tokenizer only") return;
  if (st.status === "NOT DETERMINED") {
    push("    NOT DETERMINED: the AST stage did not run (" + (st.notDeterminedReason || "vendored parser unavailable") + "); the tokenizer results above still apply.");
    return;
  }
  const parts = [c.parsed + " parsed whole"];
  if (c.islands) parts.push(c.islands + " as islands (file over the cap, truncated or unparseable)");
  if (c.partial) parts.push(c.partial + " partial (time budget hit; partial results kept)");
  if (c.memo) parts.push(c.memo + " repeat load(s) of the same bytes");
  push("    Scripts: " + parts.join(", ") + "; " + (st.ms / 1000).toFixed(1) + " s of AST time" + (st.caps && st.caps.astBudgetMs ? " (scan budget " + (st.caps.astBudgetMs / 1000) + " s)" : "") + (st.caps && st.caps.maxJsBodyBytes ? ", script body cap " + mb(st.caps.maxJsBodyBytes) : ""));
  const skips = Object.entries(st.skipReasons || {}).sort((a, b) => b[1] - a[1]);
  if (skips.length) push("    Not analysed: " + skips.slice(0, 5).map(([r, n]) => n + " " + r).join("; ") + (skips.length > 5 ? "; ..." : ""));
  if (!(c.parsed + c.islands + c.partial)) { push("    No script was analysed (see the reasons above): code-derived endpoints are NOT DETERMINED."); return; }

  const t = ji.totals || {};
  const eps = (ji.endpoints || []).slice().sort((a, b) => (a.observed === b.observed ? 0 : a.observed ? -1 : 1) || String(a.template).localeCompare(String(b.template)));
  push("    API calls decoded from client code: " + t.endpoints + " (" + t.called + " called in this scan, " + t.codeOnly + " in code only); " + t.withMethod + " with a method, " + t.withOp + " with an operation name, " + t.withParams + " with parameter names" + (ji.endpointsDropped ? "; " + ji.endpointsDropped + " over the cap (not listed)" : ""));
  eps.slice(0, 40).forEach((e) => {
    const where = e.host ? e.host : e.base ? "[" + e.base + "]" : "";
    const bits = [];
    if (e.op) bits.push("op=" + e.op);
    if (e.pathParams && e.pathParams.length) bits.push("path=[" + list(e.pathParams, 6) + "]");
    if (e.query && e.query.length) bits.push("q=[" + list(e.query, 8) + "]");
    if (e.body) bits.push(e.body.kind === "object" ? "body={" + list(e.body.keys || [], 8) + "}" : "body=" + e.body.kind);
    if (e.errors && e.errors.length) bits.push("errors=" + list(e.errors, 6));
    push("    * " + pad(e.method || "?", 6) + " " + where + e.template + (e.observed ? "  (called x" + e.observedCount + ")" : "  (in code only)"));
    push("          " + (bits.length ? bits.join("  ") + "  " : "") + "via " + String(e.via || "?").slice(0, 60) + (e.methodVia === "default" ? "; method assumed (request default)" : e.methodVia && e.methodVia !== "literal" ? "; method via " + e.methodVia : ""));
  });
  if (eps.length > 40) push("    ... and " + (eps.length - 40) + " more (bundle.json facts.jsintel.endpoints).");

  const g = ji.graphql || {};
  const ops = (g.ops || []).filter((o) => o.type !== "fragment");
  if (ops.length || (g.types || []).length || g.persisted) {
    const byType = {};
    for (const o of ops) byType[o.type] = (byType[o.type] || 0) + 1;
    push("    GraphQL schema mirror: " + ops.length + " operation(s)" + (ops.length ? " (" + Object.entries(byType).map(([k, n]) => n + " " + k).join(", ") + ")" : "") + ", " + t.gqlFragments + " fragment(s), " + t.gqlTypes + " type(s), " + (g.persisted || 0) + " persisted-query hash(es)" + (g.opsDropped ? "; " + g.opsDropped + " over the cap" : ""));
    ops.slice().sort((a, b) => (a.observed === b.observed ? 0 : a.observed ? -1 : 1) || a.name.localeCompare(b.name)).slice(0, 25).forEach((o) => {
      const vars = (o.vars || []).map((v) => "$" + v.name + ": " + v.type).slice(0, 6).join(", ");
      push("    * " + o.type + " " + o.name + (vars ? "(" + vars + (o.vars.length > 6 ? ", ..." : "") + ")" : "") + (o.root.length ? " { " + list(o.root, 4) + " }" : "") + (o.persisted ? "  [persisted]" : "") + (o.observed ? "  (called)" : ""));
    });
    if (ops.length > 25) push("    ... and " + (ops.length - 25) + " more (bundle.json facts.jsintel.graphql.ops).");
    const tf = Object.entries(g.typeFields || {}).sort((a, b) => b[1].length - a[1].length);
    if (tf.length) push("    Types with selected fields (top " + Math.min(10, tf.length) + " of " + tf.length + "): " + tf.slice(0, 10).map(([k, f]) => k + "{" + list(f, 5) + "}").join("  "));
  }
  const tk = ji.tokenizer || {};
  const drops = Object.entries(tk.dropped || {}).filter(([, n]) => n > 0);
  if (drops.length || tk.bodyTruncated) push("    Tokenizer-path caps: " + drops.map(([k, n]) => n + " " + k + " over the per-file cap").concat(tk.bodyTruncated ? [tk.bodyTruncated + " script(s) truncated at the capture cap"] : []).join("; ") + ".");
  const top = (ji.scripts || []).slice().sort((a, b) => (b.api + b.gql) - (a.api + a.gql)).filter((s) => s.api + s.gql > 0).slice(0, 5);
  const obf = (ji.scripts || []).filter((s) => s.deobfuscated);
  if (obf.length) push("    obfuscator.io string arrays: " + obf.map((s) => redactUrl(s.url).replace(/^https?:\/\//, "").slice(0, 60) + " (" + s.deobfuscated.variant + ", " + (s.deobfuscated.status === "decoded" ? s.deobfuscated.replaced + " of the calls decoded offline from " + s.deobfuscated.strings + " strings" : s.deobfuscated.status) + ")").join("; ") + " - nothing from the site was executed");
  if (top.length) push("    Richest scripts: " + top.map((s) => redactUrl(s.url).replace(/^https?:\/\//, "").slice(0, 70) + " (" + s.api + " api, " + s.gql + " gql" + (s.mode === "islands" ? ", islands" : "") + ")").join("; "));
}

module.exports = { render };
