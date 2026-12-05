"use strict";

// Recorded flows (v3 M10 multi-session Record Flow + M8 flow miner, core).
// Each Record Flow pass is a sequence of steps (start, navigations, SPA
// route changes as soft steps, operator marks). When the same flow was
// recorded in several states (sessions on different plans, a guest), the
// sequences are aligned step by step (Needleman-Wunsch on step signatures)
// and, per aligned step, the API operations each state called and the
// outcome it got are compared: "step 3 (/library): the free session got 403
// on GET /api/downloads where the pro session got 200".
// Also: a directly-follows graph over all recorded steps and a Mermaid
// stateDiagram-v2. Pure; value-free (templates, labels, statuses).

const { sampleOf } = require("./api");
const { passRole } = require("../model/evidence");
const { templatePath } = require("../model/ids");

const MAX_STEPS = 300;

function signatureOf(step, targetHost) {
  if (step.label) return "mark: " + String(step.label).toLowerCase().replace(/\s+/g, " ").trim().slice(0, 60);
  let u = null; try { u = new URL(step.url); } catch (e) {}
  if (!u) return "step";
  return (u.host && targetHost && u.host !== targetHost ? u.host : "") + templatePath(u.pathname);
}

// Global alignment of two signature sequences. Returns pairs [i, j] with
// null for a gap.
function align(a, b) {
  const n = a.length, m = b.length;
  // A mismatch costs more than two gaps: different steps are never paired.
  const M = 2, X = -3, G = -1;
  const S = Array.from({ length: n + 1 }, () => new Int32Array(m + 1));
  for (let i = 1; i <= n; i++) S[i][0] = i * G;
  for (let j = 1; j <= m; j++) S[0][j] = j * G;
  for (let i = 1; i <= n; i++) for (let j = 1; j <= m; j++) S[i][j] = Math.max(S[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? M : X), S[i - 1][j] + G, S[i][j - 1] + G);
  const out = [];
  let i = n, j = m;
  while (i > 0 || j > 0) {
    if (i > 0 && j > 0 && S[i][j] === S[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? M : X) && a[i - 1] === b[j - 1]) { out.push([i - 1, j - 1]); i--; j--; }
    else if (i > 0 && (j === 0 || S[i][j] === S[i - 1][j] + G)) { out.push([i - 1, null]); i--; }
    else if (j > 0 && (i === 0 || S[i][j] === S[i][j - 1] + G)) { out.push([null, j - 1]); j--; }
    else { out.push([i - 1, j - 1]); i--; j--; }
  }
  return out.reverse();
}

const cls = (s) => (s >= 200 && s < 300 ? "2xx" : s === 401 || s === 403 || s === 402 ? String(s) : s >= 300 && s < 400 ? "3xx" : s >= 500 ? "5xx" : s >= 400 ? "4xx" : "?");

function run(view) {
  const bundle = view.bundle, facts = view.facts || {};
  const recPasses = (bundle.passes || []).filter((p) => passRole(p, bundle).kind === "record" && (p.evidence.recordSteps || []).length);
  if (!recPasses.length) return { findings: [], facts: { flows: null } };
  let targetHost = null; try { targetHost = new URL(bundle.scan.target).host; } catch (e) {}
  const ops = ((facts.api && facts.api.operations) || []).filter((o) => !o.codeOnly);
  const seqs = recPasses.map((p) => {
    const steps = (p.evidence.recordSteps || []).slice(0, MAX_STEPS);
    const byStep = new Map(steps.map((s) => [s.step, []]));
    for (const r of p.evidence.requests || []) {
      const s = sampleOf(p, r, bundle);
      if (!s || !byStep.has(r.step || 1)) continue;
      const op = require("../model/ids").findOperation(ops, s.method, s.host, s.path);
      if (op) byStep.get(r.step || 1).push({ op: op.method + " " + op.template, status: s.status || 0, first: !!op.firstParty });
    }
    return { label: p.label, state: passRole(p, bundle).state, steps: steps.map((s) => ({ step: s.step, via: s.via, soft: !!s.soft, sig: signatureOf(s, targetHost), calls: byStep.get(s.step) || [] })) };
  });
  // Reference: the longest recording.
  const ref = seqs.slice().sort((a, b) => b.steps.length - a.steps.length)[0];
  const rows = ref.steps.map((s, i) => ({ signature: s.sig, cells: { [ref.label]: i } }));
  const extra = {};
  for (const sq of seqs) {
    if (sq === ref) continue;
    const pairs = align(ref.steps.map((s) => s.sig), sq.steps.map((s) => s.sig));
    for (const [i, j] of pairs) {
      if (i != null && j != null) rows[i].cells[sq.label] = j;
      else if (j != null) (extra[sq.label] = extra[sq.label] || []).push(sq.steps[j].sig);
    }
  }
  const bySeq = Object.fromEntries(seqs.map((s) => [s.label, s]));
  const outRows = rows.map((r) => {
    const per = {};
    for (const sq of seqs) {
      const idx = r.cells[sq.label];
      if (idx == null) { per[sq.label] = null; continue; }
      const st = bySeq[sq.label].steps[idx];
      const m = new Map();
      for (const c of st.calls) { const k = c.op; const set = m.get(k) || new Set(); set.add(cls(c.status)); m.set(k, set); }
      per[sq.label] = { step: st.step, via: st.via, soft: st.soft, calls: Array.from(m.entries()).map(([k, v]) => ({ op: k, outcome: Array.from(v).sort().join("/") })) };
    }
    // Differences across the states that reached this step.
    const reached = seqs.filter((s) => per[s.label]);
    const differences = [];
    if (reached.length >= 2) {
      const allOps = new Set(reached.flatMap((s) => per[s.label].calls.map((c) => c.op)));
      for (const op of allOps) {
        const outcomes = reached.map((s) => { const c = per[s.label].calls.find((x) => x.op === op); return [s.label, c ? c.outcome : "not called"]; });
        if (new Set(outcomes.map((x) => x[1])).size > 1) differences.push({ op, outcomes: Object.fromEntries(outcomes) });
      }
    }
    return { signature: r.signature, per, reachedBy: reached.map((s) => s.label), differences: differences.slice(0, 20) };
  });
  // Directly-follows graph over every recording.
  const dfg = new Map();
  for (const sq of seqs) for (let i = 1; i < sq.steps.length; i++) {
    const k = sq.steps[i - 1].sig + "\u0000" + sq.steps[i].sig;
    const e = dfg.get(k) || { from: sq.steps[i - 1].sig, to: sq.steps[i].sig, count: 0, passes: new Set() };
    e.count++; e.passes.add(sq.label); dfg.set(k, e);
  }
  const edges = Array.from(dfg.values()).map((e) => ({ from: e.from, to: e.to, count: e.count, passes: Array.from(e.passes) }));
  // Mermaid stateDiagram-v2 (ids sanitized; labels are templates / mark names).
  const ids = new Map();
  const idOf = (sig) => { if (!ids.has(sig)) ids.set(sig, "s" + ids.size); return ids.get(sig); };
  const esc = (s) => String(s).replace(/["\\]/g, "'").replace(/[{}]/g, (c) => (c === "{" ? "(" : ")")).slice(0, 70);
  const mm = ["stateDiagram-v2"];
  const starts = new Set(seqs.map((s) => s.steps[0] && s.steps[0].sig).filter(Boolean));
  for (const sq of seqs) for (const s of sq.steps) idOf(s.sig);
  for (const [sig, id] of ids) mm.push("  state \"" + esc(sig) + "\" as " + id);
  for (const s of starts) mm.push("  [*] --> " + idOf(s));
  for (const e of edges) mm.push("  " + idOf(e.from) + " --> " + idOf(e.to) + " : " + e.passes.length + " state(s)");
  // Knowledge-graph claims: steps and transitions (direct observations).
  const graph = { nodes: [], edges: [], attrs: [] };
  for (const sig of ids.keys()) graph.nodes.push({ type: "Step", key: sig, claims: [{ signal: "recorded-step", w: 8, direct: true }] });
  for (const e of edges.slice(0, 400)) graph.edges.push({ type: "transitions", from: { type: "Step", key: e.from }, to: { type: "Step", key: e.to }, attrs: { count: e.count }, claims: [{ signal: "recorded-transition", w: 8, direct: true }] });
  const diffs = outRows.reduce((n, r) => n + r.differences.length, 0);
  return { findings: [], facts: { flows: {
    passes: seqs.map((s) => ({ label: s.label, state: s.state, steps: s.steps.length, soft: s.steps.filter((x) => x.soft).length })),
    reference: ref.label, rows: outRows, extra, dfg: edges, mermaid: mm.join("\n"), differences: diffs, graph,
    mined: require("./flowmine").mine(seqs.map((s) => s.steps.map((x) => x.sig))),
  } } };
}

module.exports = { run, align, signatureOf };
