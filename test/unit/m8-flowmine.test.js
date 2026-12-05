"use strict";

// v3 M8 extension: flow miner - heuristics dependencies, k-tails automaton,
// invariants.

const test = require("node:test");
const assert = require("node:assert");
const M = require("../../src/analyzers/flowmine");

const traces = [
  ["/", "/pricing", "/checkout", "/checkout/confirm", "/account"],
  ["/", "/pricing", "/checkout", "/checkout/confirm", "/account"],
  ["/", "/blog", "/pricing", "/checkout", "/account"],
];

test("heuristics miner: strong dependencies, no reverse noise", () => {
  const d = M.heuristics(traces);
  const pc = d.find((x) => x.from === "/pricing" && x.to === "/checkout");
  assert.ok(pc && pc.count === 3 && pc.dependency === 0.75);
  assert.ok(!d.some((x) => x.from === "/checkout" && x.to === "/pricing"));
});

test("k-tails merges positions with equal futures; mermaid automaton", () => {
  const kt = M.ktails(traces, 2);
  assert.ok(kt.states < traces.flat().length, "positions merged");
  const m = M.mine(traces);
  assert.match(m.automaton.mermaid, /^stateDiagram-v2\n/);
  assert.match(m.automaton.mermaid, /\[\*\] --> q/);
});

test("invariants: always followed / never followed / always preceded, with support", () => {
  const inv = M.invariants(traces);
  const has = (kind, a, b) => inv.find((x) => x.kind === kind && x.a === a && x.b === b);
  assert.strictEqual(has("always-followed-by", "/pricing", "/account").support, 3);
  assert.strictEqual(has("always-preceded-by", "/pricing", "/checkout").support, 3);
  assert.ok(has("never-followed-by", "/account", "/pricing"));
  assert.ok(inv.every((x) => x.status === "INFERRED"));
});
