"use strict";

// v3 M9 Part 0: deterministic, cited summary sentences; status drives wording.

const test = require("node:test");
const assert = require("node:assert");
const decoded = require("../../src/analyzers/decoded");

test("Part 0: sentences from api facts and the graph, status per sentence, no values", () => {
  const ev = { t: "req", pass: "session", id: "1" };
  const api = { operations: [
    { key: "GET x.test/api/user", method: "GET", host: "x.test", template: "/api/user", firstParty: true, styles: ["rest-json"], states: ["session", "guest"], auth: [{ scheme: "cookie", cookies: ["sid"] }, { scheme: "enforcement", enforcement: { required: true, label: "CONFIRMED", reason: "guest 401, session 2xx" } }], evidence: [ev] },
    { key: "GET x.test/api/articles", method: "GET", host: "x.test", template: "/api/articles", firstParty: true, styles: ["rest-json"], states: ["session"], auth: [], pagination: { style: "offset-limit", params: ["limit", "offset"], signals: [] }, evidence: [ev] },
    { key: "GET x.test/api/feed", method: "GET", host: "x.test", template: "/api/feed", codeOnly: true, styles: [], states: [], auth: [], evidence: [] },
  ] };
  const bkg = { nodes: [{ id: "Schema:sh:1", type: "Schema", key: "sh:1", attrs: { fields: 9 }, label: "CONFIRMED", ev: [ev] }, { id: "Technology:React", type: "Technology", key: "React", attrs: {}, label: "INFERRED" }], edges: [
    { type: "denies", from: "State:guest", to: "Endpoint:GET x.test/api/user", ev: [ev] }, { type: "allows", from: "State:session", to: "Endpoint:GET x.test/api/user", ev: [ev] }] };
  const r = decoded.run({ bundle: { scan: { target: "https://x.test/" }, passes: [{ label: "guest", evidence: { role: { state: "guest" } } }] }, facts: { api, bkg }, findingsSoFar: [] });
  const S = r.facts.decoded.sentences;
  const by = (re) => S.find((s) => re.test(s.text));
  assert.strictEqual(by(/called 2 distinct API operations/).status, "CONFIRMED");
  assert.strictEqual(by(/referenced in first-party code/).status, "INFERRED");
  assert.strictEqual(by(/require(s)? authentication/).status, "CONFIRMED");
  assert.ok(by(/require(s)? authentication/).evidence.length >= 1, "confirmed sentences cite evidence");
  assert.strictEqual(by(/Pagination is likely offset-limit/).status, "INFERRED");
  assert.strictEqual(by(/enforced server-side/).status, "CONFIRMED");
  assert.match(by(/Technologies/).text, /React \(likely\)/);
  for (const s of S) assert.ok(["CONFIRMED", "INFERRED", "UNKNOWN", "CONTRADICTED"].includes(s.status));
  const none = decoded.run({ bundle: { scan: {}, passes: [] }, facts: {}, findingsSoFar: [] }).facts.decoded.sentences;
  assert.ok(none.some((s) => s.status === "UNKNOWN" && /^NOT DETERMINED/.test(s.text)));
});
