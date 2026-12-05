"use strict";

// v3 M4 end-to-end: protocol decoders on real captured traffic. Two bench
// sites (test/fixtures/sites/bench-graphql.js, bench-realtime.js) carry a
// TRUTH table; the scan must recover it in facts.protocols and the report,
// and no planted value may reach a decoder record, facts.protocols or the
// report text.

const test = require("node:test");
const assert = require("node:assert");
const { createFixtureServer } = require("../fixtures/server");
const { runScan, e2eAvailable } = require("./harness");
const { sweep } = require("../lib/canary");
const gqlSite = require("../fixtures/sites/bench-graphql");
const rtSite = require("../fixtures/sites/bench-realtime");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;

function decodedRecords(bundle) {
  const out = [];
  for (const p of bundle.passes || []) {
    for (const r of p.evidence.requests || []) out.push(r.decoded || null, r.reqDecoded || null);
    for (const c of p.evidence.channels || []) out.push(c.decoded || null);
  }
  return out.filter(Boolean);
}
function valueFree(res, canaries) {
  const texts = { protocols: JSON.stringify(res.bundle.facts.protocols), decoded: JSON.stringify(decodedRecords(res.bundle)), report: res.report || "" };
  return sweep({ canaries, dirs: [], texts }).slice(0, 20).map((h) => h.canary + " [" + h.variant + "] in " + h.where);
}

test("M4 GraphQL bench: operations split per name, partial SDL with confidence, graphql-ws subscription", { skip, timeout: 300000 }, async () => {
  const server = createFixtureServer({ sites: [gqlSite] });
  await server.start();
  try {
    const res = await runScan({ url: server.url(gqlSite.TRUTH.host, "/"), timeoutMs: 280000 });
    assert.strictEqual(res.code, 0, res.stdout.slice(-3000) + res.stderr.slice(-1500));
    const pr = res.bundle.facts.protocols;
    assert.ok(pr && pr.graphql, "facts.protocols.graphql: " + JSON.stringify(pr && pr.stats));
    const T = gqlSite.TRUTH;
    const port = ":" + server.ports.http;
    const norm = (k) => (k ? k.replace(port, "") : k);
    const ops = new Map(pr.graphql.operations.map((o) => [o.name, o]));
    for (const [name, t] of Object.entries(T.operations)) {
      const o = ops.get(name);
      assert.ok(o, name + " decoded; got " + Array.from(ops.keys()).join(","));
      if (t.op) assert.strictEqual(o.op, t.op, name + " op");
      if (t.endpoint) assert.strictEqual(norm(o.endpoint), t.endpoint, name + " endpoint");
      if (t.channel) assert.strictEqual(norm(o.channel), t.channel, name + " channel");
      if (t.persisted) assert.ok(o.persisted && o.apqHashes === 1, name + " persisted");
      if (t.persistedNotFound) assert.ok(o.outcomes.persistedNotFound >= 1, name + " APQ miss");
    }
    const conf = new Map();
    for (const t of pr.graphql.types) for (const f of t.fields) conf.set(t.name + "." + f.name, f);
    for (const [k, c] of Object.entries(T.fields)) assert.strictEqual(conf.get(k) && conf.get(k).confidence, c, k + " -> " + JSON.stringify(conf.get(k)) + "\n" + pr.graphql.sdl);
    for (const [k, a] of Object.entries(T.args)) assert.ok(new RegExp(k.split(".")[1] + "\\(" + a.replace(/[[\]!]/g, "\\$&") + "\\)").test(pr.graphql.sdl), k + "(" + a + ") in SDL\n" + pr.graphql.sdl);
    for (const r of T.rejected) assert.ok(pr.graphql.rejected.some((x) => x.type + "." + x.field === r), "rejected " + r);
    assert.ok(!/internalNote:/.test(pr.graphql.sdl), "a rejected field is not typed");
    assert.strictEqual(pr.graphql.introspectionByPage, 0);
    // The scanner sent nothing of its own to /graphql: only the page's requests.
    const gqlHits = server.log.filter((e) => e.path === "/graphql" && e.method !== "UPGRADE");
    assert.ok(gqlHits.length <= 12, "observe-only: " + gqlHits.length + " /graphql requests");
    const ws = pr.realtime.sockets.find((s) => /\/graphql$/.test(s.url));
    assert.ok(ws && ws.protocol === "graphql-transport-ws" && ws.subprotocol === T.subprotocol && ws.confidence === "CONFIRMED", JSON.stringify(ws));
    // Report: section 7 rows split per operation (B4) and the decoded-protocols block.
    const rep = res.report.replace(new RegExp(port, "g"), "");
    for (const row of T.endpointRows) assert.ok(rep.includes(row.replace(/^(\S+) /, (m, x) => x.padEnd(5) + " ")), "endpoint row " + row);
    assert.match(rep, /DECODED PROTOCOLS \(from observed traffic/);
    assert.match(rep, /type Viewer \{/);
    // Graph: per-operation endpoints fused CONFIRMED.
    const nodes = (res.bundle.graph && res.bundle.graph.nodes) || (res.bundle.facts.bkg && res.bundle.facts.bkg.nodes) || [];
    assert.ok(nodes.length, "bundle.graph written");
    assert.ok(nodes.some((n) => n.id === "Operation:graphql:GetViewer" && n.label === "CONFIRMED"), "graph operation node");
    assert.deepStrictEqual(valueFree(res, gqlSite.CANARIES), []);
  } finally { await server.stop(); }
});

test("M4 realtime bench: Socket.IO + Supabase map, AsyncAPI, PostgREST, tRPC, server action, AI stream", { skip, timeout: 300000 }, async () => {
  const server = createFixtureServer({ sites: [rtSite] });
  await server.start();
  try {
    const res = await runScan({ url: server.url(rtSite.TRUTH.host, "/"), timeoutMs: 280000 });
    assert.strictEqual(res.code, 0, res.stdout.slice(-3000) + res.stderr.slice(-1500));
    const pr = res.bundle.facts.protocols;
    const T = rtSite.TRUTH;
    const port = ":" + server.ports.http;
    assert.ok(pr && pr.realtime, "facts.protocols.realtime: " + JSON.stringify(pr && pr.stats));
    for (const [path, t] of Object.entries(T.sockets)) {
      const s = pr.realtime.sockets.find((x) => x.url && x.url.endsWith(path));
      assert.ok(s, path + " socket; got " + pr.realtime.sockets.map((x) => x.url).join(","));
      assert.strictEqual(s.protocol, t.protocol, path); assert.strictEqual(s.confidence, t.confidence, path + " " + JSON.stringify(s.evidence));
      for (const n of t.sent || []) assert.ok(s.messages.some((m) => m.dir === "sent" && m.name === n), path + " sent " + n);
      for (const n of t.received || []) assert.ok(s.messages.some((m) => m.dir === "received" && m.name === n), path + " received " + n);
      if (t.table) {
        const tb = s.tables.find((x) => x.schema + "." + x.table === t.table);
        assert.ok(tb && tb.events.includes(t.event) && tb.filters.some((f) => f.startsWith(t.filterColumn)), JSON.stringify(s.tables));
        assert.deepStrictEqual(tb.columns.map((c) => c.name), t.columns);
      }
    }
    const doc = pr.realtime.asyncapi;
    assert.strictEqual(doc.asyncapi, "3.0.0");
    assert.ok(Object.values(doc.components.messages).some((m) => m.name === "chat message" && m.payload.type === "object"));
    const ai = pr.ai.find((a) => a.endpoint.replace(port, "") === T.ai.endpoint);
    assert.ok(ai && ai.providers.includes(T.ai.provider), JSON.stringify(pr.ai));
    assert.deepStrictEqual(ai.tools.map((t) => t.name), T.ai.tools);
    assert.deepStrictEqual(ai.tools[0].argKeys, T.ai.argKeys);
    assert.ok(ai.text.chars > 0);
    const pg = pr.baas.postgrest;
    const msgs = pg.tables.find((t) => t.table === "messages");
    assert.ok(msgs, JSON.stringify(pg.tables.map((t) => t.table)));
    assert.strictEqual(msgs.total, T.postgrest.total);
    assert.ok(msgs.embeds.some((e) => e.name === "profiles" && e.hints.includes(T.postgrest.fk)), JSON.stringify(msgs.embeds));
    for (const f of T.postgrest.filters) assert.ok(msgs.filters.includes(f), f + " in " + msgs.filters);
    assert.ok(msgs.rejectedColumns.includes(T.postgrest.rejected));
    assert.ok(pg.rpc.some((r) => r.fn === T.postgrest.rpc && r.args.includes("query_text")));
    const procs = new Map(pr.baas.trpc.map((t) => [t.proc, t]));
    for (const [proc, type] of Object.entries(T.trpc)) assert.ok(procs.get(proc) && procs.get(proc).type === type, proc + " " + JSON.stringify(pr.baas.trpc));
    assert.ok(procs.get("user.me").errors.includes("UNAUTHORIZED"));
    assert.ok(pr.next.actions.some((a) => a.id === T.next.action), JSON.stringify(pr.next));
    assert.ok(pr.next.routerRoutes.includes(T.next.route), JSON.stringify(pr.next.routerRoutes));
    assert.ok(pr.next.flight && pr.next.flight.components.some((c) => c.name === T.next.component && c.routes.includes(T.next.route)), JSON.stringify(pr.next.flight));
    // gRPC-web: wire schemas of request and response, and the partial .proto.
    const pb = pr.protobuf;
    assert.ok(pb, "facts.protocols.protobuf: " + JSON.stringify(pr.stats));
    const gm = pb.methods.find((m) => m.fullService === T.grpc.service && m.rpc === T.grpc.rpc);
    assert.ok(gm && gm.requestSeen && gm.responseSeen, JSON.stringify(pb.methods.map((m) => [m.key, m.requestSeen, m.responseSeen])));
    assert.deepStrictEqual(gm.request.fields.map((f) => [f.no, f.type]), T.grpc.request);
    const rooms = gm.response.fields.find((f) => f.no === 1);
    assert.ok(rooms && rooms.repeated && rooms.message, JSON.stringify(gm.response));
    assert.deepStrictEqual(rooms.message.fields.map((f) => [f.no, f.message ? "message" : f.type]), T.grpc.room);
    assert.match(pb.proto, /rpc ListRooms \(ListRoomsRequest\) returns \(ListRoomsResponse\);/);
    // Joined to the schema the page's generated client ships (fileDesc).
    assert.ok(gm.descriptor && gm.descriptor.how === "declared", JSON.stringify(gm.descriptor) + " " + JSON.stringify(pb.descriptors));
    assert.deepStrictEqual(gm.requestJoin.fields.map((f) => f.name + ":" + f.status), T.grpc.declared.request);
    assert.deepStrictEqual(gm.responseJoin.fields.map((f) => f.name + ":" + f.status), T.grpc.declared.response);
    assert.match(pb.proto, /string owner_email = 1;/);
    assert.match(pb.proto, /rpc DeleteRoom \(DeleteRoomRequest\) returns \(DeleteRoomResponse\);  \/\/ declared in client code, not called/);
    assert.ok(require("fs").existsSync(require("path").join(res.scanDir, "schema.partial.proto")), "schema.partial.proto written");
    assert.match(res.report, /Protobuf \/ gRPC-web \/ Connect methods: /);
    assert.match(res.report, /Real-time capability map/);
    assert.match(res.report, /PostgREST \/ Supabase/);
    assert.deepStrictEqual(valueFree(res, rtSite.CANARIES), []);
  } finally { await server.stop(); }
});
