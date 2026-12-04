"use strict";

// AsyncAPI 3.0 of the real-time channels (WebSocket / EventSource) the page
// opened (v3 M9). Value-free: message payloads are JSON key names that pass
// the publication policy, or decoded shapes; never frame contents.

const { toJsonSchema } = require("../api/openapi");
const { mayPublishIdentifier } = require("../redact/publish");
const { provenance, channelsOf, safeVar } = require("./common");

function messageName(r) {
  for (const k of ["event", "name", "type", "op", "channel", "topic", "method"]) {
    const v = r && r[k];
    if (typeof v === "string" && v.length <= 60 && mayPublishIdentifier(v)) return v;
  }
  return null;
}

function buildAsyncApi(bundle) {
  const chans = channelsOf(bundle);
  const doc = {
    asyncapi: "3.0.0",
    info: { title: "Decoded real-time API of " + ((bundle && bundle.scan && bundle.scan.target) || "target") + " (reconstructed, not official)", version: "observed-" + String((bundle && bundle.scan && bundle.scan.id) || "scan"), description: "Channels the page opened, with message names and payload keys seen in frames. Payload values are never recorded.", "x-rs-provenance": provenance(bundle) },
    servers: {}, channels: {}, operations: {},
  };
  const serverOf = new Map();
  for (const c of chans) {
    const proto = c.kind === "eventsource" ? (c.scheme === "https" ? "https" : "http") : (c.scheme === "wss" || c.scheme === "https" ? "wss" : "ws");
    const sk = safeVar(c.host + "_" + proto);
    if (!serverOf.has(sk)) { serverOf.set(sk, true); doc.servers[sk] = { host: c.host, protocol: proto, "x-rs-kind": c.kind }; }
    const ck = safeVar(c.host + c.path);
    const messages = {};
    const byName = new Map();
    for (const r of c.records) {
      const n = messageName(r);
      if (!n) continue;
      const x = byName.get(n) || { n, dirs: new Set(), shape: null, proto: r.proto || r.protocol || null, count: 0 };
      x.count++; if (r.dir) x.dirs.add(r.dir); if (r.shape && !x.shape) x.shape = r.shape;
      byName.set(n, x);
    }
    for (const x of Array.from(byName.values()).slice(0, 80)) {
      messages[safeVar(x.n)] = { name: x.n, payload: x.shape ? toJsonSchema(x.shape) : {}, "x-rs-observed": { count: x.count, directions: Array.from(x.dirs), protocol: x.proto } };
    }
    const keys = Array.from(c.keys).filter((k) => mayPublishIdentifier(k));
    if (!Object.keys(messages).length) messages.frame = { name: "frame", payload: keys.length ? { type: "object", properties: Object.fromEntries(keys.map((k) => [k, {}])) } : {}, "x-rs-observed": { sent: c.sent, received: c.received, note: "message types not decoded; payload lists the JSON keys seen in frames" } };
    doc.channels[ck] = { address: c.path, servers: [{ $ref: "#/servers/" + sk }], messages, "x-rs-observed": { sent: c.sent, received: c.received, states: Array.from(c.states) } };
    const refs = Object.keys(messages).map((m) => ({ $ref: "#/channels/" + ck + "/messages/" + m }));
    if (c.received) doc.operations["receive_" + ck] = { action: "receive", channel: { $ref: "#/channels/" + ck }, messages: refs };
    if (c.sent) doc.operations["send_" + ck] = { action: "send", channel: { $ref: "#/channels/" + ck }, messages: refs };
  }
  return doc;
}

module.exports = { buildAsyncApi };
