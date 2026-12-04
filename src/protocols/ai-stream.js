"use strict";

// AI-backend stream recogniser (v3 M4 C5): completed SSE / NDJSON / AI SDK
// data-stream bodies and EventSource messages -> provider wire format, model
// ids, tool catalog (names + argument KEY shapes), finish reasons, usage
// counters. Text, reasoning and tool arguments are COUNTED (deltas,
// characters), never kept.
//
// Formats: OpenAI Chat Completions chunks (object "chat.completion.chunk"),
// OpenAI Responses API events (type "response.*"), Anthropic Messages events
// (message_start / content_block_* / message_delta / message_stop), Google
// Gemini (candidates / usageMetadata / modelVersion), Vercel AI SDK v4 data
// stream (x-vercel-ai-data-stream: v1; "<code>:<json>" lines) and v5 UI
// message stream (x-vercel-ai-ui-message-stream: v1; {"type":"text-delta"...}).

const C = require("./common");

const V5_TYPES = /^(start|finish|abort|error|start-step|finish-step|text-start|text-delta|text-end|reasoning-start|reasoning-delta|reasoning-end|tool-input-start|tool-input-delta|tool-input-available|tool-input-error|tool-output-available|tool-output-error|source-url|source-document|file|message-metadata|data-[\w-]{1,40})$/;
const ANTHROPIC_TYPES = /^(message_start|message_delta|message_stop|content_block_start|content_block_delta|content_block_stop|ping|error)$/;

function sniff(meta, head) {
  const h = typeof head === "string" ? head : head ? head.toString("utf-8") : "";
  const ws = [];
  if (/event-stream|x-ndjson|jsonl/i.test(meta.mime || "")) ws.push(0.3);
  if (C.headerOf(meta, "x-vercel-ai-data-stream") || C.headerOf(meta, "x-vercel-ai-ui-message-stream")) ws.push(0.8);
  if (/"object"\s*:\s*"chat\.completion(\.chunk)?"|"type"\s*:\s*"(response\.[a-z_.]+|message_start|content_block_start|text-delta|start-step)"|"candidates"\s*:\s*\[/.test(h)) ws.push(0.6);
  if (/^(f|0|9|b|g):[{"[]/m.test(h) && /text\/plain/i.test(meta.mime || "")) ws.push(0.4);
  if (meta.dir === "received" && meta.event !== undefined && /^\s*\{/.test(h) && /"(type|object|candidates)"\s*:/.test(h)) ws.push(0.5); // EventSource message
  return C.score(ws);
}

function newAgg() { return { frames: 0, types: new Set(), providers: new Map(), models: new Map(), tools: new Map(), args: new Map(), textDeltas: 0, textChars: 0, reasoningDeltas: 0, reasoningChars: 0, sources: 0, finish: new Set(), usage: {}, steps: 0, errors: 0 }; }
const vote = (a, p) => a.providers.set(p, (a.providers.get(p) || 0) + 1);
const addModel = (a, m) => { const id = C.modelId(m); if (id && a.models.size < 8) a.models.set(C.modelString(id), id); };
const addTool = (a, name, args) => {
  const nm = C.eventName(name); if (!nm) return;
  const t = a.tools.get(nm) || { name: nm, calls: 0, argKeys: new Set() };
  t.calls++;
  if (args && typeof args === "object" && !Array.isArray(args)) for (const k of C.keysOf(args, 30)) if (t.argKeys.size < 40) t.argKeys.add(k);
  if (a.tools.size < 40 || a.tools.has(nm)) a.tools.set(nm, t);
};
const text = (a, s, reasoning) => { if (typeof s !== "string") return; if (reasoning) { a.reasoningDeltas++; a.reasoningChars += s.length; } else { a.textDeltas++; a.textChars += s.length; } };
const usage = (a, k, v) => { if (typeof v === "number" && Number.isFinite(v) && v >= 0) a.usage[k] = (a.usage[k] || 0) + Math.round(v); };
const finish = (a, r) => { if (typeof r === "string" && /^[a-z][a-z_-]{1,30}$/.test(r)) a.finish.add(r); };
const typeTag = (a, t) => { if (typeof t === "string" && /^[A-Za-z][\w.-]{0,50}$/.test(t) && a.types.size < 40) a.types.add(t); };

// Partial tool arguments (OpenAI / Anthropic stream JSON in pieces): joined
// in memory per call, parsed once at the end for KEY names only.
function argPiece(a, key, name, piece) {
  const e = a.args.get(key) || { name: null, text: "" };
  if (name) e.name = name;
  if (typeof piece === "string" && e.text.length < 64 * 1024) e.text += piece;
  if (a.args.size < 50 || a.args.has(key)) a.args.set(key, e);
}

function frame(a, o, ev) {
  if (!o || typeof o !== "object" || Array.isArray(o)) return;
  a.frames++;
  // OpenAI Chat Completions
  if (o.object === "chat.completion.chunk" || o.object === "chat.completion") {
    vote(a, "openai-chat"); typeTag(a, o.object); addModel(a, o.model);
    if (o.system_fingerprint) a.systemFingerprint = true;
    for (const ch of Array.isArray(o.choices) ? o.choices.slice(0, 8) : []) {
      const d = ch.delta || ch.message || {};
      text(a, d.content);
      if (typeof d.reasoning_content === "string" || typeof d.reasoning === "string") text(a, d.reasoning_content || d.reasoning, true);
      for (const tc of Array.isArray(d.tool_calls) ? d.tool_calls.slice(0, 20) : []) { const f = tc.function || {}; argPiece(a, "oc" + (ch.index || 0) + ":" + (tc.index != null ? tc.index : tc.id), f.name, f.arguments); }
      finish(a, ch.finish_reason);
    }
    if (o.usage) { usage(a, "input", o.usage.prompt_tokens); usage(a, "output", o.usage.completion_tokens); }
    return;
  }
  const t = typeof o.type === "string" ? o.type : null;
  // OpenAI Responses API
  if (t && /^response\./.test(t)) {
    vote(a, "openai-responses"); typeTag(a, t);
    const r = o.response && typeof o.response === "object" ? o.response : null;
    if (r) { addModel(a, r.model); if (r.usage) { usage(a, "input", r.usage.input_tokens); usage(a, "output", r.usage.output_tokens); } if (Array.isArray(r.tools)) for (const tl of r.tools.slice(0, 40)) if (tl && tl.name) addTool(a, tl.name); }
    if (t === "response.output_text.delta") text(a, o.delta);
    if (/^response\.reasoning/.test(t) && /delta$/.test(t)) text(a, o.delta, true);
    if (t === "response.output_item.added" || t === "response.output_item.done") { const it = o.item || {}; if (it.type === "function_call" && it.name) argPiece(a, "or" + (it.call_id || it.id || o.output_index), it.name, t === "response.output_item.done" ? it.arguments : null); }
    if (t === "response.function_call_arguments.delta") argPiece(a, "or" + (o.item_id || o.output_index), null, o.delta);
    if (t === "response.completed" && r) finish(a, r.status);
    if (t === "response.failed" || t === "error") a.errors++;
    return;
  }
  // Anthropic Messages
  if (t && ANTHROPIC_TYPES.test(t) && (t !== "error" || o.error)) {
    vote(a, "anthropic"); typeTag(a, t);
    if (t === "message_start" && o.message) { addModel(a, o.message.model); if (o.message.usage) usage(a, "input", o.message.usage.input_tokens); }
    if (t === "content_block_start" && o.content_block) { const cb = o.content_block; if (cb.type === "tool_use" || cb.type === "server_tool_use") argPiece(a, "an" + o.index, cb.name, null); if (cb.type === "thinking") a.reasoning = true; }
    if (t === "content_block_delta" && o.delta) { const d = o.delta; if (d.type === "text_delta") text(a, d.text); else if (d.type === "thinking_delta") text(a, d.thinking, true); else if (d.type === "input_json_delta") argPiece(a, "an" + o.index, null, d.partial_json); }
    if (t === "message_delta") { if (o.delta) finish(a, o.delta.stop_reason); if (o.usage) usage(a, "output", o.usage.output_tokens); }
    if (t === "error") a.errors++;
    return;
  }
  // Vercel AI SDK v5 UI message stream
  if (t && V5_TYPES.test(t)) {
    vote(a, "vercel-ai-v5"); typeTag(a, /^data-/.test(t) ? "data-*" : t);
    if (t === "text-delta") text(a, o.delta);
    if (t === "reasoning-delta") text(a, o.delta, true);
    if (t === "tool-input-start") addTool(a, o.toolName);
    if (t === "tool-input-available") { const tl = a.tools.get(C.eventName(o.toolName)); if (tl) { tl.calls--; } addTool(a, o.toolName, o.input); }
    if (t === "finish-step") a.steps++;
    if (t === "finish") finish(a, o.finishReason);
    if (/^source-/.test(t)) a.sources++;
    if (t === "error") a.errors++;
    if (t === "start" && o.messageMetadata && o.messageMetadata.model) addModel(a, o.messageMetadata.model);
    return;
  }
  // Gemini
  if (Array.isArray(o.candidates) || o.usageMetadata || o.modelVersion) {
    vote(a, "gemini"); typeTag(a, "candidates"); addModel(a, o.modelVersion);
    for (const cand of (o.candidates || []).slice(0, 4)) {
      const parts = cand && cand.content && Array.isArray(cand.content.parts) ? cand.content.parts : [];
      for (const p of parts.slice(0, 20)) { if (typeof p.text === "string") text(a, p.text, !!p.thought); if (p.functionCall) addTool(a, p.functionCall.name, p.functionCall.args); }
      finish(a, typeof cand.finishReason === "string" ? cand.finishReason.toLowerCase() : null);
    }
    if (o.usageMetadata) { usage(a, "input", o.usageMetadata.promptTokenCount); usage(a, "output", o.usageMetadata.candidatesTokenCount); }
  }
}

// AI SDK v4 data stream line "<code>:<json>".
function v4Line(a, code, v) {
  a.frames++; vote(a, "vercel-ai-v4");
  const names = { 0: "text", 2: "data", 3: "error", 8: "annotation", 9: "tool_call", a: "tool_result", b: "tool_call_start", c: "tool_call_delta", d: "finish_message", e: "finish_step", f: "start_step", g: "reasoning", h: "source", i: "redacted_reasoning", j: "reasoning_signature", k: "file" };
  typeTag(a, "v4_" + (names[code] || "x"));
  if (code === "0") text(a, v);
  else if (code === "g") text(a, v, true);
  else if (code === "9" && v) addTool(a, v.toolName, v.args);
  else if (code === "b" && v) addTool(a, v.toolName);
  else if (code === "e" && v) { a.steps++; finish(a, v.finishReason); }
  else if (code === "d" && v) { finish(a, v.finishReason); if (v.usage) { usage(a, "input", v.usage.promptTokens); usage(a, "output", v.usage.completionTokens); } }
  else if (code === "h") a.sources++;
  else if (code === "3") a.errors++;
}

function finishAgg(a, meta) {
  for (const e of a.args.values()) {
    if (!e.name) continue;
    let args = null;
    try { args = e.text ? JSON.parse(e.text) : null; } catch (x) { args = null; }
    addTool(a, e.name, args);
  }
  a.args.clear();
  const ranked = Array.from(a.providers.entries()).sort((x, y) => y[1] - x[1]);
  if (!ranked.length) return null;
  const rec = {
    kind: "ai.stream", provider: ranked[0][0], frames: a.frames, frameTypes: Array.from(a.types),
    models: Array.from(a.models.values()), tools: Array.from(a.tools.values()).map((t) => ({ name: t.name, calls: Math.max(1, t.calls), argKeys: Array.from(t.argKeys) })),
    text: { deltas: a.textDeltas, chars: a.textChars },
  };
  if (a.reasoningDeltas || a.reasoning) rec.reasoning = { deltas: a.reasoningDeltas, chars: a.reasoningChars };
  if (a.sources) rec.sources = a.sources;
  if (a.finish.size) rec.finish = Array.from(a.finish);
  if (Object.keys(a.usage).length) rec.usage = a.usage;
  if (a.steps) rec.steps = a.steps;
  if (a.errors) rec.errors = a.errors;
  if (a.systemFingerprint) rec.systemFingerprint = true;
  if (ranked.length > 1) rec.otherFormats = ranked.slice(1).map((x) => x[0]);
  const hdr = meta && (C.headerOf(meta, "x-vercel-ai-ui-message-stream") || C.headerOf(meta, "x-vercel-ai-data-stream"));
  if (hdr && /^v\d{1,2}$/.test(hdr.trim())) rec.sdkHeader = hdr.trim();
  // CONFIRMED-grade structure: two or more distinct frame types of one format.
  rec.structural = rec.frameTypes.length >= 2;
  return rec;
}

function decode(input, ctx) {
  const meta = input.meta || {};
  const raw = input.text != null ? String(input.text) : input.buf ? input.buf.toString("utf-8") : "";
  const a = newAgg();
  if (ctx.transport === "ws-text") {
    // One EventSource message: emit once per provider / frame type (state dedupe).
    const st = ctx.state || { seen: {} };
    frame(a, C.jsonParse(raw, ctx.budget), meta.event);
    const r = finishAgg(a, meta);
    if (!r) return { records: [], state: st };
    const key = r.provider + "|" + r.frameTypes.join(",") + "|" + r.tools.map((t) => t.name).join(",") + "|" + r.models.map(C.modelString).join(",");
    st.seen[r.provider] = (st.seen[r.provider] || 0) + 1;
    if (st.seenKeys && st.seenKeys.includes(key)) return { records: [], state: st };
    st.seenKeys = (st.seenKeys || []).concat(key).slice(-200);
    r.via = "eventsource";
    return { records: [r], state: st, stats: { units: 1 } };
  }
  if (!/event-stream|ndjson|jsonl|text\/plain/i.test(meta.mime || "") && !C.headerOf(meta, "x-vercel-ai-data-stream") && !C.headerOf(meta, "x-vercel-ai-ui-message-stream")) return { records: [] };
  ctx.budget.take(Math.ceil(raw.length / 8) + 1);
  const lines = raw.split(/\r?\n/);
  let ev = null;
  for (const line of lines.slice(0, 50000)) {
    if (!line) { ev = null; continue; }
    if (line.startsWith("event:")) { ev = line.slice(6).trim(); continue; }
    if (line.startsWith("data:")) { const d = line.slice(5).trim(); if (d && d !== "[DONE]") frame(a, C.jsonParse(d, ctx.budget), ev); continue; }
    const m = /^([0-9a-k]):(.*)$/.exec(line);
    if (m && /text\/plain|x-vercel/i.test((meta.mime || "") + (C.headerOf(meta, "x-vercel-ai-data-stream") ? " x-vercel" : ""))) { v4Line(a, m[1], C.jsonParse(m[2], ctx.budget)); continue; }
    if (/^\s*\{/.test(line)) frame(a, C.jsonParse(line, ctx.budget), null); // NDJSON
  }
  const r = finishAgg(a, meta);
  return { records: r ? [r] : [], stats: { units: a.frames } };
}

module.exports = { id: "ai-stream", version: 1, transports: ["sse", "http-body", "ws-text"], sniff, decode };
