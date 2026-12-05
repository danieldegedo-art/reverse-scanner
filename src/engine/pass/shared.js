"use strict";

// Pass module: constants and small helpers shared by the pass modules (v3 M2
// pass split): body MIME classes, isolated-world ids, caps, the clean user
// agent and loadWithTimeout.

const { app } = require("electron");

const SCAN_WORLD_ID = 1001;
// isolated world for the structural DOM scan (999 = preload, 0 = page)
const MAX_POPUPS = 3;
const MAX_FRAME_SCANS = 12;
const MAX_WS_FRAMES_SCANNED = 400;
const MAX_CONSOLE = 300;
const TEXT_MIME = /(javascript|json|html|xml|css|text\/|ecmascript|graphql|x-component)/i;
// Binary API payloads (protobuf / gRPC-web / Connect / MessagePack / CBOR /
// multipart). Captured as bytes for hashing and size now; the protocol
// decoders (v3 M4) consume them in memory. Never stored.
const WASM_MIME = /application\/wasm/i;
const isWasmRec = (rec) => WASM_MIME.test(rec.mimeType || "") || (/\.wasm(\?|$)/i.test(rec.url || "") && /^(application\/octet-stream|binary\/octet-stream|)$/i.test(rec.mimeType || ""));
const BIN_API_MIME = /(grpc|protobuf|x-protobuf|\/proto\b|msgpack|cbor|bson|avro|thrift|x-java-serialized|hessian|multipart\/mixed|x-gwt-rpc|connect\+proto)/i;
// Streaming responses read chunk by chunk with Network.streamResourceContent.
const STREAM_MIME = /(text\/event-stream|x-ndjson|application\/jsonl|application\/json-seq|text\/x-component|multipart\/mixed|grpc-web)/i;
// Which raw request URLs go to the worker's secret scan. Parameter NAMES are
// tested on a parsed URL (linear); data:/blob: URLs are reported as a length
// only and never scanned on the main thread (a quadratic regex over a 400 KB
// data: URL froze the main process for 10 s).
// Stock Chromium user agent: the app name/version and Electron tokens are
// stripped (anti-bot and paywall vendors would see them otherwise).
function cleanUserAgent() {
  const esc = (x) => String(x).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  let ua = app.userAgentFallback || "";
  ua = ua.replace(/\sElectron\/\S+/, "").replace(new RegExp("\\s" + esc(app.getName()) + "\\/\\S+"), "").replace(/\sreverse-scanner\/\S+/, "");
  return ua.replace(/\s{2,}/g, " ").trim();
}
function loadWithTimeout(win, url, ms) {
  return new Promise((resolve) => {
    let done = false, timer = null;
    const finish = (res) => { if (!done) { done = true; cleanup(); resolve(res); } };
    const onFail = (_e, errorCode, errorDesc, validatedURL, isMainFrame) => {
      if (isMainFrame && errorCode !== -3 /* ABORTED */) finish({ ok: false, error: errorDesc + " (" + errorCode + ")" });
    };
    const onStop = () => finish({ ok: true });
    function cleanup() {
      clearTimeout(timer);
      try { win.webContents.removeListener("did-fail-load", onFail); } catch (e) {}
      try { win.webContents.removeListener("did-finish-load", onStop); } catch (e) {}
    }
    win.webContents.on("did-fail-load", onFail);
    win.webContents.on("did-finish-load", onStop);
    win.webContents.loadURL(url).then(() => finish({ ok: true })).catch((e) => finish({ ok: false, error: e.message }));
    timer = setTimeout(() => finish({ ok: true, timedOut: true }), ms);
  });
}
// Isolated-world read of both storage areas (raw values, reduced at once).
const STORAGE_READ_SOURCE = `(() => { const out = []; for (const [area, st] of [["localStorage", localStorage], ["sessionStorage", sessionStorage]]) { try { for (let i = 0; i < st.length && out.length < 300; i++) { const k = st.key(i); out.push({ area, key: k, value: String(st.getItem(k)).slice(0, 4096) }); } } catch (e) {} } return out; })()
//# sourceURL=__rs_scanner__/storage-read.js`;

module.exports = { SCAN_WORLD_ID, MAX_POPUPS, MAX_FRAME_SCANS, MAX_WS_FRAMES_SCANNED, MAX_CONSOLE, TEXT_MIME, WASM_MIME, isWasmRec, BIN_API_MIME, STREAM_MIME, cleanUserAgent, loadWithTimeout, STORAGE_READ_SOURCE };
