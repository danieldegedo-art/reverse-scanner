"use strict";

// M4 capture-engine fixture (HTTPS): everything a real paywalled page does
// that v1 could not see. Secret-shaped values are assembled at runtime;
// SECRETS lists them so tests can prove none ever reaches disk.

const { html, json, send, wsAccept } = require("../server");

const J = (...p) => p.join("");
const SECRETS = {
  oopifKey: J("sk", "_live_", "OOPIF111aaaa2222bbbb3333cc"),   // in a cross-site iframe's API response
  wsKey: J("sk", "_live_", "WSOCK111aaaa2222bbbb3333cc"),      // in a WebSocket frame
  consoleGh: J("gh", "p_", "C0NS0LE" + "0".repeat(27) + "ab"),  // logged to the console (ghp_ + 36)
  evalKey: J("sk", "_live_", "EVALS111aaaa2222bbbb3333cc"),    // only ever exists inside eval'd code
  swKey: J("sk", "_live_", "SWONLY11aaaa2222bbbb3333cc"),      // only fetched by the service worker
  oopifInline: J("sk", "_live_", "OOPIFINL11aa2222bbbb3333cc"), // inline script inside the cross-site iframe
};
const frag = (v) => JSON.stringify(v.slice(0, 7)) + "+" + JSON.stringify(v.slice(7)); // split in page source

module.exports = {
  hosts: ["app.rsfix.test", "pay.rspay.test"],
  SECRETS,
  upgrade(req, socket, ctx) {
    if (ctx.url.pathname !== "/ws") return socket.destroy();
    const ws = wsAccept(req, socket, () => {});
    setTimeout(() => ws.send(JSON.stringify({ type: "entitlement", premium: false, token: SECRETS.wsKey })), 100);
  },
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    const o = (h) => ctx.origin(h, "https");
    if (ctx.host === "app.rsfix.test") {
      if (p === "/") {
        return html(res, `<!doctype html><html><head><title>Multi fixture</title></head><body>
<h1>Multi fixture</h1><article><p>Lead paragraph of the article.</p></article>
<a href="/logout">Log out</a>
<script>
  localStorage.setItem("meter_count", "3");
  setTimeout(() => localStorage.setItem("meter_count", "4"), 600);
  document.cookie = "meter=3; path=/; secure";
  console.log("debug token " + ${frag(SECRETS.consoleGh)});
  eval("var evalSecret = '" + ${frag(SECRETS.evalKey)} + "';");
  try { navigator.serviceWorker.register("/sw.js"); } catch (e) {}
  try { new Worker("/worker.js"); } catch (e) {}
  const ws = new WebSocket("wss://" + location.host + "/ws"); ws.onopen = () => ws.send(JSON.stringify({ hello: 1 }));
  new EventSource("/events");
  fetch("/api/big", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ plan: "pro", blob: "x".repeat(100000) }) });
  try { indexedDB.open("meterdb", 1); caches.open("v1"); } catch (e) {}
  history.pushState({}, "", "/subscribe?step=1");
  window.addEventListener("pagehide", () => navigator.sendBeacon("/beacon", "viewed"));
  setTimeout(() => {
    const d = document.createElement("div"); d.className = "paywall-modal";
    d.style.cssText = "position:fixed;top:0;left:0;width:100vw;height:100vh;z-index:9999;background:#fff";
    document.body.appendChild(d); document.body.style.overflow = "hidden";
  }, 1000);
  window.open("${o("pay.rspay.test")}/popup", "_blank");
  setTimeout(() => alert("hello"), 200);
</script>
<iframe src="${o("pay.rspay.test")}/elements" title="payment"></iframe>
<script>fetch("/api/early");</script></body></html>`, { "set-cookie": ["srv_meter=1; Path=/; Secure; HttpOnly; SameSite=Lax", "bad=1; Path=/; SameSite=None"] });
      }
      if (p === "/sw.js") return send(res, 200, "application/javascript", "self.addEventListener('install', (e) => { e.waitUntil(fetch('/sw-only.json').then((r) => r.text())); self.skipWaiting(); }); self.addEventListener('activate', () => self.clients.claim());");
      if (p === "/sw-only.json") return json(res, { cfg: "sw", key: SECRETS.swKey });
      if (p === "/worker.js") return send(res, 200, "application/javascript", "fetch('/worker-data.json').then((r) => r.json()).then((d) => postMessage(d));");
      if (p === "/worker-data.json") return json(res, { worker: true, items: [1, 2, 3] });
      if (p === "/events") {
        res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-store" });
        let n = 0; const iv = setInterval(() => { try { res.write("data: " + JSON.stringify({ meter: ++n }) + "\n\n"); } catch (e) {} if (n >= 3) clearInterval(iv); }, 150);
        iv.unref(); return;
      }
      if (p === "/api/big" || p === "/api/early") return json(res, { ok: true });
      if (p === "/beacon") { res.writeHead(204); return res.end(); }
      if (p === "/subscribe" || p === "/logout") return send(res, 200, "text/plain", "should not be requested");
    }
    if (ctx.host === "pay.rspay.test") {
      if (p === "/elements") return html(res, `<!doctype html><html><body><form><input name="cardnumber" autocomplete="cc-number"><input name="exp" autocomplete="cc-exp"></form>
<script>var pspConfig = { key: "${SECRETS.oopifInline}" }; fetch("/api/intent").then((r) => r.json());</script></body></html>`);
      if (p === "/api/intent") return json(res, { id: "pi_123", client_secret: "pi_123_secret_abc", server_key: SECRETS.oopifKey });
      if (p === "/popup") return html(res, `<!doctype html><html><body><p>PSP popup</p><script>fetch("/api/popup-data").then((r) => r.json());</script></body></html>`);
      if (p === "/api/popup-data") return json(res, { popup: true });
    }
    return send(res, 404, "text/plain", "not found");
  },
};
