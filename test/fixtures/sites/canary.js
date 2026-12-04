"use strict";

// v3 M0d canary site: unique fake personal data and secrets in every channel
// a page can use. Personal data is served only with the session cookie (as a
// real account page would); the guest sees a generic page. The e2e canary
// sweep proves none of it reaches any file the scanner writes.

const { html, json, js, send, wsAccept } = require("../server");
const { makeCanaries } = require("../../lib/canary");

const C = makeCanaries("m0d");
const SESSION_COOKIE = "sid";
const SESSION_VALUE = "s" + "1".repeat(31);

const esc = (s) => JSON.stringify(s);
const cookiesOf = (req) => Object.fromEntries(String(req.headers.cookie || "").split(/;\s*/).filter(Boolean).map((x) => { const i = x.indexOf("="); return [x.slice(0, i), x.slice(i + 1)]; }));

module.exports = {
  hosts: ["acct.rscanary.test"],
  CANARIES: C,
  sessionState() {
    return { version: 2, savedAt: "2026-01-01T00:00:00.000Z", cookies: [{ name: SESSION_COOKIE, value: SESSION_VALUE, domain: "acct.rscanary.test", hostOnly: true, path: "/", expires: Math.round(Date.now() / 1000) + 86400, secure: false, httpOnly: true, sameSite: "lax" }], origins: [] };
  },
  upgrade(req, socket) {
    const authed = cookiesOf(req)[SESSION_COOKIE] === SESSION_VALUE;
    const ws = wsAccept(req, socket, () => {});
    if (authed) setTimeout(() => {
      ws.send(JSON.stringify({ [C.email]: { unread: 3 } }));
      ws.send(JSON.stringify({ type: "profile", email: C.email, phone: C.phone, token: C.jwt }));
    }, 100);
  },
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    const authed = cookiesOf(req)[SESSION_COOKIE] === SESSION_VALUE;
    if (p === "/account") {
      if (!authed) return html(res, `<!doctype html><html><head><title>Sign in</title></head><body><h1>Sign in</h1><a href="/login">Log in</a></body></html>`);
      const gqlVars = encodeURIComponent(JSON.stringify({ email: C.email, first: 10 }));
      return html(res, `<!doctype html><html><head><title>Hi ${C.personName} - ${C.email}</title>
<meta name="description" content="Profile of ${C.personName} (${C.email})"></head><body>
<nav><a href="/account" class="account-menu">Hi, ${C.personName.split(" ")[0]} &#9662;</a> <a href="/logout">Log out</a> <a href="/u/${C.username}">${C.handle}</a></nav>
<h1>Welcome back ${C.personName}</h1>
<article class="paywall-content"><p>${C.article}.</p></article>
<iframe src="/frame" title="Account of ${C.personName}"></iframe>
<script>
  var cfg = { stripe: ${esc(C.stripeKey.slice(0, 9))} + ${esc(C.stripeKey.slice(9))} };
  localStorage.setItem("profile", JSON.stringify({ email: ${esc(C.email)}, name: ${esc(C.personName)} }));
  localStorage.setItem("auth", ${esc(C.jwt)});
  sessionStorage.setItem("card", ${esc(C.card)});
  console.log("user " + ${esc(C.email)} + " " + ${esc(C.personName)} + " tel " + ${esc(C.phone)} + " card " + ${esc(C.card)});
  setTimeout(() => alert("Signed in as " + ${esc(C.email)} + " (" + ${esc(C.personName)} + ")"), 150);
  fetch("/api/u/" + encodeURIComponent(${esc(C.email)}) + "/profile?ref=" + ${esc(C.card)} + "&q=" + encodeURIComponent(${esc(C.search)}) + "&oid=" + ${esc(C.objectId)}, { headers: { "x-user-email": ${esc(C.email)} } });
  fetch("/api/" + encodeURIComponent(${esc(C.handle)}) + "/feed");
  fetch("/api/lookup/" + encodeURIComponent(${esc(C.phone)}));
  fetch("/api/orders/" + ${esc(C.uuid7)});
  fetch("/api/users/" + ${esc(C.username)});
  fetch("/graphql?operationName=Me&variables=${gqlVars}");
  fetch("/api/profile", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: ${esc(C.email)}, card: ${esc(C.card)}, phone: ${esc(C.phone)}, iban: ${esc(C.iban)} }) });
  fetch("/api/note", { method: "POST", headers: { "content-type": "text/plain" }, body: ${esc(C.shortEmail)} + " " + ${esc(C.search)} });
  const ws = new WebSocket("ws://" + location.host + "/ws"); ws.onopen = () => ws.send(JSON.stringify({ hello: ${esc(C.email)} }));
  new EventSource("/events");
  // v3 M4 channels: GraphQL POST literals + variables, PostgREST filter values,
  // a Next.js router state tree header, an AI SSE stream.
  fetch("/graphql", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ operationName: "UpdateMe", query: "mutation UpdateMe($p: String) { updateMe(email: " + JSON.stringify(${esc(C.email)}) + ", phone: $p) { ok } }", variables: { p: ${esc(C.phone)} } }) });
  fetch("/rest/v1/profiles?select=id,email&email=eq." + encodeURIComponent(${esc(C.email)}) + "&or=(handle.eq." + ${esc(C.username)} + ",phone.eq." + encodeURIComponent(${esc(C.phone)}) + ")", { headers: { "next-router-state-tree": encodeURIComponent(JSON.stringify(["", { children: ["u", { children: [["handle", ${esc(C.username)}, "d"], { children: ["__PAGE__?" + JSON.stringify({ q: ${esc(C.search)} }), {}] }] }] }, null, null, true])) } });
  fetch("/api/chat-stream", { method: "POST" }).then((r) => r.text());
  fetch("/sdk/evalx/env-canary/contexts/" + btoa(${esc(C.email)})).then((r) => r.text());
</script>
<script src="/api/user.js?callback=cb"></script>
<script src="/static/acct-app.js"></script>
</body></html>`, { "set-cookie": ["prefs=" + Buffer.from(C.email).toString("base64") + "; Path=/", "tok=" + encodeURIComponent(C.email) + "; Path=/; SameSite=None"], "x-user": C.email });
    }
    if (p === "/frame") return html(res, `<!doctype html><html><head><title>${authed ? C.personName : "frame"}</title></head><body>${authed ? C.shortEmail : ""}</body></html>`);
    if (/^\/api\/u\/[^/]+\/profile$/.test(p)) {
      if (!authed) return json(res, { error: "login_required" }, 401);
      return json(res, { id: C.uuid7, oid: C.objectId, email: C.email, name: C.personName, phone: C.phone, iban: C.iban, handle: C.handle, bio: C.article, contacts: { [C.email]: { since: 2020 }, [C.shortEmail]: { since: 2021 } } }, 200, { "x-user": C.email, "cache-control": "private, no-store",
        // M7 edge-header channel: ids and free text in edge / trace headers are decoded to shapes only.
        "x-request-id": C.uuid7, traceparent: "00-" + C.objectId + "00000000-00f067aa0ba902b7-01", "server-timing": "app;dur=3;desc=\"" + C.email + "\", db;desc=\"" + C.personName + "\"", etag: "\"" + C.objectId + "\"" });
    }
    // v3 M5 channel: per-user request code in a script BODY (never executed),
    // so the AST stage (rs.jsintel) folds canary values into its templates.
    if (p === "/static/acct-app.js") return js(res, authed ? `function neverCalled(){
  fetch("/api/u/" + encodeURIComponent(${esc(C.email)}) + "/profile?ref=" + ${esc(C.card)}, { method: "POST", body: JSON.stringify({ email: ${esc(C.email)}, iban: ${esc(C.iban)} }) });
  fetch("/api/" + ${esc(C.handle)} + "/feed"); fetch("/api/lookup/" + ${esc(C.phone)}); fetch("/api/orders/" + ${esc(C.uuid7)});
  var c = axios.create({ baseURL: "https://api.rscanary.test/" + ${esc(C.username)} }); c.get("/v1/" + ${esc(C.objectId)});
  var d = { url: "/api/tokens/" + ${esc(C.jwt)}, method: "GET", query: { token: ${esc(C.stripeKey)} } };
  const Q = \`query Me($e: String = ${esc(C.email)}) { me(email: ${esc(C.email)}, name: ${esc(C.personName)}) { id } }\`;
}` : "function neverCalled(){}", { "cache-control": "private" });
    if (p === "/api/user.js") return js(res, "cb(" + JSON.stringify({ email: authed ? C.email : null, name: authed ? C.personName : null }) + ");", { "cache-control": "private" });
    if (p === "/graphql") return json(res, { data: { me: authed ? { email: C.email, name: C.personName } : null } });
    if (p === "/events") {
      res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-store" });
      res.write("event: profile\ndata: " + JSON.stringify({ email: authed ? C.email : null, phone: authed ? C.phone : null }) + "\n\n");
      setTimeout(() => { try { res.end(); } catch (e) {} }, 300);
      return;
    }
    if (p === "/rest/v1/profiles") return json(res, authed ? [{ id: C.uuid7, email: C.email }] : [], 200, { "content-range": "0-0/1" });
    // M8 flags channel: string flag values and targeting payloads are personal here.
    if (/^\/sdk\/evalx\//.test(p)) return json(res, { "welcome-banner": { value: authed ? C.personName : "Hi", variation: 1 }, "plan-label": { value: authed ? C.email : "free", variation: 0 }, "limits": { value: { owner: authed ? C.email : null, n: 3 }, variation: 2 }, "premium": { value: !!authed, variation: authed ? 1 : 0 } });
    if (p === "/api/chat-stream") return send(res, 200, "text/event-stream", ['{"type":"start"}', '{"type":"text-delta","id":"t","delta":' + esc(authed ? C.article : "hi") + "}", '{"type":"tool-input-available","toolCallId":"c","toolName":"lookupUser","input":{"email":' + esc(authed ? C.email : "") + "}}", '{"type":"finish"}'].map((d) => "data: " + d + "\n\n").join(""), { "x-vercel-ai-ui-message-stream": "v1" });
    if (p.startsWith("/api/")) return json(res, { ok: true, echo: authed ? C.username : null }, 200, { "cache-control": "no-store" });
    if (p === "/logout" || p === "/login") return html(res, "<!doctype html><title>x</title>");
    return send(res, 404, "text/plain", "not found");
  },
};
