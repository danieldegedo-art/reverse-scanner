"use strict";

// M1 capture-correctness fixture (flow.rsfix.test).
//
//  /start            302 -> /article        main-frame redirect chain
//  /article          the page:
//    - same-site iframe /missing (404)      must not overwrite the main status
//    - XHR /api/hop 302 -> /api/final       subresource redirect hop kept
//    - fetch /api/entitlements -> 403 JSON  4xx body captured (keys reported)
//    - EventSource /api/stream (never ends) must not block settle
//    - text/plain POST of a raw token       must never become a printed "key"
//    - window.open()                        denied and recorded
//    - links/iframes/forms with tokens      URLs redacted in the report
//  /static/bundle.js two fake Stripe keys sharing one mask (assembled here at
//                    runtime) + an inline data: source map with a fake token
//  /static/app2.js   SourceMap response header -> /maps/app2.js.map
//  /static/style.css /*# sourceMappingURL=style.css.map */
//
// SECRETS exposes the runtime-assembled fake values so tests can assert that
// none of them ever appears in any output.

const { html, json, send } = require("../server");

const J = (...p) => p.join("");
const SECRETS = {
  stripeA: J("sk", "_live_", "FIXa1111bbbb2222cccc3333zz"),
  stripeB: J("sk", "_live_", "FIXa9999yyyy8888wwww7777zz"), // no "xxxx": M7 treats it as placeholder text
  ghInMap: J("gh", "p_", "FIXT0KEN00000000000000000000000000ab"),
  ghInHeaderMap: J("gh", "p_", "FIXH3ADER0000000000000000000000000cd"),
  oauthCode: J("4/0FIX", "oauthCode1234567890abcdef"),
  magicToken: J("Mg1cL1nk", "Tok3nFIXabcdefghijklmn"),
  postedToken: Buffer.from(J("raw-posted-", "token-value-FIX-1234567")).toString("base64"),
  iframeToken: J("ifr4meT0k3n", "FIXzyxwvutsrq"),
  formToken: J("f0rmT0k3n", "FIXponmlkjihg"),
};

const inlineMap = () => {
  const map = { version: 3, sources: ["webpack://app/src/config.js"], sourcesContent: ["export const ghToken = '" + SECRETS.ghInMap + "';\n"], mappings: "" };
  return "data:application/json;base64," + Buffer.from(JSON.stringify(map)).toString("base64");
};

function page(ctx) {
  return `<!doctype html><html><head><meta charset="utf-8"><title>Flow fixture</title>
<link rel="stylesheet" href="/static/style.css"></head><body>
<h1>Flow fixture</h1>
<p>Some text for the flow fixture article body.</p>
<a href="/callback?code=${encodeURIComponent(SECRETS.oauthCode)}&page=2">callback</a>
<a href="/login/magic/${SECRETS.magicToken}">magic</a>
<iframe src="/missing" title="same-site 404"></iframe>
<iframe src="/embed?token=${SECRETS.iframeToken}" title="token iframe"></iframe>
<form method="post" action="/subscribe?token=${SECRETS.formToken}"><input name="email"></form>
<script src="/static/bundle.js"></script>
<script src="/static/app2.js"></script>
<script>
  var x = new XMLHttpRequest(); x.open("GET", "/api/hop"); x.send();
  fetch("/api/entitlements?articleId=42").then(function (r) { return r.text(); });
  fetch("/api/beacon", { method: "POST", headers: { "content-type": "text/plain" }, body: ${JSON.stringify(SECRETS.postedToken)} });
  try { new EventSource("/api/stream"); } catch (e) {}
  window.open("/popup-target", "_blank");
</script>
</body></html>`;
}

module.exports = {
  hosts: ["flow.rsfix.test"],
  SECRETS,
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    if (p === "/start") { res.writeHead(302, { location: "/article" }); return res.end(); }
    if (p === "/article") return html(res, page(ctx));
    if (p === "/missing") return send(res, 404, "text/html", "<p>not here</p>");
    if (p === "/embed") return html(res, "<p>embed</p>");
    if (p === "/api/hop") { res.writeHead(302, { location: "/api/final" }); return res.end(); }
    if (p === "/api/final") return json(res, { ok: true, step: "final" });
    if (p === "/api/entitlements") return json(res, { error: "forbidden", reason: "no_subscription", upgradeUrl: "/pricing" }, 403);
    if (p === "/api/beacon") { res.writeHead(204); return res.end(); }
    if (p === "/api/stream") {
      res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-store" });
      res.write("data: hello\n\n");
      const iv = setInterval(() => { try { res.write(": keepalive\n\n"); } catch (e) {} }, 1000);
      iv.unref();
      req.on("close", () => clearInterval(iv));
      return; // never ends
    }
    if (p === "/static/bundle.js") {
      return send(res, 200, "application/javascript",
        'var cfgA = "' + SECRETS.stripeA + '";\nvar cfgB = "' + SECRETS.stripeB + '";\nconsole.log(cfgA.length + cfgB.length);\n' +
        "//# sourceMappingURL=" + inlineMap() + "\n");
    }
    if (p === "/static/app2.js") return send(res, 200, "application/javascript", "window.app2 = 1;\n", { SourceMap: "/maps/app2.js.map" });
    if (p === "/maps/app2.js.map") {
      return json(res, { version: 3, sources: ["webpack://app/src/secret.js"], sourcesContent: ["const t = '" + SECRETS.ghInHeaderMap + "';"], mappings: "" });
    }
    if (p === "/static/style.css") return send(res, 200, "text/css", "body{color:#111}\n/*# sourceMappingURL=style.css.map */\n");
    if (p === "/static/style.css.map") return json(res, { version: 3, sources: ["src/style.scss"], sourcesContent: ["body { color: #111; }"], mappings: "" });
    if (p === "/popup-target" || p === "/subscribe" || p === "/callback" || p.startsWith("/login/")) return send(res, 200, "text/plain", "should not be requested");
    return send(res, 404, "text/plain", "not found");
  },
};
