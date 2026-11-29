"use strict";

// Hostile page (tamper.rsfix.test): sabotages the main-world DOM APIs the
// v1 scan relied on, asks for browser permissions and triggers a download.
// The isolated-world DOM scan must still see the real DOM; permissions must
// be denied and the download cancelled - each recorded as evidence.

const { html, send } = require("../server");

module.exports = {
  hosts: ["tamper.rsfix.test"],
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    if (p === "/") {
      return html(res, `<!doctype html><html><head><title>Tamper fixture</title></head><body>
<div class="paywall-overlay" style="position:fixed;top:0;left:0;right:0;height:80vh;z-index:5000">Subscribe to continue</div>
<article class="premium-content"><p>Teaser paragraph.</p></article>
<nav><a href="/account">My account</a> <a href="/logout">Log out</a></nav>
<script>
  // Sabotage main-world APIs (an isolated world is unaffected).
  Array.from = function () { return []; };
  Document.prototype.querySelectorAll = function () { return []; };
  Element.prototype.querySelectorAll = function () { return []; };
  window.getComputedStyle = function () { return {}; };
  JSON.stringify = function () { return "{}"; };
  try { navigator.geolocation.getCurrentPosition(function () {}, function () {}); } catch (e) {}
  try { Notification.requestPermission(); } catch (e) {}
  try { navigator.mediaDevices && navigator.mediaDevices.getUserMedia({ audio: true }).catch(function () {}); } catch (e) {}
  var f = document.createElement("iframe"); f.src = "/report.zip"; document.body.appendChild(f);
</script></body></html>`);
    }
    if (p === "/report.zip") return send(res, 200, "application/zip", Buffer.from("PK\x03\x04fake"), { "content-disposition": "attachment; filename=report.zip" });
    if (p === "/logout" || p === "/account") return send(res, 200, "text/plain", "should not be requested");
    return send(res, 404, "text/plain", "not found");
  },
};
