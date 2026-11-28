"use strict";

// Cookie-restore fidelity fixture (HTTPS).
//
// https://news.rsfix.test/account   top-level page; embeds
//    <img src="https://sub.news.rsfix.test/pixel.gif">   (subdomain: must get the
//        domain cookie only - never host-only or __Host- cookies)
//    <iframe src="https://shop.rspay.test/embed">        (cross-site frame) which
//        embeds <iframe src="https://news.rsfix.test/frame"> - a cross-site
//        context: only the SameSite=None cookie may be sent there
//
// sessionState() returns a saved Session State in the format the app writes.

const { html, send } = require("../server");

function sessionState(nowSec) {
  const future = Math.round((nowSec || Date.now() / 1000) + 86400);
  return {
    version: 2,
    savedAt: "2026-01-01T00:00:00.000Z",
    cookies: [
      { name: "__Host-sid", value: "hostsid1", domain: "news.rsfix.test", hostOnly: true, path: "/", expires: future, httpOnly: true, secure: true, sameSite: "lax" },
      { name: "hostonly", value: "h1", domain: "news.rsfix.test", hostOnly: true, path: "/", expires: future, httpOnly: false, secure: true, sameSite: "lax" },
      { name: "dom", value: "d1", domain: ".rsfix.test", hostOnly: false, path: "/", expires: future, httpOnly: false, secure: true, sameSite: "lax" },
      { name: "cross", value: "c1", domain: "news.rsfix.test", hostOnly: true, path: "/", expires: future, httpOnly: true, secure: true, sameSite: "no_restriction" },
      { name: "stale", value: "s1", domain: "news.rsfix.test", hostOnly: true, path: "/", expires: 1000, httpOnly: false, secure: true, sameSite: "lax" },
    ],
    origins: [],
  };
}

const PIXEL = Buffer.from("R0lGODlhAQABAAAAACw=", "base64");

module.exports = {
  hosts: ["news.rsfix.test", "sub.news.rsfix.test", "shop.rspay.test"],
  sessionState,
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    const https = (h, path) => ctx.origin(h, "https") + path;
    if (ctx.host === "news.rsfix.test" && p === "/account") {
      return html(res, `<!doctype html><html><head><title>Account</title></head><body>
<h1>Account</h1><p>Your account page.</p>
<img src="${https("sub.news.rsfix.test", "/pixel.gif")}" alt="">
<iframe src="${https("shop.rspay.test", "/embed")}" title="shop"></iframe>
</body></html>`);
    }
    if (ctx.host === "news.rsfix.test" && p === "/frame") return html(res, "<p>frame</p>");
    if (ctx.host === "shop.rspay.test" && p === "/embed") {
      return html(res, `<!doctype html><html><body><p>shop embed</p><iframe src="${https("news.rsfix.test", "/frame")}"></iframe></body></html>`);
    }
    if (ctx.host === "sub.news.rsfix.test" && p === "/pixel.gif") return send(res, 200, "image/gif", PIXEL);
    return send(res, 404, "text/plain", "not found");
  },
};
