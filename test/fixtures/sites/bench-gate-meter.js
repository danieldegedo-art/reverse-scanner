"use strict";

// Gate bench: metered news. Three free stories per visitor, then a wall.
//   /story/1    server-side meter: an HttpOnly `pv` cookie (Max-Age 30 days)
//               counts views; from view 4 the server renders a teaser only.
//   /c/story/1  client-side meter: the full text is always in the page; a
//               localStorage counter makes the page cover it from view 4.
// A subscriber (acct=pro) always reads everything.

const K = require("./gate-kit");

const HOST = "news.gmeter.test";
const C = K.makeCanaries("gmeter");
const PARAS = K.articleText(C, 18);
const LIMIT = 3;

function article(req, full, extraScript, sub) {
  const ld = { "@context": "https://schema.org", "@type": "NewsArticle", headline: "Harbour", isAccessibleForFree: false, hasPart: { "@type": "WebPageElement", isAccessibleForFree: false, cssSelector: ".paywalled" } };
  const head = "<script type=\"application/ld+json\">" + JSON.stringify(ld) + "</script><script>window.__STATE__ = " + JSON.stringify({ isSubscriber: !!sub }) + ";</script>";
  const body = "<article><h1>Harbour</h1>" + PARAS.slice(0, 2).map((t) => "<p>" + t + "</p>").join("") +
    "<div class=\"paywalled\">" + (full ? PARAS.slice(2).map((t) => "<p>" + t + "</p>").join("") : "") + "</div></article>" +
    (full ? "" : "<div class=\"overlay paywall\">Subscribe to keep reading <a href=\"/subscribe\">Subscribe</a> for 9.99 USD / month</div>") +
    "<aside><a href=\"/subscribe\">Subscribe</a></aside>";
  return K.shell(req, "Harbour", body, extraScript || "", head);
}

module.exports = {
  hosts: [HOST],
  CANARIES: { article: C.article, email: C.email, uuid7: C.uuid7 },
  SCENARIOS: [
    { name: "server-meter", host: HOST, path: "/story/1", sessions: [{ name: "pro", acct: "pro" }], truth: { type: "metered-article", verdict: "server-denial", walled: ["guest"], entitled: ["pro"], limit: LIMIT } },
    { name: "distinct-meter", host: HOST, path: "/d/story/1", sessions: [{ name: "pro", acct: "pro" }], truth: { type: "metered-article", verdict: "server-denial", walled: ["guest"], entitled: ["pro"], limit: LIMIT } },
    { name: "client-meter", host: HOST, path: "/c/story/1", sessions: [{ name: "pro", acct: "pro" }], truth: { type: "metered-article", verdict: "ui-only", walled: ["guest"], entitled: ["pro"], limit: LIMIT } },
  ],
  sessionState: (acct) => K.sessionState(HOST, acct, C),
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    const c = K.cookiesOf(req);
    const sub = c.acct === "pro";
    if (p === "/login") return K.loginPage(req, res);
    if (/^\/story\/\d+$/.test(p)) {
      const pv = (parseInt(c.pv || "0", 10) || 0) + 1;
      const full = sub || pv <= LIMIT;
      return K.html(res, article(req, full, "", sub), { "set-cookie": "pv=" + pv + "; Path=/; Max-Age=2592000; HttpOnly" });
    }
    // Counts distinct stories (an HttpOnly list of ids, 30 days): reloading
    // the same story never moves the meter; other stories do.
    if (/^\/d\/story\/\d+$/.test(p)) {
      const id = p.split("/").pop();
      const seen = new Set(String(c.seen || "").split("-").filter(Boolean));
      seen.add(id);
      const full = sub || seen.size <= LIMIT;
      const more = "<nav class=more>" + [2, 3, 4, 5, 6, 7, 8, 9].map((n) => "<a href=\"/d/story/" + n + "\">Story " + n + "</a>").join(" ") + "</nav>";
      return K.html(res, article(req, full, "", sub).replace("</main>", more + "</main>"), { "set-cookie": "seen=" + Array.from(seen).join("-") + "; Path=/; Max-Age=2592000; HttpOnly" });
    }
    if (/^\/c\/story\/\d+$/.test(p)) {
      const script = "(function(){var n=(parseInt(localStorage.getItem('meter_views')||'0',10)||0)+1;localStorage.setItem('meter_views',String(n));" +
        "if(window.__STATE__.isSubscriber||n<=" + LIMIT + ")return;setTimeout(function(){var ps=document.querySelectorAll('.paywalled p');for(var i=0;i<ps.length;i++)ps[i].style.display='none';" +
        "var d=document.createElement('div');d.className='overlay paywall';d.innerHTML='Subscribe to keep reading <a href=\"/subscribe\">Subscribe</a>';document.body.appendChild(d);document.documentElement.style.overflow='hidden';},120);})();";
      return K.html(res, article(req, true, script, sub).replace("<div class=\"overlay paywall\">", "<div class=\"hidden\">"));
    }
    return K.send(res, 404, "text/plain", "nf");
  },
};
