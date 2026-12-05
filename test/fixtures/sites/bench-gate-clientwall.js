"use strict";

// Gate bench: client-side-only walls.
//   /post/a  the full text is in every visitor's page; an inline script
//            covers it for anyone whose page data says they are not a
//            subscriber (UI-only: the content reached the browser).
//   /post/b  a single-page app: the page holds `subscription.tier` and only
//            fetches the body when it says "pro" (client-side entitlement;
//            whether the server would refuse is never tested).

const K = require("./gate-kit");

const HOST = "blog.gclient.test";
const C = K.makeCanaries("gclient");
const PARAS = K.articleText(C, 16);

module.exports = {
  hosts: [HOST],
  CANARIES: { article: C.article, email: C.email, personName: C.personName },
  SCENARIOS: [
    { name: "ui-only", host: HOST, path: "/post/a", sessions: [{ name: "pro", acct: "pro" }], truth: { type: "metered-article", verdict: "ui-only", walled: ["guest"], entitled: ["pro"] } },
    { name: "client-entitlement", host: HOST, path: "/post/b", sessions: [{ name: "pro", acct: "pro" }], truth: { type: "metered-article", verdict: "client-entitlement", walled: ["guest"], entitled: ["pro"] } },
  ],
  sessionState: (acct) => K.sessionState(HOST, acct, C),
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    const pro = K.acctOf(req) === "pro";
    const ld = "<script type=\"application/ld+json\">" + JSON.stringify({ "@context": "https://schema.org", "@type": "BlogPosting", headline: "Lanterns" }) + "</script>";
    if (p === "/login") return K.loginPage(req, res);
    if (p === "/post/a") {
      const state = "<script>window.__USER__ = " + JSON.stringify({ isSubscriber: pro, author: C.personName }) + ";</script>";
      const script = "if(!window.__USER__.isSubscriber){setTimeout(function(){var a=document.querySelectorAll('article p');for(var i=2;i<a.length;i++)a[i].classList.add('hidden');var d=document.createElement('div');d.className='overlay paywall';d.innerHTML='Members only. <a href=\"/subscribe\">Subscribe</a>';document.body.appendChild(d);},100);}";
      return K.html(res, K.shell(req, "Lanterns", "<article><h1>Lanterns</h1>" + PARAS.map((t) => "<p>" + t + "</p>").join("") + "</article>", script, ld + state));
    }
    if (p === "/post/b") {
      const state = "<script id=\"__APP_STATE__\" type=\"application/json\">" + JSON.stringify({ subscription: { tier: pro ? "pro" : "free" }, user: pro ? { email: C.email } : null }) + "</script>";
      const script = "var st=JSON.parse(document.getElementById('__APP_STATE__').textContent);var subscription=st.subscription;" +
        "if(subscription.tier === \"pro\"){fetch('/api/posts/b/body').then(function(r){return r.json();}).then(function(j){var a=document.querySelector('article');j.paragraphs.forEach(function(t){var p=document.createElement('p');p.textContent=t;a.appendChild(p);});});}" +
        "else{var d=document.createElement('div');d.className='overlay paywall';d.innerHTML='Subscribe to read the full story. <a href=\"/subscribe\">Subscribe</a> <a href=\"/pricing\">See plans</a>';document.body.appendChild(d);}";
      return K.html(res, K.shell(req, "Lanterns", "<article><h1>Lanterns</h1>" + PARAS.slice(0, 2).map((t) => "<p>" + t + "</p>").join("") + "</article>", script, ld + state));
    }
    if (p === "/api/posts/b/body") return K.json(res, { id: "b", paragraphs: PARAS.slice(2) });
    return K.send(res, 404, "text/plain", "nf");
  },
};
