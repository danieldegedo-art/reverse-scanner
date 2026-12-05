"use strict";

// Gate bench: AI model-access wall.
//   /chat   /api/models marks the large model locked for the free plan; the
//           page greys it out and chats with the small model (the server
//           decided; the page enforces).
//   /chat2  the page reuses the last chosen model (the large one); the
//           server answers the free account 403 "model_not_in_plan".

const K = require("./gate-kit");

const HOST = "chat.gai.test";
const C = K.makeCanaries("gai");

const MODELS = (acct) => ({ models: [{ id: "m-small", name: "Small", locked: false }, { id: "m-large", name: "Large", locked: acct !== "pro", requiredPlan: "pro" }] });
const CHAT = (model) => "fetch('/api/chat',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({model:" + model + ",messages:[{role:'user',content:'hello'}]})})";

module.exports = {
  hosts: [HOST],
  CANARIES: { email: C.email, personName: C.personName, search: C.search },
  SCENARIOS: [
    { name: "model-decision", host: HOST, path: "/chat", sessions: [{ name: "free", acct: "free" }, { name: "pro", acct: "pro" }], truth: { type: "ai-model", verdict: "server-decision", walled: ["free"], entitled: ["pro"] } },
    { name: "model-denial", host: HOST, path: "/chat2", sessions: [{ name: "free", acct: "free" }, { name: "pro", acct: "pro" }], truth: { type: "ai-model", verdict: "server-denial", walled: ["free"], entitled: ["pro"] } },
  ],
  sessionState: (acct) => K.sessionState(HOST, acct, C),
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    const acct = K.acctOf(req);
    if (p === "/login") return K.loginPage(req, res);
    if (p === "/chat") return K.html(res, K.shell(req, "Chat", "<select id=m></select><div id=out></div>",
      "fetch('/api/models').then(function(r){return r.status===200?r.json():null;}).then(function(j){if(!j){document.getElementById('out').innerHTML='<a href=\"/login\">Log in</a> to chat';return;}" +
      "var s=document.getElementById('m');j.models.forEach(function(x){var o=document.createElement('option');o.value=x.id;o.textContent=x.name+(x.locked?' (Pro)':'');if(x.locked){o.disabled=true;o.setAttribute('data-locked','');o.className='locked';}s.appendChild(o);});" +
      "if(j.models.some(function(x){return x.locked;})){var u=document.createElement('a');u.href='/upgrade';u.textContent='Upgrade to unlock Large';document.body.appendChild(u);}" +
      CHAT("'m-small'") + ".then(function(r){document.getElementById('out').textContent='answered '+r.status;});});"));
    if (p === "/chat2") return K.html(res, K.shell(req, "Chat", "<div id=out></div>",
      "fetch('/api/models').then(function(r){if(r.status!==200){document.getElementById('out').innerHTML='<a href=\"/login\">Log in</a>';return;}" +
      CHAT("'m-large'") + ".then(function(r){document.getElementById('out').innerHTML=r.status===200?'answered':'Large is a Pro model. <a href=\"/upgrade\">Upgrade</a>';});});"));
    if (p === "/api/models") return acct ? K.json(res, MODELS(acct)) : K.json(res, { error: { code: "login_required" } }, 401);
    if (p === "/api/chat") {
      if (!acct) return K.json(res, { error: { code: "login_required" } }, 401);
      let body = {}; try { body = JSON.parse(ctx.body.toString("utf-8")); } catch (e) {}
      if (body.model === "m-large" && acct !== "pro") return K.json(res, { error: { code: "model_not_in_plan", message: "The Large model needs the Pro plan" } }, 403);
      return K.json(res, { id: C.uuid7, model: body.model, choices: [{ message: { role: "assistant", content: "Hello " + C.personName } }], usage: { prompt_tokens: 3, completion_tokens: 4 } });
    }
    return K.send(res, 404, "text/plain", "nf");
  },
};
