"use strict";

// Bench fixture "Next-like RSC with server actions" (v3 M11): an App Router
// client as it talks to the server -
//   RSC navigations   GET /<route>?_rsc=<key> with RSC: 1 and the encoded
//                     Next-Router-State-Tree header; prefetches add
//                     Next-Router-Prefetch: 1; responses are Flight rows
//                     (text/x-component) importing client components from
//                     app/<route>/page chunks
//   server actions    POST /<route> with Next-Action: <40-hex id>, a Flight
//                     result, x-action-revalidated
// Dynamic segment values (project ids, member handles) travel only at
// runtime; none may reach a decoder record or the report.

const { html, send } = require("../server");
const { makeCanaries } = require("../../lib/canary");

const C = makeCanaries("m11nx");
const hex40 = (n) => Array.from({ length: 40 }, (_, j) => "0123456789abcdef"[(Math.imul(n * 31 + j * 7 + 5, 2654435761) >>> 28)]).join("");
const ROUTES = [
  { tree: ["dashboard"], path: () => "/dashboard", tpl: "/dashboard", chunk: "app/dashboard/page", comps: ["ActivityFeed", "StatsCard"] },
  { tree: ["projects", ["projectId", C.uuid7, "d"]], path: () => "/projects/" + C.uuid7, tpl: "/projects/{projectId}", chunk: "app/projects/%5BprojectId%5D/page", comps: ["ProjectHeader", "TaskBoard"] },
  { tree: ["projects", ["projectId", C.uuid7, "d"], "settings"], path: () => "/projects/" + C.uuid7 + "/settings", tpl: "/projects/{projectId}/settings", chunk: "app/projects/%5BprojectId%5D/settings/page", comps: ["SettingsForm"] },
  { tree: ["team", ["member", C.username, "d"]], path: () => "/team/" + C.username, tpl: "/team/{member}", chunk: "app/team/%5Bmember%5D/page", comps: ["MemberCard", "InviteButton"] },
];
const ACTIONS = [
  { id: hex40(1), route: 1, name: "createTask" }, { id: hex40(2), route: 1, name: "moveTask" }, { id: hex40(3), route: 2, name: "renameProject" },
  { id: hex40(4), route: 3, name: "sendInvite" }, { id: hex40(5), route: 0, name: "dismissActivity" },
];

const treeHeader = (r) => {
  // ["", { children: [seg, { children: [...] }] }, null, null, true]
  let node = ["__PAGE__", {}];
  for (const seg of r.tree.slice().reverse()) node = [seg, { children: node }];
  return encodeURIComponent(JSON.stringify(["", { children: node }, null, null, true]));
};
function flight(r, k) {
  const rows = ['0:{"a":"$@1","f":"","b":"build-' + k + '"}'];
  r.comps.forEach((name, j) => rows.push((j + 2) + ':I["' + (4000 + k * 10 + j) + '",["static/chunks/' + r.chunk + "-" + (0x3f2a1b0c5d6e + k).toString(16) + '.js"],"' + name + '"]'));
  rows.push('1:["$","$L2",null,{"projectId":"' + C.uuid7 + '","owner":"' + C.email + '","count":3}]');
  return rows.join("\n") + "\n";
}

// The client builds URLs from router state at runtime (seed.json here): the
// dynamic values never appear in the shipped JavaScript.
const SEED = () => ({ R: ROUTES.map((r) => ({ p: r.path(), h: treeHeader(r) })), A: ACTIONS.map((a) => ({ id: a.id, p: ROUTES[a.route].path(), h: treeHeader(ROUTES[a.route]) })), body: [{ title: C.article, by: C.email }] });
const PAGE_JS = `
(async () => {
  const seed = await (await fetch("/seed.json")).json();
  const R = seed.R, A = seed.A;
  // Prefetch every route, then navigate to each (RSC payloads).
  for (const r of R) await (await fetch(r.p + "?_rsc=pf" + R.indexOf(r), { headers: { RSC: "1", "Next-Router-Prefetch": "1", "Next-Router-State-Tree": r.h } })).text();
  for (const r of R) await (await fetch(r.p + "?_rsc=nv" + R.indexOf(r), { headers: { RSC: "1", "Next-Router-State-Tree": r.h, "Next-Url": r.p } })).text();
  // Server actions.
  for (const a of A) await (await fetch(a.p, { method: "POST", headers: { "Next-Action": a.id, Accept: "text/x-component", "Next-Router-State-Tree": a.h, "content-type": "text/plain;charset=UTF-8" }, body: JSON.stringify(seed.body) })).text();
  document.title = "Next bench done";
})();`;

module.exports = {
  hosts: ["next.rsbench.test"],
  BENCH: { host: "next.rsbench.test", path: "/" },
  CANARIES: { email: C.email, uuid7: C.uuid7, username: C.username },
  TRUTH: {
    sockets: {},
    next: {
      actions: ACTIONS.map((a) => a.id),
      routes: ROUTES.map((r) => r.tpl),
      components: ROUTES.flatMap((r) => r.comps.map((c) => ({ name: c, route: r.tpl }))),
    },
  },
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    if (p === "/" && req.method === "GET" && !req.headers.rsc) return html(res, "<!doctype html><html><head><title>Next bench</title></head><body><h1>next</h1><script src=\"/_next/static/chunks/app.js\"></script></body></html>");
    if (p === "/_next/static/chunks/app.js") return send(res, 200, "application/javascript", PAGE_JS);
    if (p === "/seed.json") return send(res, 200, "application/json", JSON.stringify(SEED()));
    const k = ROUTES.findIndex((r) => r.path() === p);
    if (k < 0) return send(res, 404, "text/plain", "not found");
    const vary = { vary: "RSC, Next-Router-State-Tree, Next-Router-Prefetch, Next-Url", "x-nextjs-cache": "MISS" };
    if (req.method === "POST" && req.headers["next-action"]) {
      return send(res, 200, "text/x-component", '0:{"a":"$@1","f":"","b":"build-a"}\n1:{"ok":true,"id":"' + C.uuid7 + '"}\n', Object.assign({ "x-action-revalidated": "[[],1,0]" }, vary));
    }
    if (req.headers.rsc === "1") return send(res, 200, "text/x-component", flight(ROUTES[k], k), vary);
    return send(res, 200, "text/html; charset=utf-8", "<!doctype html><p>page</p>");
  },
};
