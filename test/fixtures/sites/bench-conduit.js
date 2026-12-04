"use strict";

// Decoder Bench (v3 M3/M11): a RealWorld / "Conduit"-style REST app. The page's
// own JavaScript exercises the API; TRUTH lists what the decoder must find.
// Personal values (usernames, e-mails, article bodies) are assembled at
// runtime and must never appear in any output.

const { html, json, send } = require("../server");

const J = (...p) => p.join("");
const USERS = { jake: { username: "jake" + "conduit", email: J("jake.c", "@", "conduit-mail.test"), bio: "I work at statefarm", image: null } };
const SLUGS = ["how-to-train-your-dragon", "welcome-to-the-bench", "observe-only-forever"];
const BODY_TEXT = "The quick decoder reads every request but never stores a single value";
const SESSION = { name: "jwtSession", value: "c" + "0".repeat(31) };

const cookiesOf = (req) => Object.fromEntries(String(req.headers.cookie || "").split(/;\s*/).filter(Boolean).map((x) => { const i = x.indexOf("="); return [x.slice(0, i), x.slice(i + 1)]; }));
const article = (slug) => ({ article: { slug, title: "Title " + slug, description: "d", body: BODY_TEXT, tagList: ["dragons", "training"], createdAt: "2024-01-02T03:04:05.000Z", updatedAt: "2024-01-03T03:04:05.000Z", favorited: false, favoritesCount: 7, author: { username: USERS.jake.username, bio: USERS.jake.bio, image: null, following: false } } });

const PAGE_JS = `
(function () {
  var api = "/api";
  function get(p) { return fetch(api + p, { headers: { "accept": "application/json" } }).then(function (r) { return r.text(); }).catch(function () {}); }
  get("/articles?limit=10&offset=0");
  get("/tags");
  ${JSON.stringify(SLUGS)}.forEach(function (s) { get("/articles/" + s); });
  get("/user");
  // Data-driven, as in a real client: the author comes from an API response.
  fetch(api + "/articles?limit=1&offset=0").then(function (r) { return r.json(); }).then(function (j) { return get("/profiles/" + encodeURIComponent(j.articles[0].author.username)); }).catch(function () {});
  get("/articles/" + ${JSON.stringify(SLUGS[0])} + "/comments");
  fetch(api + "/articles", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ article: { title: "", description: "", body: "", tagList: [] } }) }).catch(function () {});
  // Referenced in code, never called on this page:
  window.__routes = { feed: function () { return fetch(api + "/articles/feed?limit=10"); }, follow: function (u) { return fetch(api + "/profiles/" + u + "/follow", { method: "POST" }); } };
})();`;

module.exports = {
  hosts: ["conduit.rsbench.test"],
  USERS, SLUGS, BODY_TEXT,
  // How test/bench/run.js scans it (a session is seeded from sessionState()).
  BENCH: { host: "conduit.rsbench.test", path: "/", env: { RS_SEED_NAME: "Bench" } },
  // Ground truth (rs.bench-truth/1 subset): what the page exercises.
  TRUTH: {
    endpoints: [
      { method: "GET", template: "/api/articles", exercisedBy: "load" },
      { method: "GET", template: "/api/tags", exercisedBy: "load" },
      { method: "GET", template: "/api/articles/{slug}", exercisedBy: "load" },
      { method: "GET", template: "/api/user", exercisedBy: "load", auth: "required" },
      { method: "GET", template: "/api/profiles/{username}", exercisedBy: "load" },
      { method: "GET", template: "/api/articles/{slug}/comments", exercisedBy: "load" },
      { method: "POST", template: "/api/articles", exercisedBy: "load" },
      { method: "GET", template: "/api/articles/feed", exercisedBy: "never" },
      { method: "POST", template: "/api/profiles/{username}/follow", exercisedBy: "never" },
    ],
    fields: { "GET /api/articles/{slug}": ["$.article.slug", "$.article.title", "$.article.body", "$.article.tagList", "$.article.createdAt", "$.article.favoritesCount", "$.article.author.username", "$.article.author.following"] },
    pagination: { "GET /api/articles": "offset-limit" },
    apiStyle: "rest-json",
    // Value flows the page performs (partial list: recall only).
    provenance: [{ from: "GET /api/articles", field: "$.articles[].author.username", to: "GET /api/profiles/{username}", slot: "path:3" }],
  },
  sessionState() {
    return { version: 2, savedAt: "2026-01-01T00:00:00.000Z", cookies: [{ name: SESSION.name, value: SESSION.value, domain: "conduit.rsbench.test", hostOnly: true, path: "/", expires: Math.round(Date.now() / 1000) + 86400, secure: false, httpOnly: true, sameSite: "lax" }], origins: [] };
  },
  handle(req, res, ctx) {
    const p = ctx.url.pathname;
    const authed = cookiesOf(req)[SESSION.name] === SESSION.value;
    if (p === "/") return html(res, `<!doctype html><html><head><title>Conduit</title></head><body><h1>conduit</h1><div id="app"></div><script src="/app.js"></script></body></html>`);
    if (p === "/app.js") return send(res, 200, "application/javascript", PAGE_JS);
    if (p === "/api/articles" && req.method === "GET") return json(res, { articles: SLUGS.map((s) => article(s).article), articlesCount: SLUGS.length });
    if (p === "/api/articles" && req.method === "POST") return json(res, { errors: { title: ["can't be blank"], body: ["can't be blank"] } }, 422);
    if (p === "/api/tags") return json(res, { tags: ["dragons", "training", "welcome"] });
    if (p === "/api/user") return authed ? json(res, { user: { email: USERS.jake.email, token: "t" + "1".repeat(30), username: USERS.jake.username, bio: USERS.jake.bio, image: null } }) : json(res, { errors: { body: ["missing authorization credentials"] } }, 401);
    const m = /^\/api\/articles\/([^/]+)(\/comments)?$/.exec(p);
    if (m && SLUGS.includes(m[1])) return m[2] ? json(res, { comments: [{ id: 1, createdAt: "2024-01-02T03:04:05.000Z", body: BODY_TEXT, author: { username: USERS.jake.username, following: false } }] }) : json(res, article(m[1]));
    if (/^\/api\/profiles\/[^/]+$/.test(p)) return json(res, { profile: { username: USERS.jake.username, bio: USERS.jake.bio, image: null, following: false } });
    return send(res, 404, "application/json", JSON.stringify({ errors: { body: ["not found"] } }));
  },
};
