"use strict";

// Saved logins by site, the per-site authorization and the login check.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const S = require("../../src/sessions/sites");
const { createSiteAuth } = require("../../src/sessions/site-auth");
const { loginCheckVerdict } = require("../../src/collectors/inpage/logincheck");
const { createSessionManager } = require("../../src/sessions/store");

test("site of a URL is its registrable domain", () => {
  assert.strictEqual(S.siteOf("https://www.example.co.uk/a/b?x=1"), "example.co.uk");
  assert.strictEqual(S.siteOf("https://login.news.example.com/sign-in"), "example.com");
  assert.strictEqual(S.siteOf(".example.com"), "example.com");
  assert.strictEqual(S.siteOf("not a url at all"), "not a url at all".toLowerCase());
});

test("saved logins are matched to the pasted URL's site; other sites never", () => {
  const list = [{ id: "a", site: "example.com", sites: ["example.com", "sso-provider.test"] }, { id: "b", site: "other.org", sites: ["other.org"] }, { id: "c", loginHost: "accounts.example.com" }];
  assert.deepStrictEqual(S.matchSessions(list, "https://www.example.com/premium/article").map((s) => s.id), ["a", "c"]);
  assert.deepStrictEqual(S.matchSessions(list, "https://news.other.org/x").map((s) => s.id), ["b"]);
  assert.deepStrictEqual(S.matchSessions(list, "https://unknown.test/").map((s) => s.id), []);
});

test("sites of a saved login: cookie domains and visited pages, names only", () => {
  const exp = { cookies: [{ name: "sid", value: "zqsecretvalue", domain: ".example.com" }, { name: "x", value: "y", domain: "auth.idp.test" }], origins: [{ origin: "https://www.example.com" }] };
  const sites = S.sitesOfExport(exp, ["https://www.example.com/account"]);
  assert.deepStrictEqual(sites, ["example.com", "idp.test"]);
  assert.ok(!JSON.stringify(sites).includes("zqsecretvalue"));
  assert.strictEqual(S.primarySite("https://auth.idp.test/login", "https://www.example.com/account"), "example.com");
});

test("names follow the site; a second login for the same site is numbered", () => {
  assert.strictEqual(S.nameFor("example.com", []), "example.com");
  assert.strictEqual(S.nameFor("example.com", ["example.com"]), "example.com (2)");
  assert.strictEqual(S.nameFor("example.com", ["example.com", "Example.com (2)"]), "example.com (3)");
});

test("the stored login URL keeps no query or fragment", () => {
  assert.strictEqual(S.safeLoginUrl("https://example.com/login?email=a@b.c&token=zz#x"), "https://example.com/login");
  assert.strictEqual(S.safeLoginUrl("javascript:alert(1)"), null);
});

test("login-looking URLs open the login window; articles scan", () => {
  for (const u of ["https://example.com/login", "https://example.com/users/sign_in", "https://accounts.example.com/", "https://example.com/auth/realms/x", "https://example.com/account/login?next=/premium"]) assert.ok(S.looksLikeLogin(u), u);
  for (const u of ["https://example.com/2026/05/story-about-logins", "https://example.com/premium/article-123", "https://example.com/pricing"]) assert.ok(!S.looksLikeLogin(u), u);
});

test("per-site authorization: once per site, 90 days, revocable, covers the extra checks", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rs-auth-"));
  let t = Date.parse("2026-01-01T00:00:00Z");
  const A = createSiteAuth(dir, { now: () => t });
  assert.strictEqual(A.status("https://www.example.com/a").authorized, false);
  assert.strictEqual(A.recordFor("https://www.example.com/a"), null, "no record without confirmation: the scan is refused");
  A.confirm("https://www.example.com/a");
  const rec = A.recordFor("https://news.example.com/b");
  assert.ok(rec && rec.acknowledged && rec.checks === true && rec.host === "news.example.com" && rec.site === "example.com");
  assert.strictEqual(rec.expires, "2026-04-01");
  assert.strictEqual(require("../../src/engine/authorization").checkAuthorization(rec, "news.example.com", t), null, "the runner accepts it");
  t += 91 * 86400000;
  assert.strictEqual(A.status("example.com").authorized, false, "asked again after 90 days");
  assert.strictEqual(A.status("example.com").expired, true);
  A.confirm("example.com");
  A.revoke("example.com");
  assert.strictEqual(A.status("example.com").authorized, false);
  assert.strictEqual(A.status("https://other.org/").authorized, false, "never for another site");
});

test("login check: a log-out control means logged in; a password field means not sure", () => {
  assert.strictEqual(loginCheckVerdict({ ok: true, logout: 1, account: 0, login: 0, password: 0 }).verdict, "logged-in");
  assert.strictEqual(loginCheckVerdict({ ok: true, logout: 0, account: 1, login: 0, password: 0 }).verdict, "logged-in");
  assert.strictEqual(loginCheckVerdict({ ok: true, logout: 1, account: 0, login: 0, password: 1 }).verdict, "not-sure");
  assert.strictEqual(loginCheckVerdict({ ok: true, logout: 0, account: 0, login: 1, password: 0 }).verdict, "not-sure");
  assert.strictEqual(loginCheckVerdict(null).verdict, "not-sure");
});

test("session store: site, rename, expiry flag; the index never holds a cookie value", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rs-sess-"));
  const box = { kind: "test", encrypted: false, persistent: true, encrypt: (s) => Buffer.from(s), decrypt: (b) => b.toString() };
  const M = createSessionManager(dir, box);
  const rec = M.create({ name: "example.com", label: "custom", loginHost: "www.example.com", loginUrl: "https://www.example.com/login?token=zz", site: "example.com" });
  M.saveExport(rec.id, { savedAt: "2026-01-01T00:00:00Z", cookies: [{ name: "sid", value: "zqcookievalue", domain: ".example.com" }], origins: [] }, { finalUrl: "https://www.example.com/account" });
  const got = M.get(rec.id);
  assert.deepStrictEqual(got.sites, ["example.com"]);
  assert.strictEqual(got.loginUrl, "https://www.example.com/login");
  M.rename(rec.id, "work account");
  assert.strictEqual(M.get(rec.id).name, "work account");
  M.markExpired(rec.id, true);
  assert.ok(M.get(rec.id).expiredAt);
  M.saveExport(rec.id, { cookies: [], origins: [] });
  assert.strictEqual(M.get(rec.id).expiredAt, null, "a fresh login clears the expired flag");
  assert.ok(!fs.readFileSync(path.join(dir, "sessions", "index.json"), "utf-8").includes("zqcookievalue"));
});
