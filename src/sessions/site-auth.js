"use strict";

// Per-site authorization: the operator confirms ONCE per site (registrable
// domain) that they are allowed to test it. The confirmation is remembered for
// 90 days, can be withdrawn at any time, and covers the bounded extra checks
// the app runs on its own (each is listed in the report). Without it a scan
// is refused. Electron-free (plain JSON next to the session index: no secret
// is stored here).
//
// <stateDir>/authorizations.json = { version: 1, sites: { "example.com":
//   { site, confirmedAt, expiresAt, by } } }

const fs = require("fs");
const path = require("path");
const { siteOf } = require("./sites");

const DAYS = 90;
const DAY_MS = 86400000;

function createSiteAuth(stateDir, opts) {
  const o = opts || {};
  const file = path.join(stateDir, "authorizations.json");
  const now = () => (o.now ? o.now() : Date.now());
  const read = () => { try { const j = JSON.parse(fs.readFileSync(file, "utf-8")); return j && j.sites ? j : { version: 1, sites: {} }; } catch (e) { return { version: 1, sites: {} }; } };
  const write = (j) => { fs.mkdirSync(stateDir, { recursive: true }); fs.writeFileSync(file, JSON.stringify(j, null, 2)); try { fs.chmodSync(file, 0o600); } catch (e) {} };
  const api = {
    file, days: DAYS,
    // { site, authorized, confirmedAt, expiresAt, expired }
    status(urlOrSite) {
      const site = siteOf(urlOrSite);
      const rec = site ? read().sites[site] : null;
      if (!rec) return { site, authorized: false, confirmedAt: null, expiresAt: null, expired: false };
      const expired = Date.parse(rec.expiresAt) < now();
      return { site, authorized: !expired, confirmedAt: rec.confirmedAt, expiresAt: rec.expiresAt, expired };
    },
    confirm(urlOrSite, by) {
      const site = siteOf(urlOrSite);
      if (!site) throw new Error("not a site: " + urlOrSite);
      const j = read();
      const t = now();
      j.sites[site] = { site, confirmedAt: new Date(t).toISOString(), expiresAt: new Date(t + DAYS * DAY_MS).toISOString(), by: by || "operator (app)" };
      write(j);
      return api.status(site);
    },
    revoke(urlOrSite) { const site = siteOf(urlOrSite); const j = read(); delete j.sites[site]; write(j); return api.status(site); },
    list() { return Object.values(read().sites).map((r) => Object.assign({}, r, { authorized: Date.parse(r.expiresAt) >= now() })); },
    // The record the scan runner checks (src/engine/authorization.js) and
    // stamps into the bundle; null when the site is not authorized.
    recordFor(targetUrl) {
      const st = api.status(targetUrl);
      if (!st.authorized) return null;
      let host; try { host = new URL(targetUrl).hostname; } catch (e) { return null; }
      return { host, site: st.site, acknowledged: true, at: st.confirmedAt, by: "operator (per-site confirmation in the app)", basis: "operator confirmed authorization for " + st.site, programUrl: null, expires: st.expiresAt.slice(0, 10), checks: true };
    },
  };
  return api;
}

module.exports = { createSiteAuth, DAYS };
