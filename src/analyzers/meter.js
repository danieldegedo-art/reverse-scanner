"use strict";

// Meter-rule inference (v3 M8). From the counters the paywall analyzer
// tracked across guest loads (server API values, cookies, browser storage)
// and the load at which a wall first appeared, infer the metering rule:
//   limit      free views before the wall (CONFIRMED when the wall was seen
//              and the counter is consistent; a lower bound otherwise)
//   step       how much one view moves the counter; direction up / down
//   reset      the window, from the counter cookie's lifetime (Max-Age /
//              Expires relative to the scan), a calendar-month boundary, or
//              server-stated reset keys; storage counters never reset
//   location   server (API value, server-set HttpOnly cookie) or client
//              (storage, script-written cookie: clearing site data resets it)
// Counter VALUES are small integers about the anonymous guest scan itself;
// only the inferred rule is reported. Pure.

const DAY = 86400;

function windowOf(expiresSec, scanStartMs) {
  if (!expiresSec || expiresSec <= 0 || !scanStartMs) return null;
  const secs = expiresSec - scanStartMs / 1000;
  if (secs <= 0) return null;
  const exp = new Date(expiresSec * 1000);
  if (exp.getUTCDate() === 1 && exp.getUTCHours() === 0 && exp.getUTCMinutes() === 0) return { window: "calendar month (expires at the start of next month)", seconds: Math.round(secs) };
  const days = secs / DAY;
  const near = [[1, "about 1 day"], [7, "about 7 days"], [30, "about 30 days"], [31, "about 30 days"], [90, "about 90 days"], [365, "about 1 year"]].find(([d]) => Math.abs(days - d) / d < 0.08);
  return { window: near ? near[1] : (days < 1 ? Math.round(secs / 3600) + " hours" : Math.round(days) + " days"), seconds: Math.round(secs) };
}

function run(view) {
  const bundle = view.bundle, facts = view.facts || {};
  const pw = facts.paywall || {};
  const meters = pw.meters || [];
  const guest = (bundle.passes || []).find((p) => p.evidence && p.evidence.role && p.evidence.role.state === "guest" && /^(primary|compare)$/.test(p.evidence.role.kind)) || null;
  const gm = guest ? meters.find((m) => m.label === guest.label) : meters[0];
  if (!gm) return { findings: [], facts: { meter: null } };
  const scanStart = Date.parse((bundle.scan && bundle.scan.startedAt) || "") || null;
  const jar = (guest && guest.evidence.storage && guest.evidence.storage.cookies) || [];
  const loads = Math.max(0, ...((gm.walls || []).map((w) => w.step)), ...([].concat(gm.series.apis, gm.series.cookies, gm.series.storage).flatMap((s) => (s.values || []).map((v) => v.step))));
  const wallAt = ((gm.walls || []).filter((w) => w.shown).map((w) => w.step).sort((a, b) => a - b))[0] || null;
  // Loads of other articles (the meter probe): the free limit counts distinct
  // articles, not page loads.
  const docUrl = (step) => { const l = ((guest && guest.evidence.loads) || []).find((x) => x.step === step); return l && l.document && l.document.url ? String(l.document.url).split("#")[0] : null; };
  const urls = ((guest && guest.evidence.loads) || []).map((l) => docUrl(l.step)).filter(Boolean);
  const multiUrl = new Set(urls).size > 1;
  const freeBefore = (w) => (multiUrl ? new Set(((guest && guest.evidence.loads) || []).filter((l) => l.step < w).map((l) => docUrl(l.step)).filter(Boolean)).size : w - 1);
  const counters = [];
  const add = (kind, location, s, extra) => {
    const vals = (s.values || []).filter((v) => typeof v.value === "number").sort((a, b) => a.step - b.step);
    if (vals.length < 2 || !s.changes) return;
    const deltas = [];
    for (let i = 1; i < vals.length; i++) deltas.push((vals[i].value - vals[i - 1].value) / Math.max(1, vals[i].step - vals[i - 1].step));
    const d = deltas[0];
    const consistent = deltas.every((x) => x === d) && d !== 0;
    const direction = d > 0 ? "up" : d < 0 ? "down" : "flat";
    const rule = { counter: s.key || s.path, kind, location, direction, step: consistent ? Math.abs(d) : null, consistent, wallAt };
    // Limit.
    if (wallAt) {
      const free = freeBefore(wallAt);
      rule.limit = { value: free, status: consistent ? "CONFIRMED" : "INFERRED", basis: "the wall appeared on guest load " + wallAt + " after " + free + " free " + (multiUrl ? "article(s)" : "view(s)") + (consistent ? " while the counter moved by " + Math.abs(d) + " per view" : "") };
    } else if (direction === "down" && consistent) {
      const atFirst = vals[0].value;
      rule.limit = { value: atFirst + Math.abs(d) * (vals[0].step), status: "INFERRED", basis: "a remaining-views counter that would reach 0 after " + (atFirst / Math.abs(d)) + " more view(s); no wall within " + loads + " load(s)" };
    } else rule.limit = { value: null, atLeast: loads, status: "UNKNOWN", basis: "NOT DETERMINED: no wall within " + loads + " guest load(s); the limit is at least " + loads + " (use a profile with more loads)" };
    // Reset window.
    if (kind === "cookie") {
      const c = jar.find((x) => x.name === s.key);
      const w = c && !c.session ? windowOf(c.expires, scanStart) : null;
      rule.reset = c && c.session ? { window: "end of the browser session (session cookie)", status: "CONFIRMED", basis: "the counter cookie has no expiry" } : w ? { window: w.window, status: "INFERRED", basis: "counter cookie lifetime " + Math.round(w.seconds / 3600) + " h from the scan (Expires / Max-Age)" } : { window: null, status: "UNKNOWN", basis: "NOT DETERMINED: counter cookie lifetime not observed" };
    } else if (kind === "storage") rule.reset = { window: "never (until site data is cleared)", status: "INFERRED", basis: "browser storage does not expire" };
    else {
      const keys = (extra && extra.siblingKeys) || [];
      const rk = keys.find((k) => /(reset|period|window|renew|expires?)(_?at|_?on|_?time|_?date)?$/i.test(k));
      rule.reset = rk ? { window: "server-stated (" + rk + ")", status: "INFERRED", basis: "the meter response carries a '" + rk + "' key" } : { window: null, status: "UNKNOWN", basis: "NOT DETERMINED: the server keeps the counter; no reset key in its response" };
    }
    rule.bypassable = location === "client";
    counters.push(rule);
  };
  for (const a of gm.series.apis || []) if (a.numeric) {
    const sib = (gm.series.apis || []).filter((x) => x.endpoint === a.endpoint).map((x) => String(x.path).split(".").pop());
    add("api", "server", { key: a.endpoint + " " + a.path, values: a.values, changes: a.changes }, { siblingKeys: sib });
  }
  for (const c of gm.series.cookies || []) add("cookie", c.serverSet && c.httpOnly ? "server" : c.serverSet ? "server-set, readable by the page" : "client", c);
  for (const s of gm.series.storage || []) add("storage", "client", s);
  const best = counters.slice().sort((x, y) => (y.limit.status === "CONFIRMED") - (x.limit.status === "CONFIRMED") || (y.location === "server") - (x.location === "server"))[0] || null;
  const summary = best ? { limit: best.limit, step: best.step, direction: best.direction, reset: best.reset, location: best.location, counter: best.counter } : wallAt ? { limit: { value: freeBefore(wallAt), status: multiUrl ? "CONFIRMED" : "INFERRED", basis: "the wall appeared on guest load " + wallAt + " after " + freeBefore(wallAt) + " free " + (multiUrl ? "article(s)" : "view(s)") + "; no counter was observed" } } : null;
  return { findings: [], facts: { meter: { loads, wallAt, distinctArticles: multiUrl ? new Set(urls).size : null, counters: counters.slice(0, 20), rule: summary } } };
}

module.exports = { run, windowOf };
