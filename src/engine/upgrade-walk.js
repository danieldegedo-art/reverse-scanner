"use strict";

// The upgrade-path walk (automatic plan, under the per-site authorization):
// from the page each state ended on (after redirects), visit the upgrade,
// plan, pricing, billing, checkout and subscription pages the pages
// themselves link to - as the guest and with each saved login - and record
// every step: where it was linked from, the status, where it ended up
// (redirects), and where the flow continues on another domain (a payment
// provider's hosted checkout: recorded, never visited).
//
// Safeguards (all automatic): GET page visits only, robots.txt honoured,
// links that act (buy / pay / confirm / start a trial / cancel / delete /
// log out) never followed, the charge guard on every page, at most
// `perState` pages per state and `total` in all, `depth` links deep, at
// least `delayMs` between pages, one back-off on 429 / 5xx then stop, and a
// bot challenge stops the whole walk (never solved or evaded).

const { pathLinks, classify, PAY_HOST } = require("./paywall-path");
const { redactUrl } = require("../redact/mask");

const LOGIN_PATH = /(^|\/)(login|log-?in|sign-?in|signin|auth|sso|session\/new|account\/login)(\/|$)/i;
const norm = (x) => { try { const u = new URL(x); u.hash = ""; return u.href; } catch (e) { return String(x); } };
function clsOf(raw) {
  try {
    const u = new URL(raw);
    if (LOGIN_PATH.test(u.pathname)) return "login";
    return classify(u) || (PAY_HOST.test(u.hostname) ? "checkout" : "other");
  } catch (e) { return null; }
}
const hostOf = (x) => { try { return new URL(x).hostname; } catch (e) { return null; } };

// opts: { states: [{ state, label, sessionId, targetUrl, finalUrl, status,
//   links }], runPage(S, url, label) -> { pass, raw, stop }, allows(path),
//   ownHosts, perState, total, depth, delayMs, sameSite(host) }
async function walkUpgradePath(ctx, opts, emitScan) {
  const o = Object.assign({ perState: 15, total: 40, depth: 2, delayMs: 2000, busyWaitMs: 15000 }, opts || {});
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const aborted = () => !!(ctx.signal && ctx.signal.aborted);
  const out = { caps: { perState: o.perState, total: o.total, depth: o.depth, delayMs: o.delayMs }, robots: o.robotsMode || null, states: [], visited: 0, stopped: null };
  let total = 0;
  for (const S of o.states || []) {
    if (aborted() || out.stopped) break;
    const fin = S.finalUrl || S.targetUrl;
    const rec = {
      state: S.state, label: S.label,
      entry: { url: redactUrl(S.targetUrl), cls: clsOf(S.targetUrl), finalUrl: redactUrl(fin), finalCls: clsOf(fin), redirected: norm(fin) !== norm(S.targetUrl), status: S.status == null ? null : S.status },
      linked: 0, visited: 0, steps: [], offsite: [], skipped: { acts: 0, robots: 0, data: 0, other: 0, cap: 0, depth: 0 }, stop: null,
    };
    out.states.push(rec);
    const offKeys = new Set();
    const addOff = (x, from, via) => { const k = x.host + "|" + x.cls; if (offKeys.has(k) || rec.offsite.length >= 20) return; offKeys.add(k); rec.offsite.push({ host: x.host, cls: x.cls, payment: !!x.payment, from, via }); };
    // The entry itself may have ended on another domain (a redirect to a hosted checkout).
    if (o.sameSite && hostOf(fin) && !o.sameSite(hostOf(fin))) addOff({ host: hostOf(fin), cls: clsOf(fin), payment: PAY_HOST.test(hostOf(fin)) }, S.label, "redirect");
    const seen = new Set([norm(S.targetUrl), norm(fin)]);
    let frontier = [{ url: fin, links: S.links || [], depth: 0, from: S.label }];
    let busy = 0;
    walk: while (frontier.length) {
      const next = [];
      for (const f of frontier) {
        const pl = pathLinks(f.url, f.links, { max: 1000, allows: o.allows, seen, ownHosts: o.ownHosts });
        for (const x of pl.offsite) addOff(x, f.from, "link");
        for (const k of ["acts", "robots", "data", "other"]) rec.skipped[k] += pl.skipped[k];
        rec.linked += pl.visit.length;
        for (const v of pl.visit) {
          if (f.depth + 1 > o.depth) { rec.skipped.depth++; continue; }
          if (rec.steps.length >= o.perState || total >= o.total) { rec.skipped.cap++; continue; }
          if (aborted()) break walk;
          await sleep(o.delayMs);
          const label = "path-" + S.label + "-" + (rec.steps.length + 1);
          try { emitScan && emitScan("rs.active", { url: redactUrl(v.url), purpose: "upgrade path: " + v.cls + " page linked from " + f.from + " (" + S.label + "; page visit only, charge guard on)", status: null }); } catch (e) {}
          let r = null, err = null;
          try { r = await o.runPage(S, v.url, label); } catch (e) { err = String(e && e.message || e).slice(0, 200); }
          total++; rec.visited++;
          const ev = (r && r.pass && r.pass.evidence) || {};
          const end = (r && r.raw && r.raw.finalUrl) || null;
          const stop = r && r.stop ? r.stop.reason : null;
          const stp = { n: rec.steps.length + 1, label, url: redactUrl(v.url), cls: v.cls, from: f.from, depth: f.depth + 1, status: ev.status == null ? null : ev.status, finalUrl: end ? redactUrl(end) : null, finalCls: end ? clsOf(end) : null, redirected: !!(end && norm(end) !== norm(v.url)), stop, error: err || (r && r.error) || null };
          rec.steps.push(stp);
          if (end) {
            if (o.sameSite && hostOf(end) && !o.sameSite(hostOf(end))) addOff({ host: hostOf(end), cls: clsOf(end), payment: PAY_HOST.test(hostOf(end)) }, label, "redirect");
            seen.add(norm(end));
          }
          if (stop === "bot-challenge") { out.stopped = { reason: stop, state: S.label, at: label, plain: (r.stop && r.stop.plain) || "the site's bot protection showed a challenge" }; rec.stop = "bot-challenge"; break walk; }
          if (stop === "site-busy") {
            busy++;
            if (busy >= 2) { rec.stop = "site-busy"; break walk; }
            await sleep(o.busyWaitMs);
            continue;
          }
          if (r && r.raw) next.push({ url: end || v.url, links: r.raw.links || [], depth: f.depth + 1, from: label });
        }
      }
      frontier = next;
    }
    out.visited += rec.visited;
    if (!rec.stop && (rec.skipped.cap || rec.skipped.depth)) rec.stop = rec.skipped.cap ? "cap" : "depth";
  }
  return out;
}

module.exports = { walkUpgradePath, clsOf, LOGIN_PATH };
