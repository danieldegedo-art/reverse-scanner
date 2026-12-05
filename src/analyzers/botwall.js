"use strict";

// Bot management, WAF challenge, CAPTCHA and rate-limit posture (v3 M8).
// Detect only, from what the page itself did: response header NAMES (and the
// few values the ingest policy keeps), cookie NAMES, script / request hosts
// and paths, the document title, statuses. Nothing is solved, bypassed or
// retried. A pass whose main document was a challenge gets a coverage
// warning: what it shows is "not the real page".
//
// A vendor is CONFIRMED with two independent signal classes (header, cookie,
// script/host, path), else INFERRED.

const { makeFinding } = require("../model/finding");
const { passRole } = require("../model/evidence");
const { parseUrl } = require("./derive");

const VENDORS = [
  { id: "cloudflare-bot", name: "Cloudflare Bot Management / challenge", kind: "bot", headers: [/^cf-mitigated$/, /^cf-chl-[a-z-]+$/], cookies: [/^__cf_bm$/, /^cf_clearance$/, /^__cflb$/], hosts: [/^challenges\.cloudflare\.com$/], paths: [/\/cdn-cgi\/challenge-platform\//] },
  { id: "aws-waf", name: "AWS WAF (bot control / CAPTCHA)", kind: "waf", headers: [/^x-amzn-waf-action$/], cookies: [/^aws-waf-token$/], hosts: [/\.token\.awswaf\.com$/, /\.captcha\.awswaf\.com$/, /\.edge\.sdk\.awswaf\.com$/], paths: [] },
  { id: "datadome", name: "DataDome", kind: "bot", headers: [/^x-datadome$/, /^x-datadome-cid$/, /^x-dd-b$/], cookies: [/^datadome$/], hosts: [/^(js|api-js|geo|ct)\.datadome\.co$/, /\.captcha-delivery\.com$/], paths: [] },
  { id: "human", name: "HUMAN (PerimeterX)", kind: "bot", headers: [/^x-px-[a-z-]+$/], cookies: [/^_px[23]?$/, /^_pxhd$/, /^_pxvid$/, /^_pxff_[a-z]+$/], hosts: [/(^|\.)perimeterx\.net$/, /(^|\.)px-cdn\.net$/, /(^|\.)px-cloud\.net$/, /(^|\.)pxchk\.net$/], paths: [/\/[A-Za-z0-9]{8}\/init\.js$/] },
  { id: "akamai-bot", name: "Akamai Bot Manager", kind: "bot", headers: [/^akamai-grn$/], cookies: [/^_abck$/, /^bm_sz$/, /^bm_sv$/, /^ak_bmsc$/, /^bm_mi$/], hosts: [], paths: [/\/akam\/\d+\//] },
  { id: "kasada", name: "Kasada", kind: "bot", headers: [/^x-kpsdk-[a-z]+$/], cookies: [/^KP_UIDz(-ssn)?$/], hosts: [], paths: [/\/ips\.js(\?|$)/, /\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/(fp|tl)(\?|$)/] },
  { id: "imperva", name: "Imperva (Incapsula)", kind: "waf", headers: [/^x-iinfo$/, /^x-cdn$/], cookies: [/^incap_ses_/, /^visid_incap_/, /^nlbi_/, /^reese84$/], hosts: [], paths: [/\/_Incapsula_Resource/] },
  { id: "f5-shape", name: "F5 Distributed Cloud Bot Defense (Shape)", kind: "bot", headers: [], cookies: [/^TS01[0-9a-f]{6}$/], hosts: [], paths: [] },
  { id: "recaptcha", name: "Google reCAPTCHA", kind: "captcha", headers: [], cookies: [], hosts: [/^www\.(google|recaptcha)\.(com|net)$/], paths: [/\/recaptcha\/(api|enterprise)[\w./]*/] },
  { id: "hcaptcha", name: "hCaptcha", kind: "captcha", headers: [], cookies: [], hosts: [/(^|\.)hcaptcha\.com$/], paths: [] },
  { id: "turnstile", name: "Cloudflare Turnstile", kind: "captcha", headers: [], cookies: [], hosts: [/^challenges\.cloudflare\.com$/], paths: [/\/turnstile\/v\d\//] },
  { id: "arkose", name: "Arkose Labs (FunCaptcha)", kind: "captcha", headers: [], cookies: [], hosts: [/(^|\.)arkoselabs\.com$/, /(^|\.)funcaptcha\.com$/], paths: [] },
  { id: "geetest", name: "GeeTest", kind: "captcha", headers: [], cookies: [], hosts: [/(^|\.)geetest\.com$/, /(^|\.)geevisit\.com$/], paths: [] },
  { id: "friendly-captcha", name: "Friendly Captcha", kind: "captcha", headers: [], cookies: [], hosts: [/(^|\.)friendlycaptcha\.(com|eu)$/], paths: [] },
];
// Host + path must both match for these (e.g. www.google.com is not reCAPTCHA by itself).
const NEEDS_PATH = new Set(["recaptcha", "turnstile"]);
const CHALLENGE_TITLE = /^(just a moment\.\.\.|attention required!? \| cloudflare|access denied|please verify you are a human|pardon our interruption|are you a robot\??|security check|one more step)$/i;

function run(view) {
  const bundle = view.bundle;
  const found = new Map();
  const hit = (v, cls, what, pass, ref) => {
    const x = found.get(v.id) || { id: v.id, name: v.name, kind: v.kind, classes: new Set(), signals: new Set(), passes: new Set(), ev: [] };
    x.classes.add(cls); if (x.signals.size < 12) x.signals.add(cls + ": " + what); x.passes.add(pass);
    if (ref && x.ev.length < 4 && !x.ev.some((e) => e.t === ref.t && e.id === ref.id && e.pass === ref.pass)) x.ev.push(ref);
    found.set(v.id, x);
  };
  const rlEv = [];
  const challenged = [];
  const rl = { policyHeaders: new Set(), legacyHeaders: new Set(), throttled: 0, retryAfter: 0, operations: new Set() };
  for (const p of bundle.passes || []) {
    const role = passRole(p, bundle);
    const cookieNames = new Set((((p.evidence.storage || {}).cookies) || []).map((c) => c.name));
    for (const r of p.evidence.requests || []) for (const c of r.setCookieNames || []) cookieNames.add(c);
    for (const v of VENDORS) for (const re of v.cookies) for (const c of cookieNames) if (re.test(c)) hit(v, "cookie", c, p.label, { t: "cookie", pass: p.label, id: c });
    let mainDoc = null;
    for (const r of p.evidence.requests || []) {
      const u = parseUrl(r.url);
      if (!u) continue;
      if (r.isDocument && !mainDoc) mainDoc = r;
      const names = (r.respHeaderNames || []).map((h) => String(h).toLowerCase());
      const ref = { t: "req", pass: p.label, id: r.requestId };
      for (const v of VENDORS) {
        for (const re of v.headers) for (const h of names) if (re.test(h)) hit(v, "header", h, p.label, ref);
        const hostHit = v.hosts.some((re) => re.test(u.hostname));
        const pathHit = v.paths.some((re) => re.test(u.pathname));
        if (NEEDS_PATH.has(v.id) ? hostHit && pathHit : hostHit) hit(v, "host", u.hostname, p.label, ref);
        if (pathHit && !NEEDS_PATH.has(v.id)) hit(v, "path", u.pathname.replace(/[0-9a-f-]{36}/g, "{uuid}").slice(0, 80), p.label, ref);
      }
      // Rate limits (IETF RateLimit draft and X-RateLimit-*).
      if (names.some((h) => /^ratelimit(-policy)?$/.test(h))) { names.filter((h) => /^ratelimit/.test(h)).forEach((h) => rl.policyHeaders.add(h)); rl.operations.add((r.method || "GET") + " " + u.host + u.pathname.replace(/\/\d+(?=\/|$)/g, "/{int}")); }
      if (names.some((h) => /^x-rate-?limit-/.test(h))) { names.filter((h) => /^x-rate-?limit-/.test(h)).forEach((h) => rl.legacyHeaders.add(h)); rl.operations.add((r.method || "GET") + " " + u.host + u.pathname.replace(/\/\d+(?=\/|$)/g, "/{int}")); }
      if (r.status === 429) { rl.throttled++; if (names.includes("retry-after")) rl.retryAfter++; }
      if ((r.status === 429 || names.some((h) => /^(ratelimit|x-rate-?limit-)/.test(h))) && rlEv.length < 4) rlEv.push(ref);
    }
    // Was this pass served a challenge instead of the page?
    const title = String(((p.evidence.dom || {}).title) || "").trim();
    const mitigated = mainDoc && mainDoc.respHeaders && /challenge/i.test(String(mainDoc.respHeaders["cf-mitigated"] || ""));
    const wafAction = mainDoc && mainDoc.respHeaders && /captcha|challenge|block/i.test(String(mainDoc.respHeaders["x-amzn-waf-action"] || ""));
    const st = mainDoc ? mainDoc.status : null;
    if (mitigated || wafAction || (CHALLENGE_TITLE.test(title) && (st === 403 || st === 503 || st === 429 || st === 200))) {
      challenged.push({ pass: p.label, state: role.state, status: st, why: mitigated ? "cf-mitigated: challenge" : wafAction ? "x-amzn-waf-action" : "challenge page title" });
    }
  }
  const vendors = Array.from(found.values()).map((x) => ({ id: x.id, name: x.name, kind: x.kind, status: x.classes.size >= 2 ? "CONFIRMED" : "INFERRED", signals: Array.from(x.signals), passes: Array.from(x.passes), evidence: x.ev }));
  vendors.sort((a, b) => (a.status === b.status ? a.name.localeCompare(b.name) : a.status === "CONFIRMED" ? -1 : 1));
  const rateLimit = { ietfDraft: rl.policyHeaders.size ? Array.from(rl.policyHeaders).sort() : null, legacy: rl.legacyHeaders.size ? Array.from(rl.legacyHeaders).sort() : null, throttled: rl.throttled, throttledWithRetryAfter: rl.retryAfter, operations: Array.from(rl.operations).slice(0, 20) };
  const findings = [];
  for (const c of challenged) findings.push(makeFinding({
    analyzer: "botwall@1", rule: "coverage.challenged-pass", category: "coverage", severity: "medium", confidence: "unknown", passes: [c.pass],
    title: "Pass \"" + c.pass + "\" was served a bot / WAF challenge (" + c.why + (c.status ? ", HTTP " + c.status : "") + "): what it shows is NOT the real page, and its evidence is NOT DETERMINED. The tool never solves or bypasses challenges.",
    fingerprint: "challenged|" + c.pass,
  }));
  if (vendors.length) findings.push(makeFinding({
    analyzer: "botwall@1", rule: "access.bot-management", category: "access", severity: "info", confidence: vendors.some((v) => v.status === "CONFIRMED") ? "confirmed" : "inferred",
    title: "Bot management / CAPTCHA in use: " + vendors.map((v) => v.name + " [" + v.status + "]").join(", ") + ".",
    detail: vendors.map((v) => v.name + ": " + v.signals.join("; ")).join(" | ").slice(0, 900),
    evidence: vendors.flatMap((v) => v.evidence).slice(0, 8),
    fingerprint: "botmgmt|" + vendors.map((v) => v.id).join(","),
  }));
  if (rateLimit.ietfDraft || rateLimit.legacy || rateLimit.throttled) findings.push(makeFinding({
    analyzer: "botwall@1", rule: "access.rate-limit", category: "access", severity: "info", confidence: "confirmed",
    title: "The API announces rate limits" + (rateLimit.ietfDraft ? " (IETF RateLimit headers: " + rateLimit.ietfDraft.join(", ") + ")" : "") + (rateLimit.legacy ? " (" + rateLimit.legacy.slice(0, 4).join(", ") + ")" : "") + (rateLimit.throttled ? "; " + rateLimit.throttled + " request(s) were throttled with 429" + (rateLimit.throttledWithRetryAfter ? " and Retry-After" : "") : "") + ".",
    evidence: rlEv,
    fingerprint: "ratelimit|" + (rateLimit.ietfDraft || []).concat(rateLimit.legacy || []).join(","),
  }));
  const graph = { nodes: vendors.map((v) => ({ type: "Vendor", key: v.id, attrs: { name: v.name, category: v.kind === "captcha" ? "captcha" : "bot-management" }, claims: [{ signal: "bot-vendor-" + (v.status === "CONFIRMED" ? "2-classes" : "1-class"), w: v.status === "CONFIRMED" ? 8 : 3, direct: v.status === "CONFIRMED" }] })), edges: [], attrs: [] };
  return { findings, facts: { botwall: { vendors, challenged, rateLimit, graph } } };
}

module.exports = { run, VENDORS, CHALLENGE_TITLE };
