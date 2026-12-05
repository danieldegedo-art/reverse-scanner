"use strict";

// Static-analysis extractors over one tokenizer pass (src/analyzers/js/tokenizer.js).
// Everything returned is value-free or redacted: URLs through redactUrl(),
// e-mail local parts masked, comment text secret-scrubbed, config values only
// for booleans / URLs. Evidence only - nothing here is ever executed or
// requested.
//
//  endpoints  graphql  routes  config  flags  infra  buckets  emails
//  comments   debug    admin   gating  libs (banners; retire.js matching is
//  in ./retire.js)  manifest (bundle chunk / build manifests)

const { redactUrl } = require("../../redact/mask");
const { scrubSecrets } = require("../secrets/util");
const { unescapeJs } = require("./tokenizer");
const { parseDocument, isGqlDocStart } = require("./graphql-doc");
const { chunkUrls } = require("./chunkeval");

// Per-file caps. Every drop is counted in stats.dropped (disclosed by the
// report), and duplicates never consume a cap (deduplicated on insertion).
const CAP = { endpoints: 3000, graphql: 600, routes: 200, config: 120, flags: 120, infra: 120, buckets: 60, emails: 40, comments: 60, debug: 30, admin: 60, gating: 60, libs: 60, chunks: 2000 };
const push = (arr, x, cap) => { if (arr.length < cap) arr.push(x); else arr.dropped = (arr.dropped || 0) + 1; };
const uniqBy = (arr, k) => { const s = new Set(); return arr.filter((x) => { const v = k(x); if (s.has(v)) return false; s.add(v); return true; }); };

const MIME = /^(text|application|image|audio|video|font|multipart|model)\/[a-z0-9.+-]+$/i;
const PAYWALL_WORDS = /(entitle|subscri|paywall|meter|premium|billing|checkout|payment|coupon|promo|trial|plan|offer)/i;
const ADMIN_RE = /\/(admin|internal|staff|backoffice|superuser|debug|actuator|graphiql|swagger|api-docs|metrics)(?=[/?#.]|$)/i;
const TLDS = "com|net|org|io|co|dev|app|ai|cloud|info|biz|me|tv|us|uk|de|fr|es|it|nl|be|ch|at|se|no|dk|fi|pl|cz|ru|jp|cn|in|br|au|ca|eu|xyz|site|online|tech|news|media|shop|store|blog|page|link|live|gov|edu|int|mil|local|internal|corp|lan|test";
const HOST_IN = new RegExp("(?:^|[^A-Za-z0-9.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.){1,8}(?:" + TLDS + "))(?::\\d{2,5})?(?=[/\"'`?#:\\s]|$)", "gi");
const INTERNAL = /(^localhost$|\.(local|internal|corp|lan|intranet|svc\.cluster\.local)$|(^|[.-])(dev|stg|staging|qa|uat|preprod|sandbox|test)[.-])/i;
const IP_RE = /\b((?:10|127)\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.169\.254)\b|\b(f[cd][0-9a-f]{2}(?::[0-9a-f]{0,4}){2,7})\b/gi;

function endpointKind(v) {
  if (v.length < 2 || v.length > 2048 || /\s/.test(v) || MIME.test(v)) return null;
  if (/^(https?:)?\/\/[A-Za-z0-9.-]{3,}(:\d+)?([/?#][^\s"'<>]*)?$/.test(v)) return "url";
  if (/^wss?:\/\/[A-Za-z0-9.-]{3,}/.test(v)) return "url";
  if (/^\.{0,2}\/[A-Za-z0-9_\-.~%{}:@!$&'()*+,;=/?#[\]]{2,}$/.test(v) && !/^\/\//.test(v) && !/^\/[*/]/.test(v) && /[A-Za-z]/.test(v)) return "path";
  if (/^[A-Za-z0-9_\-]{2,}\/[A-Za-z0-9_\-./{}]{2,}\.(php|aspx?|jsp|json|action|html?|js|txt|xml)(\?[^\s]*)?$/.test(v)) return "file";
  if (/^[A-Za-z0-9_\-]{1,40}\.(php|aspx?|jsp|action)$/.test(v)) return "file";
  return null;
}
function methodFrom(before) {
  let m = /\.(get|post|put|patch|delete|head)\(\s*$/i.exec(before); if (m) return m[1].toUpperCase();
  m = /open\(\s*["'`](GET|POST|PUT|PATCH|DELETE|HEAD)["'`]\s*,\s*$/i.exec(before); if (m) return m[1].toUpperCase();
  m = /method\s*:\s*["'`](GET|POST|PUT|PATCH|DELETE)["'`][^;]{0,80}$/i.exec(before); if (m) return m[1].toUpperCase();
  if (/fetch\(\s*$/.test(before) || /axios\(\s*$/.test(before)) return "GET?";
  if (/(url|baseURL|endpoint|uri|href|src|action)\s*[:=]\s*$/i.test(before)) return null;
  return null;
}
// Method named AFTER the URL inside the same call or object literal:
//   ff(we("ajax-api/2.0/x"), { method: "POST" })   { url: "api/x", method: "PUT" }
// Scans at most 200 chars forward, brace-balanced, leaving at most one
// enclosing call (the URL helper); stops at the call / object end.
const METHOD_AT = /method\s*:\s*["'`](GET|POST|PUT|PATCH|DELETE|HEAD)["'`]/y;
function methodAfter(text, from) {
  const end = Math.min(text.length, from + 200);
  let depth = 0, unwrapped = 0;
  for (let i = from; i < end; i++) {
    const c = text.charCodeAt(i);
    if (c === 34 || c === 39 || c === 96) { let j = i + 1; while (j < end && text.charCodeAt(j) !== c) { if (text.charCodeAt(j) === 92) j++; j++; } i = j; continue; }
    if (c === 109 && depth <= 1) { METHOD_AT.lastIndex = i; const m = METHOD_AT.exec(text); if (m) return m[1].toUpperCase(); }
    if (c === 40 || c === 91 || c === 123) { depth++; continue; }
    if (c === 41 || c === 93 || c === 125) {
      if (depth > 0) { depth--; continue; }
      let k = i + 1; while (k < end && /\s/.test(text[k])) k++;
      if (unwrapped < 1 && c === 41 && text[k] === ",") { unwrapped++; i = k; continue; }
      return null;
    }
    if (c === 59 && depth === 0) return null; // ;
  }
  return null;
}

// Relative API paths without a leading slash ("ajax-api/2.0/mlflow/runs",
// "api/sessions"): accepted when a segment is in the API lexicon, or the
// literal sits in a URL property / the first argument of a request call.
const RELPATH = /^[a-z][\w-]{0,60}(?:\/[\w{}\-.:%]{1,120}){1,12}\/?(?:\?[^\s"'`<>]{0,200})?$/;
const API_SEG = /(^|\/)(api|ajax-api|rest|rpc|trpc|graphql|gql|v\d{1,2}(?:\.\d{1,2})?)(\/|$|\?)/i;
const URL_KEY_CTX = /\b(url|relativeUrl|endpoint|uri|apiPath|apiUrl|requestUrl)\s*[:=]\s*$/;
const REQ_CALL_CTX = /(?:\bfetch|\baxios(?:\.\w+)?|\.(?:get|post|put|patch|delete|head|request)|\bajax|\$fetch|\bofetch|\bky(?:\.\w+)?|\brequest|\bmakeRequest|\bhttp(?:Client)?\.\w+)\(\s*$/;
const STATIC_EXT = /\.(m?js|css|png|svg|jpe?g|gif|webp|ico|woff2?|ttf|otf|map|html?|txt|md|xml|scss|less|ts|tsx|jsx|vue)(\?|$)/i;
function relPathKind(v, before) {
  if (v.length > 600 || !RELPATH.test(v) || STATIC_EXT.test(v) || MIME.test(v)) return null;
  if (API_SEG.test(v)) return "relpath";
  if (URL_KEY_CTX.test(before) || REQ_CALL_CTX.test(before)) return "relpath";
  return null;
}

// Template literal with named placeholders: `${API_URL}/users/${u.id}` ->
// "{API_URL}/users/{id}" (identifier / last member name; anything else {EXPR}).
function namedTemplate(l) {
  const parts = l.v.split("{EXPR}");
  if (parts.length - 1 !== l.x.length) return l.v;
  let out = parts[0];
  for (let i = 0; i < l.x.length; i++) {
    const m = /^\s*[A-Za-z_$][\w$]*(?:\??\.([A-Za-z_$][\w$]*))*\s*$/.exec(l.x[i]);
    const last = m ? (m[1] || l.x[i].trim()) : null;
    let name = last && /^[A-Za-z_][\w]{0,40}$/.test(last) && last.length > 2 ? last : null;
    // camelCase -> snake_case inside paths (canonical path-template names);
    // a leading base expression keeps its name.
    if (name && i > 0 || name && parts[0] !== "") name = name.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();
    out += (name ? "{" + name + "}" : "{EXPR}") + parts[i + 1];
  }
  return out;
}
function tagsFor(v) {
  const t = [];
  if (/graphql/i.test(v)) t.push("graphql");
  if (/\/v\d+(\/|$)/.test(v)) t.push("versioned");
  if (ADMIN_RE.test(v) || /(^|\/)(admin|internal|debug)(\/|$)/i.test(v)) t.push("admin/internal");
  if (PAYWALL_WORDS.test(v)) t.push("paywall/billing");
  return t;
}

// redactUrl() fully redacts anything that is not an absolute URL, so relative
// paths are redacted against a placeholder origin and returned relative.
function redactRef(v) {
  const ph = (s) => s.replace(/%7B([A-Za-z_][\w]{0,40})%7D/g, "{$1}");
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) return ph(redactUrl(v));
  if (/^\/\//.test(v)) return ph(redactUrl("https:" + v).replace(/^https:/, ""));
  const base = "https://rs.invalid";
  const r = redactUrl(base + (v.startsWith("/") ? "" : "/") + v);
  let out = r.startsWith(base) ? r.slice(base.length) : r;
  if (!v.startsWith("/")) out = out.replace(/^\//, "");
  return out.replace(/%7B([A-Za-z_][\w]{0,40})%7D/g, "{$1}");
}

function maskEmail(e) { const [l, d] = e.split("@"); return (l[0] || "?") + "***@" + d; }

function extract(src, tok, opts) {
  const o = opts || {};
  const text = String(src || "");
  const lits = tok.literals || [];
  const out = { endpoints: [], graphql: { ops: [], persisted: 0, persistedSamples: [], introspection: false, operationNames: [] }, routes: [], config: { keys: [], publicEnv: [], dangerous: [], values: [] }, flags: [], infra: { hosts: [], internal: [], ips: [] }, buckets: [], emails: [], comments: [], debug: [], admin: [], gating: { counts: {}, samples: [] }, libs: [], manifest: null, stats: { literals: lits.length, comments: (tok.comments || []).length, truncated: !!tok.truncated } };

  const dropped = {};
  const dropOne = (fam) => { dropped[fam] = (dropped[fam] || 0) + 1; };
  const pushD = (fam, arr, x, cap) => { if (arr.length < cap) arr.push(x); else dropOne(fam); };
  out.stats.dropped = dropped;
  if (o.bodyTruncated) out.stats.bodyTruncated = true;

  // ---- 1 endpoints / 11 admin (string literals; "a"+x+"b" joined) ----
  // axios-style baseURL literals of this file: when exactly one exists, the
  // relative paths of member calls (.get/.post/...) are joined to it (INFERRED).
  const bases = new Set();
  for (const l of lits) {
    if (l.v.length > 300 || bases.size > 3) continue;
    if (/\bbaseU(?:RL|rl)\s*:\s*$/.test(text.slice(Math.max(0, l.s - 16), l.s - 1)) && (/^(https?:)?\/\/[A-Za-z0-9.-]{3,}/.test(l.v) || /^\/[\w\-./]{1,200}$/.test(l.v))) bases.add(l.v);
  }
  const base = bases.size === 1 ? Array.from(bases)[0] : null;
  // Same-file base constants (`var api = "/api"` ... `fetch(api + "/x")`):
  // declared once with a URL / path literal and never reassigned in this
  // file; names of 3+ characters only (minified one-letter names collide
  // across modules). Joined values are INFERRED (baseVia says so).
  const consts = new Map();
  for (const l of lits) {
    if (l.tpl || l.v.length > 200 || consts.size >= 50) continue;
    const d = /\b(?:var|let|const)\s{1,4}([A-Za-z_$][\w$]{2,40})\s{0,4}=\s{0,4}$/.exec(text.slice(Math.max(0, l.s - 60), l.s - 1));
    if (d && (/^(https?:)?\/\/[A-Za-z0-9.-]{3,}(:\d{2,5})?(\/[\w\-./]{0,150})?$/.test(l.v) || /^\/[\w\-./]{1,150}$/.test(l.v)) && !STATIC_EXT.test(l.v)) consts.set(d[1], consts.has(d[1]) ? null : { v: l.v, s: l.s });
  }
  if (consts.size) {
    const assigns = new Map();
    const asRe = /(^|[^\w$.])([A-Za-z_$][\w$]{2,40})\s{0,8}=(?![=>])/g; let am, k2 = 0;
    while ((am = asRe.exec(text)) && k2++ < 500000) if (consts.has(am[2])) assigns.set(am[2], (assigns.get(am[2]) || 0) + 1);
    for (const [k, c] of consts) if (!c || (assigns.get(k) || 0) !== 1) consts.delete(k);
  }
  const constDecl = new Map(Array.from(consts.entries()).map(([k, c]) => [c.s, k]));
  const usedConsts = new Set();
  const consumed = new Set();
  const epSeen = new Map();
  for (let i = 0; i < lits.length; i++) {
    if (consumed.has(i)) continue;
    const l = lits[i];
    let v = l.tpl && l.x ? namedTemplate(l) : l.v;
    let tplBase = null;
    const lead = /^\{([A-Za-z_][\w]{0,40})\}(?=\/)/.exec(v);
    if (lead) { tplBase = lead[1]; v = v.slice(lead[0].length); } // `${API_URL}/users` -> base API_URL, path /users
    // join "lit" + expr + "lit" (one hop) into a template with {EXPR}; the
    // second literal is consumed (never an endpoint of its own)
    const nx = lits[i + 1];
    let end = l.e;
    if (nx && /[/=?&]$/.test(v) && nx.v.length < 200 && nx.s - l.e < 90 && /^\s*\+\s*[A-Za-z_$][\w$.[\]()]{0,60}\s*\+\s*$/.test(text.slice(l.e + 1, nx.s - 1))) { v = v + "{EXPR}" + nx.v; consumed.add(i + 1); end = nx.e; }
    else if (/\/$/.test(v) && /^\s{0,4}\+\s{0,4}[A-Za-z_$][\w$.]{0,60}\s{0,4}[),]/.test(text.slice(l.e + 1, l.e + 80))) v = v + "{EXPR}";
    let before = text.slice(Math.max(0, l.s - 41), l.s - 1);
    let constBase = null;
    const cj = /(?:^|[^\w$.])([A-Za-z_$][\w$]{2,40})\s{0,4}\+\s{0,4}$/.exec(before);
    if (cj && consts.has(cj[1]) && /^\//.test(v) && !tplBase) {
      constBase = cj[1]; v = consts.get(cj[1]).v.replace(/\/+$/, "") + v; usedConsts.add(cj[1]);
      before = text.slice(Math.max(0, l.s - 82), l.s - 1 - (before.length - (cj.index + cj[0].indexOf(cj[1])))).slice(-41); // the call context precedes the constant
    }
    let kind = endpointKind(v);
    if (!kind) kind = relPathKind(v, before);
    if (!kind) continue;
    let method = methodFrom(before);
    if (!method || method === "GET?") method = methodAfter(text, end + 1) || method;
    const call = REQ_CALL_CTX.test(before) || /open\(/.test(before);
    const ep = { method: method || null, url: redactRef(v.slice(0, 400)), kind, tags: tagsFor(v), call };
    if (constDecl.has(l.s)) ep.constDecl = constDecl.get(l.s);
    if (tplBase) ep.base = "{" + tplBase + "}";
    else if (constBase) ep.baseVia = "constant " + constBase + " (same file)";
    else if (base && (kind === "path" || kind === "relpath") && /\.(get|post|put|patch|delete|head|request)\(\s*$/.test(before)) { ep.base = redactRef(base); ep.baseVia = "axios baseURL (same file)"; }
    const key = (ep.method || "") + " " + ep.url;
    if (epSeen.has(key)) { epSeen.get(key).n = (epSeen.get(key).n || 1) + 1; continue; }
    if (out.endpoints.length >= CAP.endpoints) { dropOne("endpoints"); continue; }
    epSeen.set(key, ep);
    out.endpoints.push(ep);
    if (ADMIN_RE.test(v)) pushD("admin", out.admin, { url: ep.url, via: "string literal" }, CAP.admin);
  }
  for (const e of out.endpoints) delete e.n;
  // A base constant's own declaration is not an endpoint once it was joined.
  if (usedConsts.size) out.endpoints = out.endpoints.filter((e) => !(e.constDecl && usedConsts.has(e.constDecl)));
  for (const e of out.endpoints) delete e.constDecl;

  // ---- 2 GraphQL ----
  // Documents are matched on the UNESCAPED literal text (a minified
  // `_taggedTemplateLiteral(["\n  query X {..."])` keeps "\n" as two chars),
  // parsed (graphql-doc.js), and every definition is recorded once: fragments
  // repeated across documents are counted as duplicates, never re-added.
  const opSeen = new Map();
  let gqlDocs = 0, gqlDup = 0;
  for (const l of lits) {
    const raw = l.esc ? unescapeJs(l.v) : l.v;
    const before = text.slice(Math.max(0, l.s - 30), l.s);
    const tagged = /(gql|graphql)\s*\(?\s*`?$|\/\*\s*GraphQL\s*\*\/\s*`?$|_taggedTemplateLiteral\w*\(\s*\[\s*["'`]?$/i.test(before);
    const starts = isGqlDocStart(raw);
    if (!starts && !(tagged && /\{/.test(raw))) continue;
    if (/__schema/.test(raw)) out.graphql.introspection = true;
    let doc = null;
    try { doc = parseDocument(raw, { maxTokens: 20000 }); } catch (e) { doc = null; }
    const defs = doc && doc.defs.length ? doc.defs : [];
    if (!defs.length) {
      const m = /^\s*(query|mutation|subscription|fragment)\s+([A-Za-z_][\w]{0,80})/.exec(raw);
      if (!m && !tagged) continue;
      defs.push({ type: m ? m[1] : "query", name: m ? m[2] : null, root: [], vars: [] });
    }
    gqlDocs++;
    for (const d of defs) {
      const type = d.type, name = d.name || "(anonymous)";
      const key = type + " " + name;
      if (opSeen.has(key)) { gqlDup++; continue; }
      if (out.graphql.ops.length >= CAP.graphql) { dropOne("graphql"); continue; }
      const root = (d.root || [])[0] || null;
      const op = { type, name, root, entitlement: /(unlock|grant|redeem|entitle|subscribe|purchase|checkout|coupon|trial)/i.test(name + " " + (root || "")) };
      if (d.on) op.on = d.on;
      if ((d.root || []).length > 1) op.roots = d.root.slice(0, 12);
      if ((d.vars || []).length) op.vars = d.vars.slice(0, 20).map((x) => x.name + ":" + x.type);
      opSeen.set(key, op);
      out.graphql.ops.push(op);
    }
  }
  out.graphql.documents = gqlDocs;
  out.graphql.duplicates = gqlDup;
  let gm; const opRe = /operationName\s*:\s*["'`]([A-Za-z_]\w{0,80})["'`]/g; let n = 0;
  while ((gm = opRe.exec(text)) && n++ < 200) if (out.graphql.operationNames.length < 100 && !out.graphql.operationNames.includes(gm[1])) out.graphql.operationNames.push(gm[1]);
  if (/persistedQuery/.test(text)) { const ph = /sha256Hash\s*:\s*["'`]([0-9a-f]{64})["'`]/g; n = 0; while ((gm = ph.exec(text)) && n++ < 500) { out.graphql.persisted++; if (out.graphql.persistedSamples.length < 10) out.graphql.persistedSamples.push(gm[1].slice(0, 12)); } }

  // ---- 3 client routes ----
  const routeRe = /(?:\bpath\s*:\s*|<Route[^>]{0,80}\bpath=)["'`](\/?[A-Za-z0-9_\-/:*?.()[\]{}]{1,200})["'`]/g; n = 0;
  while ((gm = routeRe.exec(text)) && n++ < 2000) if (!out.routes.includes(gm[1])) pushD("routes", out.routes, gm[1], CAP.routes);
  out.routes = Array.from(new Set(out.routes));
  for (const r of out.routes) if (ADMIN_RE.test("/" + r.replace(/^\//, ""))) pushD("admin", out.admin, { url: r, via: "client route" }, CAP.admin);

  // ---- 4 config / env ----
  const envRe = /\b((?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|GATSBY|EXPO_PUBLIC|VUE_APP)_[A-Z0-9_]{2,80})\b(?:["'`]?\s*[:=]\s*(["'`][^"'`\n]{0,300}["'`]|true|false|!0|!1))?/g; n = 0;
  while ((gm = envRe.exec(text)) && n++ < 2000) {
    const k = gm[1];
    if (!out.config.publicEnv.includes(k) && out.config.publicEnv.length < CAP.config) out.config.publicEnv.push(k);
    if (/(SECRET|PRIVATE|PASSWORD|SERVICE_ROLE|ADMIN|TOKEN_SECRET)/.test(k) && !out.config.dangerous.includes(k)) out.config.dangerous.push(k);
    if (gm[2]) { const raw = gm[2].replace(/^["'`]|["'`]$/g, ""); const val = /^(true|false|!0|!1)$/.test(raw) ? raw.replace("!0", "true").replace("!1", "false") : /^https?:\/\//.test(raw) ? redactUrl(raw) : null; if (val != null && out.config.values.length < 60) out.config.values.push({ key: k, value: val }); }
  }
  const cfgRe = /window\.(__(?:ENV|CONFIG|APP_CONFIG|RUNTIME_CONFIG|INITIAL_STATE|APOLLO_STATE|PRELOADED_STATE)__|__NEXT_DATA__|__NUXT__)\s*=/g; n = 0;
  while ((gm = cfgRe.exec(text)) && n++ < 50) if (!out.config.keys.includes(gm[1])) out.config.keys.push(gm[1]);
  const vite = /\{\s*BASE_URL\s*:\s*["'`]([^"'`]{0,100})["'`]\s*,\s*MODE\s*:\s*["'`](\w{1,20})["'`]\s*,\s*DEV\s*:\s*(true|false|!0|!1)/.exec(text);
  if (vite) out.config.values.push({ key: "import.meta.env.MODE", value: vite[2] }, { key: "import.meta.env.DEV", value: /true|!0/.test(vite[3]) ? "true" : "false" });

  // ---- 5 feature flags ----
  const flagRe = /\b(useFlag|variation|isEnabled|getFeatureValue|isOn|isFeatureEnabled|useFeatureFlag|getFlag|useFeatureIsOn|getBooleanValue)\(\s*["'`]([\w.:\-/]{2,80})["'`]/g; n = 0;
  while ((gm = flagRe.exec(text)) && n++ < 2000) { if (!out.flags.some((f) => f.name === gm[2])) pushD("flags", out.flags, { name: gm[2], via: gm[1], paywall: PAYWALL_WORDS.test(gm[2]) || /(limit|quota|free|wall)/i.test(gm[2]) }, CAP.flags); }
  out.flags = uniqBy(out.flags, (f) => f.name);

  // ---- 6 infrastructure ----
  for (const l of lits) {
    if (l.v.length > 2048) continue;
    HOST_IN.lastIndex = 0; let hm, k = 0;
    while ((hm = HOST_IN.exec(l.v)) && k++ < 5) {
      const h = hm[1].toLowerCase();
      if (/^(www\.w3\.org|schema\.org|example\.(com|org|net))$/.test(h) || /\.(js|css|png|svg|jpg|json|map|html)$/i.test(h)) continue;
      if (!out.infra.hosts.includes(h)) pushD("infra", out.infra.hosts, h, CAP.infra);
      if (INTERNAL.test(h) && !out.infra.internal.includes(h)) pushD("infra", out.infra.internal, h, CAP.infra);
    }
    if (/^localhost(:\d+)?$/.test(l.v) && !out.infra.internal.includes("localhost")) out.infra.internal.push("localhost");
  }
  IP_RE.lastIndex = 0; n = 0;
  while ((gm = IP_RE.exec(text)) && n++ < 2000) { const ip = gm[1] || gm[2]; if (!out.infra.ips.includes(ip)) pushD("infra", out.infra.ips, ip, CAP.infra); }

  // ---- 7 cloud storage ----
  const bucketRes = [
    [/\b([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3[.-](?:[a-z0-9-]{1,30}\.)?amazonaws\.com/g, "S3"],
    [/\bs3:\/\/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])/g, "S3"], [/arn:aws:s3:::([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])/g, "S3"],
    [/(?<![a-z0-9.-])s3[.-](?:[a-z0-9-]{1,30}\.)?amazonaws\.com\/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])(?=[/?"'`]|$)/g, "S3"],
    [/storage\.googleapis\.com\/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])/g, "GCS"], [/\bgs:\/\/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])/g, "GCS"],
    [/\b([a-z0-9]{3,24})\.blob\.core\.windows\.net/g, "Azure Blob"], [/firebasestorage\.googleapis\.com\/v0\/b\/([a-z0-9][a-z0-9.-]{1,100})/g, "Firebase Storage"],
    [/\b([a-z0-9][a-z0-9-]{1,61})\.[a-z0-9-]{2,20}\.digitaloceanspaces\.com/g, "DO Spaces"], [/\b(pub-[0-9a-f]{32}|[a-z0-9][a-z0-9-]{1,61})\.r2\.dev/g, "Cloudflare R2"],
  ];
  for (const [re, prov] of bucketRes) { re.lastIndex = 0; n = 0; while ((gm = re.exec(text)) && n++ < 200) if (!out.buckets.some((b) => b.name === gm[1] && b.provider === prov)) pushD("buckets", out.buckets, { provider: prov, name: gm[1] }, CAP.buckets); }

  // ---- 8 e-mails (masked) ----
  const emRe = /\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,6}\.[A-Za-z]{2,24})\b/g; n = 0;
  while ((gm = emRe.exec(text)) && n++ < 5000) {
    const dom = gm[2].toLowerCase();
    if (/^\d+x$/.test(gm[1]) || /^(example|domain|email|test)\.(com|org|net)$/.test(dom) || gm[1] === "git" || /\.(png|jpe?g|svg|webp|gif|js|css)$/i.test(dom)) continue;
    const e = maskEmail(gm[1] + "@" + dom);
    if (!out.emails.includes(e)) pushD("emails", out.emails, e, CAP.emails);
  }

  // ---- 9 developer comments ----
  for (const c of tok.comments || []) {
    const m = /\b(TODO|FIXME|HACK|XXX|BUG|SECURITY|password|secret|token|internal|remove before|debug)\b/i.exec(c.v);
    if (!m || /^[!*]?\s*(@license|@preserve|For license information)/i.test(c.v.trim())) continue;
    const t = scrubSecrets(c.v.replace(/\s+/g, " ").trim()).replace(/\b[A-Za-z0-9._%+-]{1,64}@([A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24})\b/g, (x, d) => "***@" + d).slice(0, 120);
    pushD("comments", out.comments, { tag: m[1].toUpperCase(), text: t }, CAP.comments);
  }

  // ---- 10 debug indicators ----
  const dbg = [[/\bdebug\s*[:=]\s*(?:true|!0)\b/, "debug flag set to true"], [/NODE_ENV["'`]?\s*[:=]\s*["'`]development["'`]/, "NODE_ENV=development"], [/\breact(?:-dom)?\.development\.js|ReactDOM\.render is no longer supported|Warning: Each child in a list should have a unique "key"/, "React development build"],
    [/Vue\.config\.devtools\s*=\s*(?:true|!0)/, "Vue devtools enabled"], [/__REDUX_DEVTOOLS_EXTENSION_COMPOSE__/, "Redux devtools hook"], [/sourceMappingURL=data:/, "inline source map shipped"]];
  for (const [re, what] of dbg) if (re.test(text)) pushD("debug", out.debug, what, CAP.debug);
  const consoleN = (text.match(/\bconsole\.(?:log|debug|trace)\(/g) || []).length;
  if (consoleN) out.debug.push("console.log/debug/trace calls: " + consoleN + " (" + Math.round((consoleN * 100000) / Math.max(1, text.length)) + " per 100 KB)");

  // ---- 12 client-side access checks (the paywall-relevant one) ----
  const gate = [
    [/\.(isPremium|isSubscriber|isPaid|isPro|hasAccess|hasSubscription|isEntitled|articlesRemaining|freeArticles|meter\w{0,30}|paywall\w{0,30})\b/g, "entitlement property read"],
    [/\bentitlements?\.(includes|has|some|indexOf)\(/g, "entitlement list check"],
    [/\b(plan|tier|subscription)\.(status|tier|level)\s*[!=]==?/g, "plan / tier comparison"],
    [/\brole\s*[!=]==?\s*["'`](admin|premium|pro|subscriber)["'`]/g, "role comparison"],
    [/localStorage\.(?:getItem|setItem)\(\s*["'`]([^"'`]{0,20}(?:meter|paywall|articleCount|article_count|views|reads|pv)[^"'`]{0,30})["'`]/gi, "meter counter in localStorage"],
    [/document\.cookie[^;]{0,80}(meter|paywall|views|articles?_?read)/gi, "meter counter in document.cookie"],
  ];
  for (const [re, kind] of gate) {
    re.lastIndex = 0; n = 0;
    while ((gm = re.exec(text)) && n++ < 500) {
      out.gating.counts[kind] = (out.gating.counts[kind] || 0) + 1;
      if (out.gating.samples.length < CAP.gating && out.gating.samples.filter((s) => s.kind === kind).length < 8) {
        const snip = scrubSecrets(text.slice(Math.max(0, gm.index - 30), Math.min(text.length, gm.index + gm[0].length + 30)).replace(/\s+/g, " "));
        out.gating.samples.push({ kind, expr: snip.slice(0, 120) });
      }
    }
  }

  // ---- 13 library banners (retire.js matching happens in ./retire.js) ----
  const banRe = /\/\*[!*]?\s*(?:@license\s+)?([A-Za-z][\w.\- ]{1,40}?)\s+v?(\d{1,3}\.\d{1,3}(?:\.\d{1,4})?(?:-[\w.]{1,20})?)\b/g; n = 0;
  while ((gm = banRe.exec(text)) && n++ < 300) { const name = gm[1].trim().replace(/\s+(JavaScript Library|library|framework)$/i, ""); if (name.length >= 2 && !/^(version|v|copyright|license)$/i.test(name)) pushD("libs", out.libs, { name: name.toLowerCase(), version: gm[2], via: "banner comment" }, CAP.libs); }
  out.libs = uniqBy(out.libs, (l) => l.name + "@" + l.version);

  // ---- privacy-relevant APIs (counts only) ----
  out.privacy = { gpcRead: /navigator\.globalPrivacyControl/.test(text), canvasFingerprint: /\.toDataURL\(|getImageData\(/.test(text) && /measureText|fillText/.test(text), webglUnmasked: /UNMASKED_(RENDERER|VENDOR)_WEBGL/.test(text), audioFingerprint: /OfflineAudioContext|createDynamicsCompressor/.test(text), paymentRequest: /new PaymentRequest\(|ApplePaySession/.test(text) };

  // ---- bundle / build manifests ----
  out.manifest = bundleManifest(text, o);
  // Client-side validation rules (zod / yup / Joi chains): field names + rule kinds.
  try { out.validation = require("./validation").extractValidation(src); } catch (e) { out.validation = []; }
  // Protobuf schemas shipped by generated client code (protobuf-es / connect-es / protobuf.js).
  try { const pd = require("../../protocols/proto-desc").extractProtoDescriptors(src); if (pd.files.length || pd.messages.length || pd.services.length) out.protobuf = pd; } catch (e) { /* best effort */ }
  return out;
}

// Bundle manifests: webpack, Next.js, Vite, Nuxt, Remix/React Router, Angular.
// Returns chunk URLs as written (relative to the public path); the caller
// resolves and (opt-in) fetches them.
function bundleManifest(text, o) {
  const m = { kinds: [], publicPath: null, buildId: null, chunks: [], routes: [], manifests: [] };
  const add = (u) => { if (m.chunks.length < CAP.chunks && u && !m.chunks.includes(u) && /\.(m?js|css)(\?|$)/.test(u)) m.chunks.push(u); };
  let g, n = 0;
  // webpack: __webpack_require__.p = "..."; chunk maps {id:"hash"} + ".js"
  const pp = /(?:__webpack_require__|\b[a-z]{1,3})\.p\s*=\s*["'`]([^"'`]{1,200})["'`]/.exec(text);
  if (/webpackChunk|__webpack_require__|webpackJsonp/.test(text)) m.kinds.push("webpack");
  if (pp) m.publicPath = pp[1];
  // webpack 5 runtimes: the chunk-filename functions evaluated by the
  // restricted evaluator (ternary chains, named + hash maps, hash-only maps).
  const ce = chunkUrls(text, { max: CAP.chunks });
  if (ce.fns) { m.runtimeFns = ce.fns; for (const c of ce.chunks) add(c); }
  if (ce.failed) m.runtimeFnsFailed = ce.failed;
  if (ce.budgetExhausted) m.runtimeBudgetExhausted = true;
  // Vite / rolldown preload dependency map: __vite__mapDeps(..., m.f = [...])
  const vd = /__vite__mapDeps\s*=\s*\([^)]{0,80}\)\s*=>[^[]{0,120}\[((?:\s*["'][^"'\s]{1,200}["']\s*,?){1,3000})\]/.exec(text);
  if (vd) { if (!m.kinds.includes("Vite")) m.kinds.push("Vite"); const re = /["']([^"'\s]{1,200})["']/g; let x, k = 0; while ((x = re.exec(vd[1])) && k++ < 3000) add(x[1]); }
  const u = ce.fns ? null : /["'`]([\w/.-]{0,80}?(?:static\/chunks\/|chunks\/|js\/)?)["'`]\s*\+\s*(?:\(\s*)?\{((?:\s*["']?\d{1,6}["']?\s*:\s*["'][\w.-]{1,60}["']\s*,?){1,800})\}\s*\[\s*\w{1,3}\s*\]\s*(?:\|\|\s*\w{1,3}\s*\)?)?\s*\+\s*["'`]([\w.-]{0,30}\.(?:m?js|css))["'`]/.exec(text);
  if (u) {
    const pairs = u[2].match(/["']?\d{1,6}["']?\s*:\s*["'][\w.-]{1,60}["']/g) || [];
    for (const p of pairs.slice(0, CAP.chunks)) { const mm = /["']?(\d{1,6})["']?\s*:\s*["']([\w.-]{1,60})["']/.exec(p); add(u[1] + mm[2] + u[3]); }
  }
  // Next.js
  const bm = /self\.__BUILD_MANIFEST\s*=\s*(\{[\s\S]{0,200000}?\});?\s*self\.__BUILD_MANIFEST_CB/.exec(text) || /self\.__BUILD_MANIFEST\s*=\s*(?:function\([^)]*\)\{return\s*)?(\{[\s\S]{0,200000}?\})/.exec(text);
  if (bm || /_next\/static\//.test(text)) m.kinds.push("Next.js");
  if (bm) {
    const routeRe = /["'](\/[^"']{0,200})["']\s*:\s*\[/g; n = 0;
    while ((g = routeRe.exec(bm[1])) && n++ < 1000) if (m.routes.length < 300 && !m.routes.includes(g[1])) m.routes.push(g[1]);
    const chunkRe = /["'](static\/[^"']{1,200}\.(?:m?js|css))["']/g; n = 0;
    while ((g = chunkRe.exec(bm[1])) && n++ < 2000) add("/_next/" + g[1]);
  }
  const bid = /\/_next\/static\/([\w-]{8,64})\/_(?:build|ssg)Manifest\.js/.exec(text) || (o.buildId ? [null, o.buildId] : null);
  if (bid) { m.buildId = bid[1]; m.manifests.push("/_next/static/" + bid[1] + "/_buildManifest.js", "/_next/static/" + bid[1] + "/_ssgManifest.js"); }
  // Vite
  const vp = /__vitePreload\(\s*\(\)\s*=>\s*import\(\s*["'`]([^"'`]{1,200})["'`]/g; n = 0;
  while ((g = vp.exec(text)) && n++ < 1000) { if (!m.kinds.includes("Vite")) m.kinds.push("Vite"); add(g[1]); }
  // Nuxt 3
  if (/\/_nuxt\//.test(text) && /__NUXT__|nuxt/i.test(text)) { m.kinds.push("Nuxt"); m.manifests.push("/_nuxt/builds/latest.json"); }
  // Remix / React Router
  if (/__remixManifest|__reactRouterManifest/.test(text)) { m.kinds.push("Remix/React Router"); const rr = /["']?id["']?\s*:\s*["'](routes\/[^"']{1,120})["'][^}]{0,300}?hasLoader\s*:\s*(!0|!1|true|false)/g; n = 0; while ((g = rr.exec(text)) && n++ < 500) if (m.routes.length < 300) m.routes.push(g[1] + (/!0|true/.test(g[2]) ? " (loader)" : "")); }
  // Angular / generic dynamic imports
  const di = /\bimport\(\s*["'`](\.{1,2}\/[^"'`]{1,200}\.m?js)["'`]\s*\)/g; n = 0;
  while ((g = di.exec(text)) && n++ < 1000) { if (/chunk-[A-Z0-9]{6,}/.test(g[1]) && !m.kinds.includes("Angular")) m.kinds.push("Angular"); add(g[1]); }
  if (/loadChildren\s*:/.test(text) && !m.kinds.includes("Angular")) m.kinds.push("Angular");
  if (/ngsw-worker\.js|ngsw\.json/.test(text)) m.manifests.push("/ngsw.json");
  if (/asset-manifest\.json/.test(text)) m.manifests.push("/asset-manifest.json");
  // Workbox service workers (v3 M5 A9): precache entries (chunk URLs), runtime
  // caching routes (string / regex patterns as written) and strategies.
  if (/precacheAndRoute|__WB_MANIFEST|workbox[-.]/.test(text)) {
    if (!m.kinds.includes("Workbox")) m.kinds.push("Workbox");
    const wb = { precache: 0, routes: [], strategies: {} };
    const pi = text.search(/precacheAndRoute\s*\(|__WB_MANIFEST\s*=|precache\s*\(\s*\[/);
    if (pi >= 0) {
      const win = text.slice(pi, pi + 1024 * 1024);
      const pe = /\{\s{0,8}(?:["']?revision["']?\s{0,4}:\s{0,4}(?:["'][^"'\n]{0,80}["']|null)\s{0,4},\s{0,8})?["']?url["']?\s{0,4}:\s{0,4}["']([^"'\s]{1,200})["']/g; n = 0;
      while ((g = pe.exec(win)) && n++ < 5000) { wb.precache++; add(g[1]); }
    }
    const rr = /registerRoute\(\s{0,8}(?:new\s+RegExp\(\s{0,4})?(["'`])([^"'`\n]{1,200})\1|registerRoute\(\s{0,8}\/((?:\\.|[^/\n\\]){1,200})\/[gimsuy]{0,6}/g; n = 0;
    while ((g = rr.exec(text)) && n++ < 500) { const r = g[2] != null ? redactRef(g[2]) : "regex " + redactRef(g[3].replace(/\\\//g, "/")); if (wb.routes.length < 30 && !wb.routes.includes(r)) wb.routes.push(r); }
    const st = /new\s+(?:[\w$]{1,40}\.){0,3}(NetworkFirst|CacheFirst|StaleWhileRevalidate|NetworkOnly|CacheOnly)\s*\(/g; n = 0;
    while ((g = st.exec(text)) && n++ < 500) wb.strategies[g[1]] = (wb.strategies[g[1]] || 0) + 1;
    m.workbox = wb;
  }
  if (!m.kinds.length && !m.chunks.length && !m.manifests.length) return null;
  m.kinds = Array.from(new Set(m.kinds));
  return m;
}

module.exports = { extract, bundleManifest, endpointKind, redactRef, CAP };
