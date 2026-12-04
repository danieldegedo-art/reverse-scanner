"use strict";

// Behavioural stack signals from response bodies (v3 M7, research 04 C4).
// Registered as the decoder plugin "infra-signals" (src/protocols/registry.js)
// so it runs inside the body worker on bodies the page itself fetched. It
// reads the raw text IN MEMORY and returns only signature ids and counts:
//   { kind: "infra.dates", style, n, styles: { style: n } }   JSON bodies
//   { kind: "infra.error", sig }                               JSON, status >= 400
//   { kind: "infra.errorPage", sig }                           HTML / text, status >= 400
// Never a value, message, path or key name.
//
// Date styles (dominant ISO-8601 serialisation of the runtime):
//   iso-ms-z      2024-05-01T10:00:00.123Z        JS Date.toJSON (Node.js)
//   iso-us-offset 2024-05-01T10:00:00.123456+00:00 Python datetime.isoformat (aware)
//   iso-us-naive  2024-05-01T10:00:00.123456      Python datetime.isoformat (naive)
//   iso-7         2024-05-01T10:00:00.1234567Z    .NET DateTime "o"
//   iso-ns-var    variable 1-9 fraction digits + Z Go RFC3339Nano (trailing zeros trimmed)
//   iso-s-z       2024-05-01T10:00:00Z            many (weak)
// Error envelopes: key-set signatures (research 04 C4.2); some literal
// default messages disambiguate frameworks with the same key set.
// All regexes are linear (no nested quantifiers) and run on capped input.

const MAX_JSON = 256 * 1024;
const MAX_HTML = 16 * 1024;
const DATE_RE = /"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(\.\d{1,9})?(Z|[+-]\d{2}:?\d{2})?"/g;

function dateStyle(frac, tz) {
  const f = frac ? frac.length - 1 : 0;
  if (!tz) return f === 6 ? "iso-us-naive" : f === 0 ? "iso-s-naive" : f === 3 ? "iso-ms-naive" : "iso-other";
  const z = tz === "Z";
  if (f === 0) return z ? "iso-s-z" : "iso-s-offset";
  if (f === 3) return z ? "iso-ms-z" : "iso-ms-offset";
  if (f === 6) return z ? "iso-us-z" : "iso-us-offset";
  if (f === 7) return "iso-7";
  return z ? "iso-ns-var" : "iso-other";
}

// JSON text -> { style, n, styles } | null
function dateStyles(text, budget) {
  const s = String(text || "").slice(0, MAX_JSON);
  const styles = {}, fracLens = new Set();
  let n = 0, m, zFrac = 0;
  DATE_RE.lastIndex = 0;
  while ((m = DATE_RE.exec(s)) && n < 500) {
    if (budget) budget.take(1);
    const st = dateStyle(m[3], m[4]);
    styles[st] = (styles[st] || 0) + 1; n++;
    if (m[3] && m[4] === "Z") { fracLens.add(m[3].length - 1); zFrac++; }
  }
  if (!n) return null;
  // Go trims trailing zeros: several fraction lengths with Z on one body.
  if (fracLens.size >= 2 && zFrac >= 3 && !fracLens.has(7)) { for (const k of ["iso-ms-z", "iso-us-z"]) delete styles[k]; styles["iso-ns-var"] = zFrac; }
  const style = Object.keys(styles).sort((a, b) => styles[b] - styles[a] || a.localeCompare(b))[0];
  return { style, n, styles };
}

// Top-level key set (+ a few literal discriminators) -> signature id | null.
// keys: array of top-level keys; o: the parsed object (only literal default
// messages and value TYPES are read).
function errorSignature(keys, o) {
  const k = new Set(keys || []);
  const has = (...xs) => xs.every((x) => k.has(x));
  const only = (...xs) => k.size === xs.length && has(...xs);
  const msg = o && typeof o.message === "string" ? o.message.slice(0, 200) : "";
  if (has("timestamp", "status", "error", "path")) return "spring-boot";
  if (has("statusCode", "message") && k.size <= 4) {
    if (/^Route [A-Z]{3,7}:\S{1,200} not found$/.test(msg) || k.has("code")) return "fastify";
    return "nestjs";
  }
  if (has("statusCode", "error", "message")) return "fastify";
  if (has("code", "details", "hint", "message")) return "postgrest";
  if (has("data", "error") && o && o.data === null && o.error && typeof o.error === "object" && "name" in o.error && "status" in o.error) return "strapi";
  if (has("type", "title", "status") && k.has("traceId")) return "aspnet-problem";
  if (has("type", "title", "status") || has("title", "status", "detail")) return "problem-json";
  if (only("detail")) return o && Array.isArray(o.detail) && o.detail.length && o.detail[0] && typeof o.detail[0] === "object" && "loc" in o.detail[0] && "msg" in o.detail[0] ? "fastapi-validation" : "detail-only";
  if (has("message", "errors") && o && o.errors && typeof o.errors === "object" && !Array.isArray(o.errors)) return "laravel";
  if (has("errors") && o && Array.isArray(o.errors) && o.errors.length && o.errors[0] && typeof o.errors[0] === "object" && "message" in o.errors[0]) return "graphql";
  if (only("status", "error")) return "rails-api";
  if (only("message") && /^(Missing Authentication Token|Forbidden|Internal server error|Endpoint request timed out|Too Many Requests|Unauthorized)$/.test(msg)) return "aws-apigw";
  if (only("error") && o && typeof o.error === "string") return "error-string";
  if (has("error", "error_description")) return "oauth2";
  return null;
}

// Default error pages (servers / frameworks), status >= 400.
const ERROR_PAGES = [
  ["express-cannot", /<pre>Cannot (?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) \/[^<]{0,300}<\/pre>/],
  ["express-cannot", /^Cannot (?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) \/\S{0,300}\s*$/],
  ["spring-whitelabel", /<h1>Whitelabel Error Page<\/h1>/],
  ["tomcat-default", /<title>HTTP Status \d{3} (?:–|-) [^<]{1,80}<\/title>|<h3>Apache Tomcat\/\d{1,2}\.\d{1,3}(?:\.\d{1,4})?<\/h3>/],
  ["nginx-default", /<center>(?:nginx|openresty)(?:\/\d{1,3}\.\d{1,3}(?:\.\d{1,4})?)?<\/center>/],
  ["apache-default", /<address>Apache(?:\/\d{1,3}\.\d{1,3}(?:\.\d{1,4})?)?[^<]{0,120} Server at [^<]{1,120}<\/address>/],
  ["iis-default", /<title>IIS \d{1,2}\.\d{1,2} Detailed Error|Microsoft-IIS\/\d{1,2}\.\d|<h2>404 - File or directory not found\.<\/h2>/],
  ["aspnet-ysod", /Server Error in '\/[^']{0,80}' Application\./],
  ["go-default", /^404 page not found\n?$/],
  ["django-default", /<h1>Not Found<\/h1><p>The requested resource was not found on this server\.<\/p>|<title>Page not found at \/[^<]{0,200}<\/title>/],
  ["werkzeug-default", /<p>The requested URL was not found on the server\. If you entered the URL manually please check your spelling and try again\.<\/p>/],
  ["rails-default", /The page you were looking for doesn(?:'|&#39;|’)t exist\./],
  ["nextjs-404", /This page could not be found\.<\/h2>|<h2[^>]{0,200}>This page could not be found\.<\/h2>/],
  ["cloudflare-error", /<span class="cf-error-type"|cf-error-details|Cloudflare Ray ID:/],
];
function errorPageSignature(text) {
  const s = String(text || "").slice(0, MAX_HTML);
  for (const [sig, re] of ERROR_PAGES) if (re.test(s)) return sig;
  return null;
}

const plugin = {
  id: "infra-signals",
  version: 1,
  transports: ["http-body"],
  sniff(meta) {
    const mime = String((meta && meta.mime) || "");
    const status = +(meta && meta.status) || 0;
    if (/json/i.test(mime)) return 0.6;
    if (status >= 400 && /html|text\/plain|^$/i.test(mime)) return 0.6;
    return 0;
  },
  decode(input, ctx) {
    const meta = input.meta || {};
    const text = input.text != null ? String(input.text) : input.buf ? input.buf.toString("utf8") : "";
    const status = +meta.status || 0;
    const records = [];
    const budget = ctx && ctx.budget;
    if (/json/i.test(meta.mime || "")) {
      const d = dateStyles(text, budget);
      if (d) records.push({ kind: "infra.dates", style: d.style, n: d.n, styles: d.styles });
      if (status >= 400 && text.length <= 64 * 1024) {
        let o = null;
        try { o = JSON.parse(text); } catch (e) { o = null; }
        if (o && typeof o === "object" && !Array.isArray(o)) {
          const sig = errorSignature(Object.keys(o).slice(0, 40), o);
          if (sig) records.push({ kind: "infra.error", sig });
        }
      }
    } else if (status >= 400) {
      const sig = errorPageSignature(text);
      if (sig) records.push({ kind: "infra.errorPage", sig });
    }
    return { records };
  },
};

module.exports = Object.assign(plugin, { dateStyles, dateStyle, errorSignature, errorPageSignature, ERROR_PAGES });
