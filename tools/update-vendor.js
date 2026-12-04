#!/usr/bin/env node
"use strict";

// Maintainer tool: refresh the vendored infrastructure data (v3 M7).
// NEVER run during a scan; the app only reads the pinned, checksummed files.
//
//   node tools/update-vendor.js --print-urls
//       list the source URLs (download them with any client, e.g. curl
//       through a proxy, into one directory, under the listed file names)
//   node tools/update-vendor.js --from <dir> [--date YYYY-MM-DD] [--only ipranges,iata,wappalyzer]
//       build vendor/infra/*.json from the downloaded files, and update the
//       sha256 / fetched date of every vendor/infra entry in vendor/VENDOR.json
//   node tools/update-vendor.js --fetch <dir>
//       download the sources with Node's fetch into <dir> first (direct
//       connections only; behind a proxy use --print-urls + curl)
//   node tools/update-vendor.js --checksums
//       recompute sha256 for the hand-written vendor/infra files only
//
// Sources (facts, published for customers to consume; see VENDOR.json notes):
//   AWS ip-ranges.json (official). Google Cloud, Google services, Azure,
//   Cloudflare, Fastly, Oracle, DigitalOcean, GitHub, Linode, Vultr and the
//   BGP/ASN-derived hosting lists come from the rezmoss/cloud-provider-ip-
//   addresses mirror (CC0-1.0; it re-publishes the official lists daily and
//   records each upstream URL), because several official hosts are not
//   reachable from every build environment. Airport (POP) coordinates:
//   OurAirports (public domain). Technology rules: npm wappalyzer@6.10.54, the
//   last MIT-licensed release (later releases are GPL-3.0 or proprietary and
//   MUST NOT be used).

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const zlib = require("zlib");
const ipr = require("../src/infra/ipranges");

const ROOT = path.resolve(__dirname, "..");
const VDIR = path.join(ROOT, "vendor");
const MIRROR = "https://raw.githubusercontent.com/rezmoss/cloud-provider-ip-addresses/main/";

// provider id -> { file, url, kind, upstream, priority, serviceFilter? }
const IP_SOURCES = [
  { id: "aws", provider: "aws", file: "aws.json", url: "https://ip-ranges.amazonaws.com/ip-ranges.json", kind: "published", upstream: "https://ip-ranges.amazonaws.com/ip-ranges.json", format: "aws" },
  { id: "gcp", provider: "gcp", file: "googlecloud_ips.csv", meta: "googlecloud_meta.json", url: MIRROR + "googlecloud/googlecloud_ips.csv", kind: "published", upstream: "https://www.gstatic.com/ipranges/cloud.json", format: "csv" },
  { id: "google", provider: "google", file: "googleservices_ips.csv", meta: "googleservices_meta.json", url: MIRROR + "googleservices/googleservices_ips.csv", kind: "published", upstream: "https://www.gstatic.com/ipranges/goog.json minus cloud.json", format: "csv", service: "Google services" },
  { id: "azure", provider: "azure", file: "azure_ips.csv", meta: "azure_meta.json", url: MIRROR + "azure/azure_ips.csv", kind: "published", upstream: "Azure ServiceTags_Public (download id 56519)", format: "csv", serviceFilter: /^(AzureCloud\.[a-z0-9]+|AzureFrontDoor\.Frontend)$/ },
  { id: "cloudflare", provider: "cloudflare", file: "cloudflare_ips.csv", meta: "cloudflare_meta.json", url: MIRROR + "cloudflare/cloudflare_ips.csv", kind: "published", upstream: "https://www.cloudflare.com/ips-v4 and ips-v6", format: "csv", service: "edge" },
  { id: "fastly", provider: "fastly", file: "fastly_ips.csv", meta: "fastly_meta.json", url: MIRROR + "fastly/fastly_ips.csv", kind: "published", upstream: "https://api.fastly.com/public-ip-list", format: "csv", service: "edge" },
  { id: "oracle", provider: "oracle", file: "oracle_ips.csv", meta: "oracle_meta.json", url: MIRROR + "oracle/oracle_ips.csv", kind: "published", upstream: "https://docs.oracle.com/iaas/tools/public_ip_ranges.json", format: "csv" },
  { id: "digitalocean", provider: "digitalocean", file: "digitalocean_ips.csv", meta: "digitalocean_meta.json", url: MIRROR + "digitalocean/digitalocean_ips.csv", kind: "published", upstream: "https://digitalocean.com/geo/google.csv", format: "csv" },
  { id: "github", provider: "github", file: "github_ips.csv", meta: "github_meta.json", url: MIRROR + "github/github_ips.csv", kind: "published", upstream: "https://api.github.com/meta", format: "csv", serviceFilter: /^(pages|web|api|git|packages|copilot|actions_macos|codespaces|importer|hooks|dependabot)$/ },
  { id: "linode", provider: "linode", file: "linode_ips.csv", meta: "linode_meta.json", url: MIRROR + "linode/linode_ips.csv", kind: "published", upstream: "https://geoip.linode.com/", format: "csv" },
  { id: "vultr", provider: "vultr", file: "vultr_ips.csv", meta: "vultr_meta.json", url: MIRROR + "vultr/vultr_ips.csv", kind: "published", upstream: "https://geofeed.constant.com/", format: "csv" },
  // BGP / ASN-derived hosting networks: an ASN match is INFERRED only.
  ...["akamai", "hetzner", "ovhcloud", "scaleway", "bunny", "gcore", "imperva", "sucuri", "alibaba", "tencent", "cachefly"].map((p) => ({ id: p, provider: p, file: p + "_ips.csv", meta: p + "_meta.json", url: MIRROR + p + "/" + p + "_ips.csv", kind: "asn", upstream: "BGP announced prefixes (RIPEstat), via the mirror", format: "csv" })),
];
const OTHER_SOURCES = [
  { id: "iata", file: "airports.csv", url: "https://raw.githubusercontent.com/davidmegginson/ourairports-data/main/airports.csv", upstream: "https://ourairports.com/data/airports.csv" },
  { id: "wappalyzer", file: "wappalyzer-6.10.54.tgz", url: "https://registry.npmjs.org/wappalyzer/-/wappalyzer-6.10.54.tgz", sha256: "998a9f423760ac45344043e61f7669b1147ee6277a9ae0bd1de1880423b21d06" },
];

const sha256 = (buf) => crypto.createHash("sha256").update(buf).digest("hex");
const today = () => new Date().toISOString().slice(0, 10);
function arg(name) { const i = process.argv.indexOf(name); return i >= 0 ? process.argv[i + 1] : null; }
function writeJson(rel, obj) { const p = path.join(VDIR, rel); fs.mkdirSync(path.dirname(p), { recursive: true }); const text = JSON.stringify(obj) + "\n"; fs.writeFileSync(p, text); return { rel, bytes: Buffer.byteLength(text), sha256: sha256(Buffer.from(text)) }; }

function parseCsvLine(l) {
  const out = []; let cur = "", q = false;
  for (let i = 0; i < l.length; i++) {
    const c = l[i];
    if (q) { if (c === '"') { if (l[i + 1] === '"') { cur += '"'; i++; } else q = false; } else cur += c; }
    else if (c === '"') q = true; else if (c === ",") { out.push(cur); cur = ""; } else cur += c;
  }
  out.push(cur);
  return out.map((x) => x.replace(/\r$/, ""));
}
function readCsv(file) {
  const lines = fs.readFileSync(file, "utf-8").split("\n").filter(Boolean);
  const h = parseCsvLine(lines[0]);
  return lines.slice(1).map((l) => { const r = parseCsvLine(l); const o = {}; h.forEach((k, i) => { o[k] = r[i]; }); return o; });
}

// ---------------------------------------------------------------- IP ranges
const AWS_SERVICE_PRIORITY = { AMAZON: 0, EC2: 1 };
function buildIpRanges(dir, date) {
  const labels = [], labelIdx = new Map(), entries = [], sources = [];
  const label = (s) => { if (!labelIdx.has(s)) { labelIdx.set(s, labels.length); labels.push(s); } return labelIdx.get(s); };
  const clean = (s) => String(s || "").replace(/[|\s]+/g, "_").slice(0, 60);
  IP_SOURCES.forEach((src, si) => {
    const file = path.join(dir, src.file);
    if (!fs.existsSync(file)) { console.warn("  skip " + src.id + ": " + src.file + " not found"); return; }
    const raw = fs.readFileSync(file);
    const info = { id: src.id, provider: src.provider, kind: src.kind, url: src.url, upstream: src.upstream, fetched: date, sha256: sha256(raw) };
    const base = src.kind === "asn" ? 1 : 10;
    let n = 0;
    if (src.format === "aws") {
      const j = JSON.parse(raw.toString("utf-8"));
      info.createDate = j.createDate; info.syncToken = j.syncToken;
      for (const p of j.prefixes || []) { entries.push({ cidr: p.ip_prefix, label: label(["aws", clean(p.service), clean(p.region), si].join("|")), priority: base + (AWS_SERVICE_PRIORITY[p.service] != null ? AWS_SERVICE_PRIORITY[p.service] : 2) }); n++; }
      for (const p of j.ipv6_prefixes || []) { entries.push({ cidr: p.ipv6_prefix, label: label(["aws", clean(p.service), clean(p.region), si].join("|")), priority: base + (AWS_SERVICE_PRIORITY[p.service] != null ? AWS_SERVICE_PRIORITY[p.service] : 2) }); n++; }
    } else {
      if (src.meta && fs.existsSync(path.join(dir, src.meta))) { try { const m = JSON.parse(fs.readFileSync(path.join(dir, src.meta), "utf-8")); info.mirrorGenerated = m.generated_date; info.lastChanged = m.last_changed_date; info.mirrorContentSha256 = m.content_sha256; info.license = m.license; } catch (e) {} }
      for (const r of readCsv(file)) {
        let service = r.service || src.service || "";
        let region = r.region || "";
        if (src.serviceFilter && !src.serviceFilter.test(service)) continue;
        if (src.provider === "azure") { const m = /^([A-Za-z.]+?)(?:\.([a-z0-9]+))?$/.exec(service); if (m) { service = m[1]; region = region || m[2] || ""; } }
        if (region === "global") region = "";
        // ASN-derived lists: one label per provider (per-ASN labels fragment the table).
        if (src.kind === "asn") { service = ""; region = ""; }
        const generic = (src.provider === "azure" && service === "AzureCloud") || (src.provider === "gcp" && !region);
        entries.push({ cidr: r.ip_address, label: label([src.provider, clean(service), clean(region), si].join("|")), priority: base + (generic ? 0 : 2) + (region ? 1 : 0) });
        n++;
      }
    }
    info.prefixes = n;
    sources[si] = info;
  });
  const flat = ipr.flatten(entries);
  const table = ipr.encodeTable(flat, labels, { generated: date, sources: sources.map((s, i) => s || { id: IP_SOURCES[i].id, provider: IP_SOURCES[i].provider, kind: IP_SOURCES[i].kind, missing: true }) });
  console.log("  ipranges: " + entries.length + " prefixes -> " + flat.v4.length + " v4 + " + flat.v6.length + " v6 intervals, " + labels.length + " labels (" + flat.bad + " unparsable)");
  return writeJson("infra/ipranges.json", table);
}

// ---------------------------------------------------------------- IATA / POP table
function buildIata(dir, date) {
  const rows = readCsv(path.join(dir, "airports.csv"));
  const out = {};
  for (const r of rows) {
    const code = r.iata_code;
    if (!/^[A-Z]{3}$/.test(code || "")) continue;
    if (!(r.type === "large_airport" || (r.type === "medium_airport" && r.scheduled_service === "yes"))) continue;
    if (out[code] && out[code][4] === "L") continue;
    const city = String(r.municipality || r.name || "").split(/[,/(]/)[0].trim().slice(0, 40);
    out[code] = [city, r.iso_country, Math.round(+r.latitude_deg * 100) / 100, Math.round(+r.longitude_deg * 100) / 100, r.type === "large_airport" ? "L" : "M"];
  }
  const sorted = {}; for (const k of Object.keys(out).sort()) sorted[k] = out[k].slice(0, 4);
  console.log("  iata: " + Object.keys(sorted).length + " airports");
  return writeJson("infra/iata.json", { schema: "rs.iata/1", generated: date, source: "OurAirports airports.csv (public domain), large airports + medium airports with scheduled service", fields: ["city", "country", "lat", "lon"], codes: sorted });
}

// ---------------------------------------------------------------- Wappalyzer -> rs.techrules/1
// Minimal tar reader (ustar; the npm tarball is gzip + tar).
function untar(buf) {
  const files = new Map();
  let off = 0;
  while (off + 512 <= buf.length) {
    const name = buf.subarray(off, off + 100).toString("utf-8").replace(/\0.*$/s, "");
    if (!name) break;
    const size = parseInt(buf.subarray(off + 124, off + 136).toString("utf-8").replace(/\0.*$/s, "").trim() || "0", 8);
    const prefix = buf.subarray(off + 345, off + 500).toString("utf-8").replace(/\0.*$/s, "");
    const type = String.fromCharCode(buf[off + 156] || 48);
    if (type === "0" || type === "\0") files.set((prefix ? prefix + "/" : "") + name, buf.subarray(off + 512, off + 512 + size));
    off += 512 + Math.ceil(size / 512) * 512;
  }
  return files;
}

// "pattern\\;version:\\1\\;confidence:50" -> { re, version, conf }
function parsePattern(p) {
  const parts = String(p == null ? "" : p).split("\\;");
  const out = { re: parts[0], conf: 100 };
  for (const x of parts.slice(1)) {
    const i = x.indexOf(":"); if (i < 0) continue;
    const k = x.slice(0, i), v = x.slice(i + 1);
    if (k === "version") out.version = v; else if (k === "confidence") out.conf = Math.max(0, Math.min(100, parseInt(v, 10) || 0));
  }
  return out;
}

// Adversarial timing: a rule whose regex takes > 5 ms on any 2 KB probe is dropped.
const PROBES = ["a".repeat(2048), "/".repeat(2048), "0".repeat(2048), "a-".repeat(1024), ". ".repeat(1024), "x=".repeat(1024), "aaaa/".repeat(409), ("ab".repeat(30) + "!").repeat(33)];
function slowRegex(re) {
  for (const s of PROBES) { const t0 = process.hrtime.bigint(); re.test(s); if (Number(process.hrtime.bigint() - t0) / 1e6 > 5) return true; }
  return false;
}

const KEEP_CLASSES = { headers: ["A", "header"], cookies: ["B", "cookie"], scriptSrc: ["C", "scriptSrc"], xhr: ["C", "xhr"], url: ["C", "url"], meta: ["E", "meta"], certIssuer: ["G", "certIssuer"] };
function convertWappalyzer(tgzPath, date) {
  const raw = fs.readFileSync(tgzPath);
  const sum = sha256(raw);
  const expect = OTHER_SOURCES.find((s) => s.id === "wappalyzer").sha256;
  if (sum !== expect) throw new Error("wappalyzer tarball sha256 " + sum + " != pinned " + expect + " (only the MIT-licensed 6.10.54 may be used)");
  const files = untar(zlib.gunzipSync(raw));
  const pkg = JSON.parse(files.get("package/package.json").toString("utf-8"));
  if (pkg.license !== "MIT" || pkg.version !== "6.10.54") throw new Error("not the MIT 6.10.54 package: " + pkg.license + " " + pkg.version);
  const cats = JSON.parse(files.get("package/categories.json").toString("utf-8"));
  const techs = {};
  const stats = { techs: 0, kept: 0, signals: 0, droppedSlow: 0, droppedInvalid: 0, droppedFields: {} };
  for (const [name, buf] of files) {
    if (!/^package\/technologies\/.+\.json$/.test(name)) continue;
    const j = JSON.parse(buf.toString("utf-8"));
    for (const [tech, t] of Object.entries(j)) {
      stats.techs++;
      const signals = [];
      for (const [field, [klass, on]] of Object.entries(KEEP_CLASSES)) {
        const v = t[field];
        if (v == null) continue;
        const add = (key, pat) => {
          const p = parsePattern(pat);
          let re; try { re = new RegExp(p.re, "i"); } catch (e) { stats.droppedInvalid++; return; }
          if (p.re && slowRegex(re)) { stats.droppedSlow++; return; }
          const s = [klass, on, key || "", p.re]; if (p.conf !== 100 || p.version) s.push(p.conf); if (p.version) s.push(p.version);
          signals.push(s); stats.signals++;
        };
        if (field === "headers" || field === "cookies" || field === "meta") for (const [k, pat] of Object.entries(v)) { for (const one of [].concat(pat)) add(String(k).toLowerCase(), one); }
        else for (const one of [].concat(v)) add("", one);
      }
      for (const f of Object.keys(t)) if (!KEEP_CLASSES[f] && !/^(cats|implies|excludes|requires|requiresCategory|website|icon|description|pricing|saas|oss|cpe)$/.test(f)) stats.droppedFields[f] = (stats.droppedFields[f] || 0) + 1;
      const arr = (x) => [].concat(x || []).map((s) => parsePattern(s)).map((p) => (p.conf !== 100 ? [p.re, p.conf] : p.re));
      const entry = { c: t.cats || [] };
      if (signals.length) entry.s = signals;
      if (t.implies) entry.i = arr(t.implies);
      if (t.excludes) entry.x = arr(t.excludes);
      if (t.requires) entry.r = [].concat(t.requires);
      if (t.requiresCategory) entry.rc = [].concat(t.requiresCategory);
      if (!signals.length && !t.implies && !t.requires) continue; // nothing passive to match and nothing implied
      techs[tech] = entry; stats.kept++;
    }
  }
  const catNames = {}; for (const [id, c] of Object.entries(cats)) catNames[id] = c.name;
  console.log("  wappalyzer: " + stats.kept + "/" + stats.techs + " technologies, " + stats.signals + " passive signals (dropped: " + stats.droppedSlow + " slow regex, " + stats.droppedInvalid + " invalid; fields not used: " + Object.entries(stats.droppedFields).map(([k, v]) => k + " " + v).join(", ") + ")");
  return writeJson("infra/techrules-wappalyzer.json", {
    schema: "rs.techrules/1", format: "compact", source: { id: "wappalyzer", package: "wappalyzer@6.10.54", license: "MIT", tarballSha256: sum, converted: date },
    note: "signals: [class, on, key, regex, conf?, version?]; c = category ids; i = implies; x = excludes; r = requires; rc = requiresCategory. Active (probe/robots) and DOM/JS/HTML rules are not used.",
    categories: catNames, stats: { techs: stats.techs, kept: stats.kept, signals: stats.signals, droppedSlow: stats.droppedSlow, droppedInvalid: stats.droppedInvalid }, techs,
  });
}

// ---------------------------------------------------------------- VENDOR.json
const DESCRIPTIONS = {
  "infra-ipranges": { file: "vendor/infra/ipranges.json", description: "Cloud / CDN / hosting provider IP ranges flattened to a disjoint interval table (rs.ipranges/1): AWS (region + service), Google Cloud (region), Google services, Azure (region + selected service tags), Cloudflare, Fastly, Oracle, DigitalOcean, GitHub, Linode, Vultr, plus BGP/ASN-derived hosting networks (ASN-derived matches are INFERRED only)", source: "AWS: https://ip-ranges.amazonaws.com/ip-ranges.json (official). Others: https://github.com/rezmoss/cloud-provider-ip-addresses (CC0-1.0 daily mirror of the official lists; per-source upstream URLs, mirror dates and checksums are inside the file)", license: "facts (official lists carry no licence; mirror CC0-1.0)", note: "Built by tools/update-vendor.js; never refreshed during a scan. Attribution is downgraded one level when a dataset is older than 90 days at scan time." },
  "infra-iata": { file: "vendor/infra/iata.json", description: "IATA airport code -> city, country, lat/lon (large airports and medium airports with scheduled service), for decoding CDN POP codes (Cloudflare colos, CloudFront, Fastly, Fly.io and Vercel use IATA-style codes)", source: "https://ourairports.com/data/ (via https://github.com/davidmegginson/ourairports-data, the maintainer's daily export)", license: "Public domain (OurAirports)", note: "Built by tools/update-vendor.js." },
  "infra-techrules-wappalyzer": { file: "vendor/infra/techrules-wappalyzer.json", description: "Technology fingerprint rules converted to rs.techrules/1 (passive signals only: headers, cookies, script URLs, XHR hosts, page URL, meta, certificate issuer; implies / excludes / requires)", source: "npm wappalyzer@6.10.54 (tarball sha256 998a9f423760ac45344043e61f7669b1147ee6277a9ae0bd1de1880423b21d06)", license: "MIT (wappalyzer 5.9.33-6.10.54 only; 6.10.55+ is GPL-3.0 and 7.x proprietary - never import those or the GPL forks)", note: "Stale since 2023-02. Regexes slower than 5 ms on 2 KB adversarial input are dropped at conversion." },
  "infra-techrules-rs": { file: "vendor/infra/techrules-rs.json", description: "Own rs.techrules/1 rules: back-end, gateway, CDN and behavioural signals (ETag grammar, error envelopes, date-format runtime, cookie families) written from primary documentation", source: "reverse-scanner (hand-written; sources noted per rule group in the file)", license: "same as this repository", note: "Hand-written; edit and rerun --checksums." },
  "infra-cloud-regions": { file: "vendor/infra/cloud-regions.json", description: "AWS and Google Cloud region codes -> city / country / approximate lat-lon (for naming regions; hand-written)", source: "provider region documentation (hand-written)", license: "facts", note: "Hand-written; edit and rerun --checksums." },
};

function updateManifest(date, built) {
  const p = path.join(VDIR, "VENDOR.json");
  const m = JSON.parse(fs.readFileSync(p, "utf-8"));
  for (const [key, d] of Object.entries(DESCRIPTIONS)) {
    const abs = path.join(ROOT, d.file);
    if (!fs.existsSync(abs)) continue;
    const prev = m[key] || {};
    const rebuilt = built.has(d.file.replace(/^vendor\//, ""));
    m[key] = Object.assign({}, prev, d, { sha256: sha256(fs.readFileSync(abs)), fetched: rebuilt ? date : (prev.fetched || date) });
  }
  fs.writeFileSync(p, JSON.stringify(m, null, 2) + "\n");
}

async function fetchAll(dir) {
  fs.mkdirSync(dir, { recursive: true });
  const all = IP_SOURCES.flatMap((s) => [{ file: s.file, url: s.url }].concat(s.meta ? [{ file: s.meta, url: s.url.replace(/_ips\.csv$/, "_meta.json") }] : [])).concat(OTHER_SOURCES.map((s) => ({ file: s.file, url: s.url })));
  for (const x of all) {
    try { const r = await fetch(x.url); if (!r.ok) throw new Error("HTTP " + r.status); fs.writeFileSync(path.join(dir, x.file), Buffer.from(await r.arrayBuffer())); console.log("  fetched " + x.file); }
    catch (e) { console.warn("  FAILED " + x.url + ": " + e.message); }
  }
}

async function main() {
  if (process.argv.includes("--print-urls")) {
    for (const s of IP_SOURCES) { console.log(s.file + " " + s.url); if (s.meta) console.log(s.meta + " " + s.url.replace(/_ips\.csv$/, "_meta.json")); }
    for (const s of OTHER_SOURCES) console.log(s.file + " " + s.url);
    return;
  }
  const date = arg("--date") || today();
  if (process.argv.includes("--checksums")) { updateManifest(date, new Set()); console.log("checksums updated"); return; }
  let dir = arg("--from");
  if (arg("--fetch")) { dir = arg("--fetch"); await fetchAll(dir); }
  if (!dir) { console.error("usage: node tools/update-vendor.js --print-urls | --from <dir> | --fetch <dir> | --checksums"); process.exit(2); }
  const only = (arg("--only") || "ipranges,iata,wappalyzer").split(",");
  const built = new Set();
  if (only.includes("ipranges")) built.add(buildIpRanges(dir, date).rel);
  if (only.includes("iata") && fs.existsSync(path.join(dir, "airports.csv"))) built.add(buildIata(dir, date).rel);
  if (only.includes("wappalyzer") && fs.existsSync(path.join(dir, "wappalyzer-6.10.54.tgz"))) built.add(convertWappalyzer(path.join(dir, "wappalyzer-6.10.54.tgz"), date).rel);
  updateManifest(date, built);
  console.log("done: " + Array.from(built).join(", "));
}

if (require.main === module) main().catch((e) => { console.error(e.stack || e); process.exit(1); });

module.exports = { parsePattern, untar, IP_SOURCES, OTHER_SOURCES };
