"use strict";

// POP and region naming (v3 M7). CDN POP codes are IATA-style airport codes
// (Cloudflare colos, CloudFront "FRA56-P1", Fastly "FRA", Fly.io "fra",
// Vercel "fra1"); cloud regions are provider codes ("eu-central-1").
// Tables: vendor/infra/iata.json (OurAirports, public domain) and
// vendor/infra/cloud-regions.json (hand-written), both sha256-verified.

const vd = require("../shared/vendor-data");

let iata, regions;
function iataTable() { if (iata === undefined) { const j = vd.loadJson("infra/iata.json"); iata = j && j.codes ? j.codes : null; } return iata; }
function regionTable() { if (regions === undefined) { const j = vd.loadJson("infra/cloud-regions.json"); regions = j && j.regions ? j.regions : null; } return regions; }

// POP code (as decoded) -> IATA code, or null.
function popIata(vendor, code) {
  const c = String(code || "");
  if (/^[A-Z]{3}$/.test(c)) return c;
  if (vendor === "vercel" || vendor === "fly") { const m = /^([a-z]{3})\d{0,2}$/.exec(c); if (m) return m[1].toUpperCase(); }
  return null;
}

// -> { code, iata, city, country, lat, lon } (city etc. only when known)
function describePop(vendor, code) {
  const out = { code: String(code || "") };
  const i = popIata(vendor, code);
  if (!i) return out;
  out.iata = i;
  const t = iataTable();
  const row = t && t[i];
  if (row) { out.city = row[0]; out.country = row[1]; out.lat = row[2]; out.lon = row[3]; }
  return out;
}

// provider + region code -> { city, country, lat, lon } | null
function describeRegion(provider, region) {
  const t = regionTable();
  if (!t || !region) return null;
  const row = (t[provider] || {})[region];
  return row ? { city: row[0], country: row[1], lat: row[2], lon: row[3] } : null;
}

function placeText(p) { return p && p.city ? p.city + (p.country ? ", " + p.country : "") : null; }

module.exports = { describePop, describeRegion, popIata, placeText, iataTable, regionTable };
