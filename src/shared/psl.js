"use strict";

// Registrable domain (eTLD+1) via the vendored Public Suffix List.
//
// Both the ICANN and PRIVATE sections are used, so tenants of shared hosting
// suffixes (vercel.app, github.io, cloudfront.net, ...) are different sites:
// "a.vercel.app" and "b.vercel.app" are NOT first-party to each other.
//
// The list file is read once, lazily, from vendor/psl/ (see vendor/VENDOR.json).

const fs = require("fs");
const path = require("path");
const url = require("url");

const LIST_PATH = path.join(__dirname, "..", "..", "vendor", "psl", "public_suffix_list.dat");

let RULES = null; // { normal:Set, wildcard:Set, exception:Set }

function toAscii(label) {
  const a = url.domainToASCII(label);
  return a || label;
}

function load() {
  if (RULES) return RULES;
  const normal = new Set(), wildcard = new Set(), exception = new Set();
  let text = "";
  // Verified against vendor/VENDOR.json; a mismatching list is not used.
  text = require("./vendor-data").loadText("psl/public_suffix_list.dat") || "";
  for (let line of text.split("\n")) {
    line = line.trim();
    if (!line || line.startsWith("//")) continue;
    line = line.split(/\s/)[0].toLowerCase();
    if (line.startsWith("!")) exception.add(toAscii(line.slice(1)));
    else if (line.startsWith("*.")) wildcard.add(toAscii(line.slice(2)));
    else normal.add(toAscii(line));
  }
  RULES = { normal, wildcard, exception, loaded: normal.size > 0 };
  return RULES;
}

function stripHost(host) {
  if (host == null) return "";
  let h = String(host).trim().toLowerCase();
  if (h.startsWith("[")) { const end = h.indexOf("]"); return end > 0 ? h.slice(0, end + 1) : h; } // IPv6 literal
  h = h.replace(/:\d+$/, "").replace(/\.$/, "");
  return h;
}

function isIp(h) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.startsWith("[") || /^[0-9a-f:]+$/i.test(h) && h.includes(":");
}

// Number of labels in the public suffix of `labels`.
function suffixLength(labels) {
  const r = load();
  const n = labels.length;
  for (let i = 0; i < n; i++) {
    const s = labels.slice(i).join(".");
    if (r.exception.has(s)) return n - i - 1;
    if (r.normal.has(s)) return n - i;
    if (i + 1 < n && r.wildcard.has(labels.slice(i + 1).join("."))) return n - i;
  }
  return 1; // default rule "*"
}

// Registrable domain for a host ("www.shop.example.co.uk" -> "example.co.uk").
// IPs and single-label hosts are returned unchanged; a host that is itself a
// public suffix is returned unchanged.
function registrableDomain(host) {
  const h = stripHost(host);
  if (!h) return h;
  if (isIp(h)) return h;
  const labels = h.split(".").filter(Boolean);
  if (labels.length <= 1) return h;
  const sl = suffixLength(labels);
  if (labels.length <= sl) return h;
  return labels.slice(labels.length - sl - 1).join(".");
}

function publicSuffix(host) {
  const h = stripHost(host);
  if (!h || isIp(h)) return null;
  const labels = h.split(".").filter(Boolean);
  const sl = suffixLength(labels);
  return labels.slice(Math.max(0, labels.length - sl)).join(".");
}

function sameSite(a, b) {
  const ra = registrableDomain(a), rb = registrableDomain(b);
  return !!ra && ra === rb;
}

module.exports = { registrableDomain, publicSuffix, sameSite, stripHost, isIp, _load: load, LIST_PATH };
