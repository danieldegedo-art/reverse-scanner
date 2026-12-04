"use strict";

// Report section 4 (paywall) built from facts.paywall. Counts, statuses and
// value-free structure only - no article text exists anywhere to print.

const { redactUrl } = require("../redact/mask");

const pad = (s, n) => { s = String(s); return s.length >= n ? s : s + " ".repeat(n - s.length); };
const pc = (n, d) => (n == null || !d ? "-" : Math.round((100 * n) / d) + "%");
const nz = (v) => (v == null ? "-" : String(v));
const ms = (v) => (v == null ? "-" : v + " ms");

function renderPaywallSection(push, pw, opts) {
  const o = opts || {};
  if (!pw) { push("  Paywall analysis: NOT DETERMINED (analyzer did not run)."); return; }
  const ref = pw.reference && pw.reference.usable && pw.reference.shingles >= 20 ? pw.reference : null;
  const Rn = ref ? ref.shingles : 0;

  push("  PAYWALL VERDICT (claims; status = CONFIRMED / INFERRED / UNKNOWN / CONTRADICTED):");
  for (const c of pw.claims || []) {
    push("    " + pad(c.id + " " + c.title, 40) + "[" + c.status + "] " + (c.value || "NOT DETERMINED"));
    if (c.status === "UNKNOWN" || (c.reason && c.status !== "CONFIRMED")) push("        " + (c.status === "UNKNOWN" ? "not determined: " : "note: ") + (c.reason || "evidence not captured"));
    if (c.support && c.support.length) push("        support: " + c.support.join("; "));
  }
  push("  Subscriber reference: " + (ref ? ref.label + " (" + ref.loginVerdict + ", " + ref.shingles + " visible text shingles)" : pw.reference ? pw.reference.label + " - unusable (" + pw.reference.shingles + " shingles, login verdict " + pw.reference.loginVerdict + ")" : "none (no session state)") +
    (ref ? "" : " -> leak and enforcement claims are capped at INFERRED."));
  if (pw.overlapError) push("  Text overlap computation FAILED: " + pw.overlapError + " - leak measurements NOT DETERMINED.");

  push("");
  push("  Paywall / identity / billing / consent vendors (catalog; CONFIRMED needs >= 2 independent signal classes):");
  if (!(pw.vendors || []).length) push("    No catalog vendor matched.");
  for (const v of pw.vendors || []) push("    * " + pad(v.name, 44) + pad("[" + v.status + "]", 13) + v.kind + " - " + Object.entries(v.classes).map(([k, xs]) => k + ": " + xs.join(", ")).join(" | "));

  push("");
  push("  Text accounting per state x load (words; % columns = share of the subscriber's visible text,");
  push("  matched by per-run keyed 8-word shingle hashes held in memory only):");
  push("    " + pad("state", 20) + pad("load", 5) + pad("rawHTML", 8) + pad("DOM", 7) + pad("visible", 8) + pad("hidden", 7) + pad("clip", 6) + pad("cover", 6) + "| " + pad("raw%", 6) + pad("DOM%", 6) + pad("vis%", 6) + pad("hydr%", 6) + "ld%");
  for (const a of pw.accounting || []) for (const l of a.loads) {
    const ov = l.overlap || {};
    push("    " + pad(a.label, 20) + pad(l.step, 5) + pad(l.rawHtmlWords != null ? l.rawHtmlWords : "n/c", 8) + pad(nz(l.domWords), 7) + pad(nz(l.visibleWords), 8) + pad(nz(l.hiddenWords), 7) + pad(nz(l.clippedWords), 6) + pad(nz(l.obscuredWords), 6) + "| " +
      pad(ref ? pc(ov.rawHtml, Rn) : "-", 6) + pad(ref ? pc(ov.dom, Rn) : "-", 6) + pad(ref ? pc(ov.visible, Rn) : "-", 6) + pad(ref ? pc(ov.hydration, Rn) : "-", 6) + (ref ? pc(ov.jsonld, Rn) : "-"));
    if (l.rawHtmlWords == null) push("        raw HTML: NOT CAPTURED (" + l.rawHtmlStatus + ")");
    if (l.textStatus !== "ok") push("        text blocks: NOT CAPTURED (" + l.textStatus + ")");
    if (!ref && ov && (ov.domNotVisible || ov.rawNotVisible || ov.hydrationNotVisible || ov.jsonldNotVisible)) push("        delivered but not visible (shingles): DOM " + nz(ov.domNotVisible) + "  raw HTML " + nz(ov.rawNotVisible) + "  hydration " + nz(ov.hydrationNotVisible) + "  JSON-LD " + nz(ov.jsonldNotVisible));
    const rs = Object.entries(l.reasons || {}).filter(([k]) => !/^VISIBLE/.test(k));
    if (rs.length) push("        hidden-text reasons (words): " + rs.sort((x, y) => y[1] - x[1]).map(([k, v]) => k.replace(/^[A-Z_]+:/, (m) => m.toLowerCase()) + "=" + v).join(", "));
  }
  const firstC = (pw.accounting || []).map((a) => a.loads[0] && a.loads[0].container).find(Boolean);
  if (firstC) push("    Article container: " + firstC.via + " (" + firstC.path + ")");

  const e = pw.enforcement || {};
  if ((e.channels || []).length) {
    push("  Guest channels vs subscriber text (load " + e.step + "):");
    for (const c of e.channels) push("    * " + pad(c.name + (c.requestId ? " " + c.requestId : ""), 34) + "shingles " + pad(nz(c.shingles), 7) + (ref ? "overlap " + pad(nz(c.overlapRef), 6) + "(" + pc(c.overlapRef, Rn) + " of subscriber text)" : "not visible " + nz(c.notVisible)));
  }

  push("");
  push("  Hydration / state blobs in the main document:");
  if (!(pw.hydration || []).length) push("    none detected (raw HTML " + (((pw.accounting || [])[0] || { loads: [{}] }).loads[0] || {}).rawHtmlStatus + ")");
  for (const h of (pw.hydration || []).slice(0, 12)) push("    * [" + h.pass + "] " + pad(h.name, 32) + h.bytes + " bytes, " + (h.parsed ? "parsed" : "not parsed") + ", prose strings " + h.proseStrings + " (" + h.proseWords + " words)" + (h.keys.length ? "; access keys: " + h.keys.map((k) => k.path + "=" + k.value).join(", ") : ""));

  const sd = pw.structuredData;
  push("  Structured data (schema.org / Google paywalled-content markup):");
  if (!sd || !sd.source) push("    no JSON-LD access markup found" + (sd ? "" : " (no guest state)"));
  else {
    push("    source: " + sd.source + "; types: " + (sd.types.join(", ") || "-") + "; isAccessibleForFree declared on " + sd.declared + " node(s) (false: " + sd.gated + ", true: " + sd.free + ")");
    for (const m of sd.matches || []) push("    hasPart.cssSelector " + JSON.stringify(m.selector) + " -> " + (m.invalid ? "INVALID selector" : m.matches + " element(s), " + (m.words || 0) + " words"));
    if (sd.selectors.length && !(sd.matches || []).length) push("    hasPart.cssSelector " + sd.selectors.join(", ") + " -> DOM match NOT CAPTURED");
    if (sd.articleBodyWords) push("    JSON-LD articleBody: " + sd.articleBodyWords + " words in the guest's raw HTML");
    if (sd.contentTier) push("    content tier meta: " + sd.contentTier);
  }

  push("  Wall timing (mutation timeline, ms after document commit):");
  let anyT = false;
  for (const w of pw.walls || []) for (const l of w.loads) {
    if (!l.mutOk && !l.shown) continue;
    anyT = true;
    push("    " + pad(w.label + " load " + l.step + ":", 26) + (l.shown ? "WALL " : "no wall ") + (l.firstWallMs != null ? "first wall event at " + ms(l.firstWallMs) + " (" + l.firstWall.kind + " <" + l.firstWall.tag + ">" + (l.firstWall.match ? " '" + l.firstWall.match + "'" : "") + (l.firstWall.cover ? " cover " + l.firstWall.cover + "%" : "") + ")" : "") +
      (l.lockMs != null ? "; scroll lock at " + ms(l.lockMs) : "") + (l.removedTextChars ? "; " + l.removedTextChars + " text chars removed (first at " + ms(l.removedFirstMs) + ")" : "") + (l.shown && l.firstWallMs != null ? "; text visible before the wall: ~" + ms(l.firstWallMs) : "") + (!l.mutOk ? " (mutation timeline NOT CAPTURED)" : ""));
    if (l.shown) push("        signals: " + l.signals.join("; ") + (l.visibleBeforeFirstGated != null ? "; " + l.visibleBeforeFirstGated + " visible words before the first gated block" : ""));
  }
  if (!anyT) push("    NOT CAPTURED (no mutation timeline and no wall signals)");

  push("");
  const d = pw.delivery || {};
  push("  Content delivery (subscriber reference): " + (d.value ? d.value + " [" + d.status + "]" : "NOT DETERMINED (" + (d.reason || "unknown") + ")"));
  if (d.credentials) push("    credential on that response: cookies sent [" + (d.credentials.cookies.join(", ") || "none") + "]; Authorization header: " + (d.credentials.authorizationHeader ? "present" : "absent"));
  for (const a of (d.apis || []).slice(1)) push("    also: " + a.endpoint + " (HTTP " + nz(a.status) + ", " + Math.round(a.ratio * 100) + "% of the subscriber text)");
  if (d.encrypted) push("  Encrypted/obfuscated delivery [" + d.encrypted.status + "]: AMP cryptokeys " + (d.encrypted.ampCryptokeys ? "yes" : "no") + ", encrypted sections " + d.encrypted.ampEncryptedSections + ", base64 runs >= 2 KB: " + d.encrypted.base64Runs + " (max " + d.encrypted.maxRun + " chars), markers " + d.encrypted.encryptedMarkers);

  push("  Decision / meter / entitlement APIs (observed):");
  let nApi = 0;
  for (const m of pw.meters || []) for (const a of m.decisionApis) {
    if (nApi++ >= 20) break;
    push("    * [" + m.label + " #" + a.step + "] " + a.endpoint + "  HTTP " + nz(a.status) + (a.vendor ? "  vendor=" + a.vendor : "") + (a.keys.length ? "  keys: " + a.keys.map((k) => k.path + "=" + k.value).join(", ") : "") + (a.postKeys.length ? "  body keys: " + a.postKeys.join(",") : ""));
  }
  if (!nApi) push("    none observed");
  push("  Meter observation across loads (" + ((pw.mechanic && pw.mechanic.value) || "NOT DETERMINED") + "):");
  let nM = 0;
  for (const c of (pw.mechanic && pw.mechanic.counters) || []) { nM++; push("    * " + c.kind + ": " + c.key + " = " + c.values.join(" -> ") + (c.httpOnly ? " (HttpOnly)" : "")); }
  for (const m of pw.meters || []) {
    const walls = m.walls.map((w) => "#" + w.step + (w.shown ? " WALL" : " open")).join(", ");
    if (m.walls.length) push("    " + pad(m.label + ":", 22) + walls);
    for (const s of m.series.storage.concat(m.series.cookies)) if (!s.changes && nM < 30) { nM++; push("      (" + m.label + ") " + s.key + " = " + s.values.map((v) => v.value).join(" -> ") + " (unchanged)"); }
  }
  if (pw.mechanic && pw.mechanic.reason) push("    note: " + pw.mechanic.reason);
  const mr = opts && opts.meter && opts.meter.rule;
  if (mr) {
    const L = mr.limit || {};
    push("  Meter rule (inferred from the counters and the wall; v3 M8):");
    push("    free views before the wall: " + (L.value != null ? L.value : L.atLeast != null ? "at least " + L.atLeast : "NOT DETERMINED") + " [" + (L.status || "UNKNOWN") + "] - " + (L.basis || ""));
    if (mr.counter) push("    counter: " + mr.counter + " (" + mr.location + "; counts " + (mr.direction || "?") + (mr.step != null ? " by " + mr.step + " per view" : "") + ")" + (mr.location === "client" ? " - kept in the browser: clearing site data resets it" : ""));
    if (mr.reset) push("    reset: " + (mr.reset.window || "NOT DETERMINED") + " [" + mr.reset.status + "] - " + mr.reset.basis);
  }

  push("  Entitlement / access flags readable by page scripts:");
  if (!(pw.entitlements || []).length) push("    none found (hydration blobs, JSON responses, storage, non-HttpOnly cookies)");
  for (const x of (pw.entitlements || []).slice(0, 20)) push("    * [" + x.pass + "] " + x.where + ": " + x.path + " = " + x.value + " (" + x.type + ")");

  push("  Wall classification: " + ((pw.wallKinds || []).length ? pw.wallKinds.map((w) => w.type + " (" + w.why.join("; ") + ")").join(" | ") : "no wall type determined"));
  push("  Meta & header signals:");
  if (!(pw.signals || []).length) push("    none (no 402, X-Robots-Tag, robots meta, content tier or Next.js middleware headers on main documents)");
  for (const s of pw.signals || []) push("    * [" + s.pass + "] " + s.signal);

  const ca = pw.caching || {};
  push("  Caching of premium / personalized responses: " + (ca.value ? ca.value + " [" + ca.status + "]" : "NOT DETERMINED (" + (ca.reason || "unknown") + ")"));
  for (const r of ca.responses || []) push("    * [" + r.pass + "] " + r.endpoint + " HTTP " + nz(r.status) + " - " + r.why + "; Cache-Control: " + (r.cacheControl || "(none)") + "; Vary: " + (r.vary || "(none)") + "; CDN hit: " + (r.cdnHit ? "yes" + (r.age ? " (Age " + r.age + ")" : "") : "no"));

  push("");
  const lc = o.leakConfig || {};
  push("  Leak channels (opt-in; counts and keyed hashes only, never content): " + (!(lc.requested || []).length ? "not enabled" : lc.authorized ? "enabled: " + lc.requested.join(", ") + " (authorized for " + ((lc.authorization && lc.authorization.host) || "?") + ")" : "REFUSED - " + (lc.reason || "no authorization")));
  if (pw.leakAlternates) push("    advertised alternates: " + pw.leakAlternates.advertised + " (" + (pw.leakAlternates.kinds || []).join(", ") + "), first-party: " + pw.leakAlternates.firstParty + ", loaded: " + pw.leakAlternates.loaded + " (cap " + pw.leakAlternates.cap + ")");
  for (const l of pw.leakChannels || []) push("    * " + pad(l.channel, 18) + redactUrl(l.url || "") + "  HTTP " + nz(l.status) + "  raw-HTML words " + nz(l.rawWords) + ", visible words " + nz(l.visibleWords) + (ref ? "  -> " + (l.ratio != null ? Math.round(l.ratio * 100) + "% of the subscriber text" : "n/a") : "  shingles raw " + nz(l.rawShingles) + " / visible " + nz(l.visibleShingles)));
}

module.exports = { renderPaywallSection };
