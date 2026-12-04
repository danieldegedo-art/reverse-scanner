"use strict";

// Evidence lines (v3 M10): resolve evidence refs ({ t, pass, id }) to the
// matching records of a scan's journals. The journals were redacted at
// ingest (value-free), so the lines can be shown as they are; each line is
// still capped in length. Bounded: <= 10 refs, <= 12 lines per ref.

const fs = require("fs");
const path = require("path");
const { readJournal } = require("./journal");

const SAFE_LABEL = /^[\w.-]{1,80}$/;
const MAX_REFS = 10, MAX_LINES = 12, MAX_LINE = 700;

function journalFile(scanDir, pass) {
  if (!SAFE_LABEL.test(String(pass || ""))) return null;
  for (const name of ["events.ndjson.gz", "events.ndjson"]) {
    const f = path.join(scanDir, "passes", pass, name);
    if (f.startsWith(path.join(scanDir, "passes") + path.sep) && fs.existsSync(f)) return f;
  }
  return null;
}

// A request ref id is the collector key: "<sid>|<requestId>" or the raw id.
function matches(ev, ref) {
  const p = ev.p || {};
  if (ref.t === "req") {
    const key = ev.sid ? ev.sid + "|" + p.requestId : p.requestId;
    return p.requestId != null && (key === ref.id || p.requestId === ref.id);
  }
  if (ref.t === "evt") return ev.m === ref.id;
  if (ref.t === "cookie") return ev.m === "rs.cookies";
  if (ref.t === "step") return ev.m === "rs.step" && (p.name === ref.id || p.step === ref.id);
  if (ref.t === "dom") return ev.m === "rs.dom" || ev.m === "rs.domscan";
  return false;
}

function evidenceLines(scanDir, refs) {
  const out = [];
  const cache = new Map();
  for (const ref of (Array.isArray(refs) ? refs : []).slice(0, MAX_REFS)) {
    if (!ref || typeof ref !== "object" || typeof ref.id !== "string" && typeof ref.id !== "number" || String(ref.id).length > 200 || !/^(req|evt|cookie|step|dom)$/.test(String(ref.t))) { out.push({ ref, lines: [], error: "unsupported reference" }); continue; }
    const f = journalFile(scanDir, ref.pass);
    if (!f) { out.push({ ref, lines: [], error: "no journal for this pass" }); continue; }
    let evs = cache.get(f);
    if (!evs) { try { evs = readJournal(f); } catch (e) { evs = []; } cache.set(f, evs); }
    const lines = [];
    for (const ev of evs) {
      if (!matches(ev, ref)) continue;
      let s = JSON.stringify({ t: ev.t, m: ev.m, p: ev.p });
      if (s.length > MAX_LINE) s = s.slice(0, MAX_LINE) + " ...";
      lines.push(s);
      if (lines.length >= MAX_LINES) break;
    }
    out.push({ ref: { t: ref.t, pass: ref.pass, id: String(ref.id) }, lines });
  }
  return out;
}

module.exports = { evidenceLines, journalFile };
