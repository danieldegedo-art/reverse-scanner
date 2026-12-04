"use strict";

// Backend Atlas (v3 M10): one self-contained, offline HTML file to explore a
// decode - overview (Part 0 + trust), service map, endpoint explorer with
// the access matrix, data model, changes since the baseline, evidence.
//
// Safety: the same model as report.html - a CSP of default-src 'none' plus
// SHA-256 hashes for the one inline style and the one inline script; the
// data travels as an inert JSON block (application/json) and the script
// only ever uses textContent / setAttribute (no innerHTML, no eval, no
// network). The data is value-free: graph keys, templates, field names that
// pass the publication policy, counts, labels and evidence descriptions.
// Layouts are precomputed here (src/report/atlas-layout.js).

const crypto = require("crypto");
const { forceLayout } = require("./atlas-layout");
const { buildEvidenceIndex } = require("./evidence-index");
const { fieldsOf } = require("../model/radar");
const { trustTable } = require("../model/trust");
const { ask } = require("../model/ask");

const sha = (s) => "'sha256-" + crypto.createHash("sha256").update(s, "utf-8").digest("base64") + "'";
const esc = (s) => String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const CAP = { mapNodes: 150, ops: 400, er: 80, evidence: 600, fields: 60 };
const MAP_TYPES = new Set(["Host", "Service", "Vendor", "Channel", "Region"]);

function outcome(statuses) {
  const s = (statuses || []).map(Number);
  if (s.some((x) => x >= 200 && x < 300)) return "allow";
  if (s.some((x) => x === 401 || x === 403 || x === 402)) return "deny";
  if (s.some((x) => x >= 300 && x < 400)) return "redirect";
  if (s.some((x) => x === 429)) return "limited";
  if (s.some((x) => x >= 500)) return "error";
  if (s.some((x) => x >= 400)) return "client-error";
  return "n/r";
}

function buildAtlasData(bundle, opts) {
  const b = bundle || {}, o = opts || {};
  const f = b.facts || {};
  const g = b.graph || { nodes: [], edges: [] };
  const ev = buildEvidenceIndex(b);
  // Service map: hosts, services, vendors, channels, regions and the edges among them.
  const mapNodes = g.nodes.filter((n) => MAP_TYPES.has(n.type)).slice(0, CAP.mapNodes);
  const ids = new Set(mapNodes.map((n) => n.id));
  // Endpoint -> host edges are folded: a host's endpoint count is an attribute.
  const epHost = new Map();
  for (const e of g.edges) if (e.type === "servedBy" && ids.has(e.to)) epHost.set(e.to, (epHost.get(e.to) || 0) + 1);
  const mapEdges = g.edges.filter((e) => ids.has(e.from) && ids.has(e.to)).slice(0, 600);
  // Services group hosts / endpoints: draw service -> host links when an endpoint links both.
  const svcOfEp = new Map(g.edges.filter((e) => e.type === "partOf").map((e) => [e.from, e.to]));
  const extra = new Set();
  for (const e of g.edges) if (e.type === "servedBy" && svcOfEp.has(e.from) && ids.has(svcOfEp.get(e.from)) && ids.has(e.to)) extra.add(svcOfEp.get(e.from) + "\u0000" + e.to);
  for (const k of extra) { const [a, c] = k.split("\u0000"); mapEdges.push({ from: a, to: c, type: "runsOn", label: "INFERRED" }); }
  const pos = forceLayout(mapNodes.map((n) => ({ id: n.id })), mapEdges);
  const map = {
    nodes: mapNodes.map((n) => ({ id: n.id, type: n.type, key: n.key, label: n.label || "UNKNOWN", x: pos.get(n.id).x, y: pos.get(n.id).y, endpoints: epHost.get(n.id) || 0, attrs: pick(n.attrs, ["firstParty", "kind", "name", "category", "sent", "received"]), signals: (n.signals || []).slice(0, 6) })),
    edges: mapEdges.map((e) => ({ from: e.from, to: e.to, type: e.type, label: e.label || "UNKNOWN" })),
  };
  // Endpoints and the access matrix.
  const ops = ((f.api && f.api.operations) || []).slice(0, CAP.ops);
  const states = Array.from(new Set((b.passes || []).map((p) => p.evidence && p.evidence.role && p.evidence.role.state).filter(Boolean)));
  const gateOf = new Map(((f.authz && f.authz.rows) || []).map((r) => [r.key, r]));
  const opsOut = ops.map((op) => {
    const enf = (op.auth || []).find((a) => a.scheme === "enforcement");
    const fields = {};
    for (const [st, r] of Object.entries(op.responses || {})) if (r.shape) fields[st] = Array.from(fieldsOf(r.shape).entries()).slice(0, CAP.fields).map(([p, t]) => p.replace(/^\$\.?/, "") + ": " + t);
    return {
      key: op.key, method: op.method, host: op.host, template: op.template, firstParty: !!op.firstParty, codeOnly: !!op.codeOnly, outOfScope: !!op.outOfScope,
      count: op.count, styles: op.styles || [], confidence: op.confidence || null,
      access: Object.fromEntries(states.map((s) => [s, op.codeOnly ? "n/r" : outcome((op.statusByState || {})[s])])),
      statusByState: op.statusByState || {},
      auth: (op.auth || []).filter((a) => a.scheme !== "enforcement").map((a) => a.scheme + (a.cookies ? "(" + a.cookies.slice(0, 3).join(",") + ")" : "")),
      enforcement: enf ? { required: enf.enforcement.required, label: enf.enforcement.label } : null,
      pagination: op.pagination ? op.pagination.style : null, rateLimit: !!op.rateLimit, errors: op.errors || [],
      query: (op.query || []).map((q) => q.name).slice(0, 20), request: op.request && op.request.shape ? Array.from(fieldsOf(op.request.shape).entries()).slice(0, CAP.fields).map(([p, t]) => p.replace(/^\$\.?/, "") + ": " + t) : [],
      fields,
      gate: gateOf.get(op.key) && gateOf.get(op.key).gate ? { id: gateOf.get(op.key).gate, label: gateOf.get(op.key).label, why: gateOf.get(op.key).why, keyedBy: gateOf.get(op.key).keyedBy || null } : null,
    };
  });
  // Data model: entities and relations (M6), else schemas.
  const ents = g.nodes.filter((n) => n.type === "Entity").slice(0, CAP.er);
  const entIds = new Set(ents.map((n) => n.id));
  const relEdges = g.edges.filter((e) => entIds.has(e.from) && entIds.has(e.to));
  const epos = forceLayout(ents.map((n) => ({ id: n.id })), relEdges, { iterations: 200 });
  const er = { nodes: ents.map((n) => ({ id: n.id, key: n.key, label: n.label || "UNKNOWN", x: epos.get(n.id).x, y: epos.get(n.id).y, fields: Array.isArray(n.attrs && n.attrs.fields) ? n.attrs.fields.slice(0, 30) : [] })), edges: relEdges.map((e) => ({ from: e.from, to: e.to, type: e.type, label: e.label || "UNKNOWN", card: (e.attrs && e.attrs.cardinality) || null })) };
  const schemas = g.nodes.filter((n) => n.type === "Schema").slice(0, 120).map((n) => ({ id: n.id, label: n.label || "UNKNOWN", fields: (n.attrs && n.attrs.fields) || 0, sample: ((n.attrs && n.attrs.sample) || []).slice(0, 40) }));
  let calibration = null;
  try { calibration = require("../shared/vendor-data").loadJson("calibration/decoder-bench-v1.json"); } catch (e) {}
  return {
    schema: "rs.atlas/1",
    target: (b.scan && b.scan.target) || null, scanId: (b.scan && b.scan.id) || null, startedAt: (b.scan && b.scan.startedAt) || null,
    banner: "Reconstructed from what a browser observed (observe-only); not official. No observed values are included.",
    authorization: b.scan && b.scan.authorization ? { host: b.scan.authorization.host, basis: b.scan.authorization.basis || null, expires: b.scan.authorization.expires || null } : null,
    sentences: ((f.decoded && f.decoded.sentences) || []).map((s) => ({ id: s.id, topic: s.topic, status: s.status, text: s.text })),
    plan: ((f.decoded && f.decoded.plan && f.decoded.plan.suggestions) || []).map((s) => ({ priority: s.priority, action: s.action, why: s.why, operations: s.operations || [] })),
    trust: trustTable(g, calibration).map((r) => ({ family: r.family, CONFIRMED: r.CONFIRMED, INFERRED: r.INFERRED, CONTRADICTED: r.CONTRADICTED, UNKNOWN: r.UNKNOWN, bench: r.bench ? (r.bench.n ? "precision LB " + r.bench.wilsonLB + " (n=" + r.bench.n + ")" + (r.bench.allowConfirmed ? "" : ", capped at INFERRED") : "not benchmarked") : "direct observation" })),
    stats: g.stats ? { nodes: g.stats.nodes, edges: g.stats.edges, byType: g.stats.byType } : null,
    states, map, ops: opsOut, er, schemas,
    suggested: ((f.api && f.api.suggestedFirstParty) || []).map((s) => ({ host: s.host, strength: s.strength, signals: s.signals })),
    radar: o.diff && o.diff.radar ? { total: o.diff.radar.total, events: o.diff.radar.events.slice(0, 200), cadence: o.diff.radar.cadence || null, baseline: o.diff.baseline ? o.diff.baseline.id : null } : null,
    evidence: ev.index.slice(0, CAP.evidence).map((e) => ({ n: e.n, pass: e.pass, what: e.what, note: e.note })),
  };
}
function pick(o, keys) { const r = {}; for (const k of keys) if (o && o[k] !== undefined) r[k] = o[k]; return r; }

const STYLE = `:root{color-scheme:light dark;--bg:#fff;--fg:#1d1d1f;--mut:#6e6e73;--line:#d2d2d7;--panel:#f5f5f7;--acc:#2b6cb0;--ok:#2f855a;--bad:#c53030;--warn:#b7791f;--inf:#6b46c1}
@media (prefers-color-scheme:dark){:root{--bg:#121214;--fg:#e8e8ea;--mut:#9a9aa0;--line:#38383d;--panel:#1c1c1f;--acc:#63b3ed;--ok:#68d391;--bad:#fc8181;--warn:#f6e05e;--inf:#b794f4}}
*{box-sizing:border-box}body{background:var(--bg);color:var(--fg);font:14px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif;margin:0}
header{padding:12px 16px;border-bottom:1px solid var(--line)}h1{font-size:18px;margin:0}h2{font-size:15px;margin:16px 0 6px}h3{font-size:14px;margin:0 0 8px;word-break:break-all}
.mut{color:var(--mut)}nav{display:flex;flex-wrap:wrap;gap:4px;padding:8px 16px;border-bottom:1px solid var(--line)}
nav button{font:inherit;border:1px solid var(--line);background:var(--panel);color:var(--fg);border-radius:6px;padding:4px 10px;cursor:pointer}nav button[aria-selected=true]{border-color:var(--acc);color:var(--acc);font-weight:600}
.wrap{display:flex;gap:12px;padding:12px 16px;align-items:flex-start}#main{flex:1;min-width:0}#side{width:340px;flex:none;border:1px solid var(--line);border-radius:8px;padding:10px;background:var(--panel);position:sticky;top:8px;max-height:92vh;overflow:auto}
@media (max-width:900px){.wrap{flex-direction:column}#side{width:100%;position:static}}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{border-bottom:1px solid var(--line);padding:4px 6px;text-align:left;vertical-align:top}tbody tr{cursor:pointer}tbody tr:hover{background:var(--panel)}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;word-break:break-all}
.chip{display:inline-block;border-radius:10px;padding:0 7px;font-size:11px;font-weight:700;margin-right:6px;border:1px solid currentColor}
.s-confirmed{color:var(--ok)}.s-inferred{color:var(--inf)}.s-contradicted{color:var(--bad)}.s-unknown{color:var(--mut)}
.a-allow{color:var(--ok);font-weight:600}.a-deny{color:var(--bad);font-weight:600}.a-redirect,.a-limited{color:var(--warn)}.a-error,.a-client-error{color:var(--bad)}.a-n\\/r{color:var(--mut)}
.kv{display:flex;gap:6px;margin:3px 0;font-size:12px}.kv .k{color:var(--mut);min-width:92px;flex:none}.kv .v{word-break:break-word}
ul.s{list-style:none;padding:0;margin:0}ul.s li{margin:6px 0}
svg{width:100%;height:auto;border:1px solid var(--line);border-radius:8px;background:var(--panel)}
svg .e{stroke:var(--line);stroke-width:1.2}svg .e.i{stroke-dasharray:4 3}svg text{fill:var(--fg);font-size:11px}svg .n{cursor:pointer;stroke:var(--bg);stroke-width:2}
svg .t-Host{fill:var(--acc)}svg .t-Host.tp{fill:var(--warn)}svg .t-Service{fill:var(--ok)}svg .t-Vendor{fill:var(--inf)}svg .t-Channel{fill:var(--bad)}svg .t-Region{fill:var(--mut)}svg .t-Entity{fill:var(--acc)}
input,select{font:inherit;padding:3px 6px;margin:0 6px 8px 0;background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:4px}
.legend span{margin-right:12px;font-size:12px}.lg-host{color:var(--acc)}.lg-tp{color:var(--warn)}.lg-svc{color:var(--ok)}.lg-vendor{color:var(--inf)}.lg-ch{color:var(--bad)}.lg-mut{color:var(--mut)}`;

const SCRIPT = `(function(){"use strict";
var D=JSON.parse(document.getElementById("atlas-data").textContent);
var main=document.getElementById("main"),side=document.getElementById("side"),nav=document.getElementById("tabs");
var NS="http://www.w3.org/2000/svg";
function el(t,c,x){var e=document.createElement(t);if(c)e.className=c;if(x!=null)e.textContent=String(x);return e;}
function sv(t,a){var e=document.createElementNS(NS,t);for(var k in a)e.setAttribute(k,String(a[k]));return e;}
function clear(n){while(n.firstChild)n.removeChild(n.firstChild);}
function chip(s){return el("span","chip s-"+String(s||"UNKNOWN").toLowerCase(),s||"UNKNOWN");}
function kv(k,v){var d=el("div","kv");d.appendChild(el("span","k",k));d.appendChild(el("span","v",v));return d;}
function panel(title,rows,lists){clear(side);side.appendChild(el("h3",null,title));rows.forEach(function(r){if(r[1]!==""&&r[1]!=null)side.appendChild(kv(r[0],r[1]));});(lists||[]).forEach(function(l){if(!l[1]||!l[1].length)return;side.appendChild(el("h2",null,l[0]));var u=el("ul","s mono");l[1].forEach(function(x){u.appendChild(el("li",null,x));});side.appendChild(u);});}
function table(cols,rows,onclick){var t=el("table"),h=el("thead"),tr=el("tr");cols.forEach(function(c){tr.appendChild(el("th",null,c));});h.appendChild(tr);t.appendChild(h);var b=el("tbody");rows.forEach(function(r,i){var x=el("tr");r.forEach(function(c){var td=el("td",c&&c.cls?c.cls:null,c&&typeof c==="object"?c.text:c);x.appendChild(td);});if(onclick)x.addEventListener("click",function(){onclick(i);});b.appendChild(x);});t.appendChild(b);return t;}
var ASK=${ask.toString()};
var V={};var GN={G0:"public",G1:"personalized",G2:"login required",G3:"plan/role gated",G4:"server redaction",G5:"client-side gate",G6:"inconsistent"};
V.overview=function(){main.appendChild(el("h2",null,"Decoded backend"));var u=el("ul","s");(D.sentences.length?D.sentences:[{status:"UNKNOWN",text:"NOT DETERMINED: no decode summary was produced."}]).forEach(function(s){var li=el("li");li.appendChild(chip(s.status));li.appendChild(document.createTextNode(s.text));u.appendChild(li);});main.appendChild(u);
main.appendChild(el("h2",null,"How much to trust this decode"));main.appendChild(table(["Claim family","Confirmed","Inferred","Contradicted","Unknown","Bench"],D.trust.map(function(r){return[r.family,r.CONFIRMED,r.INFERRED,r.CONTRADICTED,r.UNKNOWN,r.bench];})));
if(D.plan.length){main.appendChild(el("h2",null,"What to observe next (suggestions; the tool never does this itself)"));main.appendChild(table(["Priority","Do","Why"],D.plan.map(function(s){return[s.priority,s.action,s.why];}),function(i){var s=D.plan[i];panel("Suggestion",[["Priority",s.priority],["Do",s.action],["Why",s.why]],[["Operations",s.operations]]);}));}
if(D.suggested.length){main.appendChild(el("h2",null,"Hosts that look first-party (suggested only, not in scope)"));main.appendChild(table(["Host","Strength","Signals"],D.suggested.map(function(s){return[s.host,s.strength,s.signals.join(", ")];})));}
panel("Scan",[["Target",D.target],["Scan",D.scanId],["Started",D.startedAt],["Authorization",D.authorization?D.authorization.host+(D.authorization.basis?" ("+D.authorization.basis+")":"")+(D.authorization.expires?", expires "+D.authorization.expires:""):"(none)"],["Graph",D.stats?D.stats.nodes+" nodes, "+D.stats.edges+" edges":"n/a"],["Operations",String(D.ops.length)]],[]);};
V.map=function(){if(!D.map.nodes.length){main.appendChild(el("p","mut","NOT DETERMINED: no hosts or services in the knowledge graph."));return;}
var lg=el("div","legend");[["Host (first-party)","host"],["Host (third-party)","tp"],["Service","svc"],["Vendor","vendor"],["Channel","ch"],["solid = CONFIRMED link, dashed = INFERRED","mut"]].forEach(function(x){lg.appendChild(el("span","lg-"+x[1],(x[1]==="mut"?"":"\\u25CF ")+x[0]));});main.appendChild(lg);
var s=sv("svg",{viewBox:"0 0 1000 700",role:"img","aria-label":"service map"});var at={};D.map.nodes.forEach(function(n){at[n.id]=n;});
D.map.edges.forEach(function(e){var a=at[e.from],b=at[e.to];if(!a||!b)return;s.appendChild(sv("line",{x1:a.x,y1:a.y,x2:b.x,y2:b.y,"class":"e"+(e.label==="CONFIRMED"?"":" i")}));});
D.map.nodes.forEach(function(n){var r=n.type==="Host"?6+Math.min(10,Math.sqrt(n.endpoints||0)*2):8;var c=sv("circle",{cx:n.x,cy:n.y,r:r,"class":"n t-"+n.type+(n.type==="Host"&&n.attrs.firstParty===false?" tp":""),tabindex:0});var ti=sv("title",{});ti.textContent=n.type+": "+n.key+" ["+n.label+"]";c.appendChild(ti);
function pick(){var ed=D.map.edges.filter(function(e){return e.from===n.id||e.to===n.id;}).map(function(e){return e.type+" "+(e.from===n.id?"-> "+e.to:"<- "+e.from)+" ["+e.label+"]";});panel(n.type+": "+n.key,[["Label",n.label],["Endpoints",n.endpoints?String(n.endpoints):""],["First-party",n.attrs.firstParty==null?"":String(n.attrs.firstParty)],["Kind",n.attrs.kind||""],["Signals",n.signals.join(", ")]],[["Links",ed]]);}
c.addEventListener("click",pick);c.addEventListener("keydown",function(ev){if(ev.key==="Enter")pick();});s.appendChild(c);var t=sv("text",{x:n.x+r+3,y:n.y+4});t.textContent=n.key.length>34?n.key.slice(0,33)+"\\u2026":n.key;s.appendChild(t);});main.appendChild(s);};
V.endpoints=function(){var q=el("input");q.setAttribute("placeholder","filter (method, path, host)");q.setAttribute("aria-label","filter");var f=el("select");[["","all operations"],["1p","first-party"],["code","referenced in code only"],["auth","auth required"],["deny","denied in some state"]].forEach(function(o){var x=el("option",null,o[1]);x.value=o[0];f.appendChild(x);});main.appendChild(q);main.appendChild(f);var holder=el("div");main.appendChild(holder);
function draw(){clear(holder);var t=(q.value||"").toLowerCase(),k=f.value;var rows=D.ops.filter(function(o){if(t&&(o.method+" "+o.host+o.template).toLowerCase().indexOf(t)<0)return false;if(k==="1p"&&!o.firstParty)return false;if(k==="code"&&!o.codeOnly)return false;if(k==="auth"&&!(o.enforcement&&o.enforcement.required===true))return false;if(k==="deny"&&!D.states.some(function(s){return o.access[s]==="deny";}))return false;return true;});
holder.appendChild(el("p","mut",rows.length+" of "+D.ops.length+" operations. Access: allow / deny / redirect / limited / error / n/r (not requested in that state)."));
holder.appendChild(table(["Method","Operation","Style","Seen"].concat(D.states,["Gate"]),rows.map(function(o){return[o.method,{text:o.host+o.template+(o.codeOnly?"  (code only)":"")+(o.outOfScope?"  (3rd party)":""),cls:"mono"},o.styles.join("+"),o.count].concat(D.states.map(function(s){return{text:o.access[s],cls:"a-"+o.access[s]};}),[o.gate?o.gate.id+" "+(GN[o.gate.id]||""):"UNKNOWN"]);}),function(i){var o=rows[i];var lists=[["Request fields",o.request]];Object.keys(o.fields).forEach(function(st){lists.push(["Response "+st,o.fields[st]]);});panel(o.method+" "+o.host+o.template,[["Confidence",o.confidence||""],["Styles",o.styles.join(", ")],["Auth",o.auth.join(", ")||"none seen"],["Enforcement",o.enforcement?(o.enforcement.required===true?"required":o.enforcement.required===false?"not required":"unknown")+" ["+o.enforcement.label+"]":"NOT DETERMINED"],["Status by state",Object.keys(o.statusByState).map(function(s){return s+"="+o.statusByState[s].join("/");}).join("  ")],["Pagination",o.pagination||""],["Rate limit",o.rateLimit?"announced":""],["Errors",o.errors.join("; ")],["Query",o.query.join(", ")],["Gate",o.gate?o.gate.id+" "+(GN[o.gate.id]||"")+" ["+o.gate.label+"]: "+o.gate.why+(o.gate.keyedBy?"; likely keyed by "+o.gate.keyedBy+" (not replayed)":""):"NOT DETERMINED"],["Scope",o.outOfScope?"OUT OF SCOPE: integration facts only":o.firstParty?"first-party":"third-party"]],lists);}));}
q.addEventListener("input",draw);f.addEventListener("change",draw);draw();};
V.data=function(){if(D.er.nodes.length){main.appendChild(el("h2",null,"Entities and relations"));var s=sv("svg",{viewBox:"0 0 1000 700",role:"img","aria-label":"entity relations"});var at={};D.er.nodes.forEach(function(n){at[n.id]=n;});D.er.edges.forEach(function(e){var a=at[e.from],b=at[e.to];if(!a||!b)return;s.appendChild(sv("line",{x1:a.x,y1:a.y,x2:b.x,y2:b.y,"class":"e"+(e.label==="CONFIRMED"?"":" i")}));if(e.card){var t=sv("text",{x:(a.x+b.x)/2,y:(a.y+b.y)/2});t.textContent=e.card;s.appendChild(t);}});
D.er.nodes.forEach(function(n){var c=sv("circle",{cx:n.x,cy:n.y,r:9,"class":"n t-Entity",tabindex:0});c.addEventListener("click",function(){panel("Entity: "+n.key,[["Label",n.label]],[["Fields",n.fields]]);});s.appendChild(c);var t=sv("text",{x:n.x+12,y:n.y+4});t.textContent=n.key;s.appendChild(t);});main.appendChild(s);}
else main.appendChild(el("p","mut","Entities: NOT DETERMINED in this decode (needs the data-model decoder). Payload schemas below."));
main.appendChild(el("h2",null,"Payload schemas ("+D.schemas.length+")"));main.appendChild(table(["Schema","Label","Fields"],D.schemas.map(function(x){return[{text:x.id,cls:"mono"},x.label,x.fields];}),function(i){var x=D.schemas[i];panel(x.id,[["Label",x.label],["Fields",String(x.fields)]],[["Sample of fields",x.sample]]);}));};
V.changes=function(){if(!D.radar){main.appendChild(el("p","mut","No baseline scan of this target: nothing to compare yet."));return;}main.appendChild(el("p","mut",D.radar.total+" semantic change(s) since scan "+D.radar.baseline+"."+(D.radar.cadence?" Release cadence: "+D.radar.cadence.text:"")));main.appendChild(table(["Severity","Status","Change","Subject","Detail"],D.radar.events.map(function(e){return[e.severity,e.status,e.kind,{text:e.subject,cls:"mono"},e.detail||""];})));};
V.ask=function(){var f=el("form");var q=el("input");q.setAttribute("placeholder","e.g. which endpoints require login?");q.setAttribute("aria-label","question");q.setAttribute("size","60");var b=el("button",null,"Ask");b.setAttribute("type","submit");f.appendChild(q);f.appendChild(b);main.appendChild(f);
var ex=el("p","mut","Deterministic answers from the decode (no AI): which endpoints require login? what is public? fields of GET /api/...? where is email returned? what third parties? which services? what changed? what is not determined?");main.appendChild(ex);var res=el("div");main.appendChild(res);
function go(){clear(res);var r=ASK(D,q.value);var p=el("p");p.appendChild(chip(r.status));p.appendChild(document.createTextNode(r.answer));res.appendChild(p);if(r.items.length){var u=el("ul","s mono");r.items.forEach(function(x){u.appendChild(el("li",null,x));});res.appendChild(u);}}
f.addEventListener("submit",function(ev){ev.preventDefault();go();});q.focus();};
V.evidence=function(){main.appendChild(el("p","mut","Evidence the findings cite (redacted descriptions; full records in the scan journal)."));main.appendChild(table(["#","Pass","Evidence"],D.evidence.map(function(e){return["E"+e.n,e.pass||"scan",{text:e.what+(e.note?" ("+e.note+")":""),cls:"mono"}];})));};
var TABS=[["overview","Overview"],["ask","Ask"],["map","Service map"],["endpoints","Endpoints & access"],["data","Data model"],["changes","Changes"],["evidence","Evidence"]];
function show(name){if(!V[name])name="overview";clear(main);clear(side);side.appendChild(el("p","mut","Select an item to see its details."));Array.prototype.forEach.call(nav.children,function(b){b.setAttribute("aria-selected",b.getAttribute("data-v")===name?"true":"false");});V[name]();}
TABS.forEach(function(t){var b=el("button",null,t[1]);b.setAttribute("data-v",t[0]);b.setAttribute("role","tab");b.addEventListener("click",function(){show(t[0]);});nav.appendChild(b);});
show("overview");})();`;

function renderAtlas(bundle, opts) {
  const data = buildAtlasData(bundle, opts);
  const json = JSON.stringify(data).replace(/</g, "\\u003c").replace(/>/g, "\\u003e").replace(/&/g, "\\u0026").replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");
  const csp = "default-src 'none'; style-src " + sha(STYLE) + "; script-src " + sha(SCRIPT) + "; img-src 'none'; base-uri 'none'; form-action 'none'";
  return [
    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
    "<meta http-equiv=\"Content-Security-Policy\" content=\"" + esc(csp) + "\">",
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"referrer\" content=\"no-referrer\">",
    "<title>" + esc("Backend Atlas - " + (data.target || "")) + "</title><style>" + STYLE + "</style></head><body>",
    "<header><h1>" + esc("Backend Atlas: " + (data.target || "")) + "</h1><div class=\"mut\">" + esc(data.banner) + "</div></header>",
    "<nav id=\"tabs\" role=\"tablist\" aria-label=\"views\"></nav><div class=\"wrap\"><main id=\"main\"></main><aside id=\"side\" aria-label=\"details\"></aside></div>",
    "<script type=\"application/json\" id=\"atlas-data\">" + json + "</script>",
    "<script>" + SCRIPT + "</script></body></html>",
  ].join("\n");
}

module.exports = { renderAtlas, buildAtlasData, outcome, STYLE, SCRIPT };
