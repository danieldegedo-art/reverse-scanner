"use strict";

// "Ask the backend" (v3 M9): a deterministic question engine over a decode
// (the Atlas data, rs.atlas/1). No LLM (decision D9): a fixed set of
// intents recognized by keywords, each answered by a query over the decoded
// facts, with the status the facts carry. Unanswerable questions say NOT
// DETERMINED and what would answer them.
//
// The whole engine is ONE self-contained function (no closure over module
// scope) so the Backend Atlas embeds its exact source in the page's single
// hash-pinned script: what the tests exercise is what the page runs.

function ask(D, question) {
  var q = String(question || "").slice(0, 300).toLowerCase().replace(/[?!.]+$/g, "").trim();
  var ops = D.ops || [], states = D.states || [];
  var GN = { G0: "public", G1: "personalized", G2: "login required", G3: "plan / role gated", G4: "server-side field redaction", G5: "client-side-only gate", G6: "inconsistent" };
  function opName(o) { return o.method + " " + o.host + o.template; }
  function has(re) { return re.test(q); }
  function out(intent, status, answer, items) { return { intent: intent, status: status, answer: answer, items: (items || []).slice(0, 50) }; }
  function words() { return q.split(/[^a-z0-9_{}\/.-]+/).filter(function (w) { return w.length > 2 && !/^(the|and|which|what|who|where|does|that|are|with|for|from|this|show|list|all|any|endpoints?|operations?|api|apis|returns?|fields?|calls?)$/.test(w); }); }
  function findOp() {
    var m = /\b(get|post|put|patch|delete|head|options)\s+(\S+)/.exec(q);
    var path = m ? m[2] : (/(\/[\w{}\/.:-]+)/.exec(q) || [])[1];
    if (!path) return null;
    var cand = ops.filter(function (o) { return (!m || o.method.toLowerCase() === m[1]) && (o.template.toLowerCase() === path || (o.host + o.template).toLowerCase() === path || o.template.toLowerCase().indexOf(path) >= 0); });
    cand.sort(function (a, b) { return a.template.length - b.template.length; });
    return cand[0] || null;
  }
  function gated(id) { return ops.filter(function (o) { return o.gate && o.gate.id === id; }); }
  function gateAnswer(id, intent, none) {
    var list = gated(id);
    if (!list.length) {
      var comparable = ops.filter(function (o) { return o.gate; }).length;
      return out(intent, "UNKNOWN", comparable ? none : "NOT DETERMINED: no operation was seen in two comparable states (scan a guest and a session state).", []);
    }
    var conf = list.every(function (o) { return o.gate.label === "CONFIRMED"; }) ? "CONFIRMED" : "INFERRED";
    return out(intent, conf, list.length + " operation(s): " + GN[id] + ".", list.map(function (o) { return opName(o) + "  [" + o.gate.label + "] " + (o.gate.why || "") + (o.gate.keyedBy ? "; likely keyed by " + o.gate.keyedBy : ""); }));
  }

  if (!q) return out("help", "UNKNOWN", "Ask about the decoded backend, for example: which endpoints require login? what is public? fields of GET /api/articles/{article_slug}? where is email returned? what third parties? what changed? what is not determined?", []);
  // Access model.
  if (has(/\b(login|log in|sign.?in|auth(entication|enticated)?|logged)\b/) && has(/\b(require|need|gated|protected|behind|only)\b/)) return gateAnswer("G2", "auth-required", "No operation was seen to require a login: every compared operation answered the guest too.");
  if (has(/\b(plan|tier|premium|subscription|role|paid)\b/) && has(/\b(gate|gated|require|need|only|locked)\b/)) return gateAnswer("G3", "tier-gated", "No operation was seen gated by plan or role between the scanned sessions (needs two sessions on different plans).");
  if (has(/\bredact|truncat|hidden fields?|fewer fields\b/)) return gateAnswer("G4", "redaction", "No server-side field redaction was seen between the compared states.");
  if (has(/\bclient.?side\b/)) return gateAnswer("G5", "client-gate", "No client-side-only gate was seen.");
  if (has(/\b(public|anonymous|guest can|without login|open)\b/)) return gateAnswer("G0", "public", "No operation was seen to answer every state with the same payload.");
  if (has(/\binconsisten|flaky\b/)) return gateAnswer("G6", "inconsistent", "No operation answered the same state inconsistently.");
  // One operation's contract.
  if (has(/\b(fields?|schema|shape|payload|return|response|request|body|contract|details?|about)\b/) || /\b(get|post|put|patch|delete)\s+\//.test(q)) {
    var op = findOp();
    if (op) {
      var items = [];
      if (op.request && op.request.length) items.push("request: " + op.request.join(", "));
      Object.keys(op.fields || {}).forEach(function (st) { items.push("response " + st + ": " + op.fields[st].join(", ")); });
      items.push("access: " + states.map(function (s) { return s + "=" + op.access[s]; }).join("  ") + (op.gate ? "  gate " + op.gate.id + " (" + GN[op.gate.id] + ")" : ""));
      if (op.pagination) items.push("pagination: " + op.pagination);
      if (op.errors && op.errors.length) items.push("errors: " + op.errors.join("; "));
      return out("operation", op.codeOnly ? "INFERRED" : "CONFIRMED", opName(op) + (op.codeOnly ? " is referenced in code but was never called: its contract is NOT DETERMINED." : " was observed " + op.count + " time(s)."), items);
    }
  }
  // Where does a field appear?
  var fm = /\b(?:where|which).*?\b(?:field\s+)?([a-z_][\w.]*)\s+(?:returned|appear|come|sent|used)/.exec(q) || /\bwho returns\s+([a-z_][\w.]*)/.exec(q);
  if (fm) {
    var name = fm[1].replace(/^\$\./, "");
    var hits = [];
    ops.forEach(function (o) {
      Object.keys(o.fields || {}).forEach(function (st) { (o.fields[st] || []).forEach(function (f) { var p = f.split(":")[0]; if (p === name || p.slice(-(name.length + 1)) === "." + name || p.indexOf(name + ".") === 0) hits.push(opName(o) + " -> " + st + ": " + f); }); });
      (o.request || []).forEach(function (f) { var p = f.split(":")[0]; if (p === name || p.slice(-(name.length + 1)) === "." + name) hits.push(opName(o) + " (request): " + f); });
    });
    return hits.length ? out("field", "CONFIRMED", "The field '" + name + "' appears in " + hits.length + " place(s).", hits) : out("field", "UNKNOWN", "NOT DETERMINED: the field '" + name + "' was not seen in any decoded payload (it may exist in payloads the page did not load).", []);
  }
  // Third parties / vendors.
  if (has(/\b(third.?part(y|ies)|vendors?|external|saas|integrations?)\b/)) {
    var tp = (D.map && D.map.nodes || []).filter(function (n) { return n.type === "Vendor" || (n.type === "Host" && n.attrs && n.attrs.firstParty === false); });
    return tp.length ? out("third-parties", tp.every(function (n) { return n.label === "CONFIRMED"; }) ? "CONFIRMED" : "INFERRED", tp.length + " third-party service(s) or host(s).", tp.map(function (n) { return n.type + ": " + ((n.attrs && n.attrs.name) || n.key) + "  [" + n.label + "]"; })) : out("third-parties", "UNKNOWN", "No third-party host or vendor was observed.", []);
  }
  // Services / hosts.
  if (has(/\b(services?|microservices?|hosts?|servers?|backends?)\b/)) {
    var sv = (D.map && D.map.nodes || []).filter(function (n) { return n.type === "Service" || (n.type === "Host" && n.attrs && n.attrs.firstParty !== false); });
    return sv.length ? out("services", "INFERRED", sv.length + " first-party host(s) / service(s).", sv.map(function (n) { return n.type + ": " + n.key + (n.endpoints ? " (" + n.endpoints + " endpoints)" : "") + "  [" + n.label + "]"; })) : out("services", "UNKNOWN", "NOT DETERMINED: no host or service in the decode.", []);
  }
  // Entities.
  if (has(/\b(entit(y|ies)|data model|tables?|models?|relations?)\b/)) {
    var er = D.er || { nodes: [], edges: [] };
    return er.nodes.length ? out("entities", "INFERRED", er.nodes.length + " entit(y/ies) decoded.", er.nodes.map(function (n) { return n.key + "  [" + n.label + "]" + (n.fields && n.fields.length ? ": " + n.fields.slice(0, 12).join(", ") : ""); }).concat(er.edges.map(function (e) { return e.from.replace(/^Entity:/, "") + " -> " + e.to.replace(/^Entity:/, "") + (e.card ? " (" + e.card + ")" : ""); }))) : out("entities", "UNKNOWN", "NOT DETERMINED: no entity was decoded (needs the data-model decoder and payloads that carry IDs).", []);
  }
  // Changes.
  if (has(/\b(chang|new|removed|differen|since|release)/)) {
    if (!D.radar) return out("changes", "UNKNOWN", "NOT DETERMINED: there is no earlier scan of this target to compare with.", []);
    return out("changes", "CONFIRMED", D.radar.total + " semantic change(s) since the baseline scan." + (D.radar.cadence ? " " + D.radar.cadence.text : ""), D.radar.events.map(function (e) { return "[" + e.severity + "/" + e.status + "] " + e.kind + ": " + e.subject + (e.detail ? " - " + e.detail : ""); }));
  }
  // Unknowns.
  if (has(/\b(unknown|not determined|gaps?|missing|unanswered|next)\b/)) {
    var unk = (D.sentences || []).filter(function (s) { return s.status === "UNKNOWN"; }).map(function (s) { return s.text; });
    var plan = (D.plan || []).map(function (s) { return "[" + s.priority + "] " + s.action; });
    return out("unknowns", "UNKNOWN", unk.length + " open question(s); " + plan.length + " suggestion(s) to answer them.", unk.concat(plan));
  }
  // Fallback: keyword search.
  var ws = words();
  if (!ws.length) return out("search", "UNKNOWN", "NOT DETERMINED: the question did not match a known intent. Try: which endpoints require login?", []);
  var res = [];
  ops.forEach(function (o) {
    var hay = (opName(o) + " " + Object.keys(o.fields || {}).map(function (k) { return (o.fields[k] || []).join(" "); }).join(" ")).toLowerCase();
    var score = ws.filter(function (w) { return hay.indexOf(w) >= 0; }).length;
    if (score) res.push([score, opName(o)]);
  });
  (D.map && D.map.nodes || []).forEach(function (n) { var score = ws.filter(function (w) { return n.key.toLowerCase().indexOf(w) >= 0; }).length; if (score) res.push([score, n.type + ": " + n.key]); });
  res.sort(function (a, b) { return b[0] - a[0] || (a[1] < b[1] ? -1 : 1); });
  return res.length ? out("search", "CONFIRMED", res.length + " match(es) for " + ws.join(", ") + ".", res.map(function (r) { return r[1]; })) : out("search", "UNKNOWN", "NOT DETERMINED: nothing in the decode matches " + ws.join(", ") + ".", []);
}

module.exports = { ask };
