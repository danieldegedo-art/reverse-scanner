"use strict";

// Single linear JavaScript tokenizer (charCodeAt loop, no dependencies).
// Recognizes '...' "..." `...` strings (template ${} nesting), // and /* */
// comments and regex literals (a "/" after a punctuator or after
// return/typeof/case/in/of/... starts a regex). Emits string literals and
// comments with offsets; every static-analysis extractor and the decoders
// run on this output. Never evaluates anything.
//
// literal: { s, e, q, v, esc, tpl, x? }  s/e = offsets of the content (without
//   quotes), q = quote char, v = raw content (template: ${...} -> {EXPR}),
//   esc = contains a backslash escape, tpl = template with substitutions,
//   x = the source text of each ${...} expression (templates only, each cut
//   at 80 chars) so extractors can name placeholders (`${API_URL}/users`).
// comment: { s, e, v }

const REGEX_KW = new Set(["return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "instanceof", "do", "else", "yield", "await"]);

function tokenize(src, opts) {
  const o = opts || {};
  const maxLiterals = o.maxLiterals || 200000;
  const maxLiteralLen = o.maxLiteralLen || 65536;
  const text = String(src || "");
  const n = text.length;
  const literals = [], comments = [];
  let i = 0;
  let prev = "start"; // start | punct | word | num | str | close | regex
  let prevWord = "";
  let truncated = false;
  const tplStack = []; // brace depth at which each open template's ${ started
  const exprStart = []; // source offset of each open ${ expression
  let braceDepth = 0;

  const isIdStart = (c) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 36 || c === 95 || c > 127;
  const isIdPart = (c) => isIdStart(c) || (c >= 48 && c <= 57);

  function readString(q, start) {
    // start = index after the opening quote
    let j = start, esc = false;
    while (j < n) {
      const c = text.charCodeAt(j);
      if (c === 92) { esc = true; j += 2; continue; }
      if (c === q) break;
      if ((c === 10 || c === 13) && q !== 96) break; // unterminated
      j++;
    }
    return { end: Math.min(j, n), esc };
  }

  // Template: returns index after the closing backtick or at a "${".
  function readTemplateChunk(start) {
    let j = start, esc = false;
    while (j < n) {
      const c = text.charCodeAt(j);
      if (c === 92) { esc = true; j += 2; continue; }
      if (c === 96) return { end: j, close: true, esc };
      if (c === 36 && text.charCodeAt(j + 1) === 123) return { end: j, close: false, esc };
      j++;
    }
    return { end: n, close: true, esc };
  }

  let tpl = null; // current template being assembled { s, parts, esc, hasSub }
  const tplOpen = []; // templates suspended inside ${ }

  function pushLiteral(l) {
    if (literals.length >= maxLiterals) { truncated = true; return; }
    if (l.v.length > maxLiteralLen) l.v = l.v.slice(0, maxLiteralLen);
    literals.push(l);
  }

  function continueTemplate(from) {
    const ch = readTemplateChunk(from);
    tpl.parts.push(text.slice(from, ch.end));
    tpl.esc = tpl.esc || ch.esc;
    if (ch.close) {
      const lit = { s: tpl.s, e: ch.end, q: "`", v: tpl.parts.join("{EXPR}"), esc: tpl.esc, tpl: tpl.hasSub };
      if (tpl.exprs) lit.x = tpl.exprs;
      pushLiteral(lit);
      tpl = null; // back in code (possibly inside an outer ${ } expression)
      prev = "str";
      return ch.end + 1;
    }
    // "${": suspend this template until the matching "}"
    tpl.hasSub = true;
    tplStack.push(braceDepth);
    exprStart.push(ch.end + 2);
    tplOpen.push(tpl);
    tpl = null;
    braceDepth++;
    prev = "punct";
    return ch.end + 2;
  }

  while (i < n) {
    const c = text.charCodeAt(i);
    // whitespace
    if (c === 32 || c === 9 || c === 10 || c === 13 || c === 0xa0 || c === 0xfeff) { i++; continue; }
    // comments
    if (c === 47 && text.charCodeAt(i + 1) === 47) {
      let j = text.indexOf("\n", i + 2); if (j === -1) j = n;
      if (comments.length < 5000) comments.push({ s: i, e: j, v: text.slice(i + 2, Math.min(j, i + 2002)) });
      i = j; continue;
    }
    if (c === 47 && text.charCodeAt(i + 1) === 42) {
      let j = text.indexOf("*/", i + 2); if (j === -1) j = n;
      if (comments.length < 5000) comments.push({ s: i, e: j, v: text.slice(i + 2, Math.min(j, i + 4002)) });
      i = j + 2; continue;
    }
    // strings
    if (c === 34 || c === 39) {
      const r = readString(c, i + 1);
      pushLiteral({ s: i + 1, e: r.end, q: String.fromCharCode(c), v: text.slice(i + 1, r.end), esc: r.esc, tpl: false });
      i = r.end + 1; prev = "str"; continue;
    }
    if (c === 96) {
      tpl = { s: i + 1, parts: [], esc: false, hasSub: false };
      i = continueTemplate(i + 1); continue;
    }
    // regex literal vs division
    if (c === 47) {
      const regexOk = prev === "start" || prev === "punct" || (prev === "word" && REGEX_KW.has(prevWord));
      if (regexOk) {
        let j = i + 1, inClass = false;
        while (j < n) {
          const d = text.charCodeAt(j);
          if (d === 92) { j += 2; continue; }
          if (d === 10 || d === 13) break;
          if (d === 91) inClass = true; else if (d === 93) inClass = false;
          else if (d === 47 && !inClass) break;
          j++;
        }
        j++;
        while (j < n && isIdPart(text.charCodeAt(j))) j++;
        i = j; prev = "regex"; continue;
      }
      i++; prev = "punct"; continue;
    }
    // identifiers / keywords
    if (isIdStart(c)) {
      let j = i + 1; while (j < n && isIdPart(text.charCodeAt(j))) j++;
      prevWord = text.slice(i, j); prev = "word"; i = j; continue;
    }
    // numbers
    if (c >= 48 && c <= 57) {
      let j = i + 1; while (j < n && (isIdPart(text.charCodeAt(j)) || text.charCodeAt(j) === 46)) j++;
      prev = "num"; i = j; continue;
    }
    // braces (template substitution tracking)
    if (c === 123) { braceDepth++; prev = "punct"; i++; continue; }
    if (c === 125) {
      braceDepth--;
      if (tplStack.length && tplStack[tplStack.length - 1] === braceDepth) {
        tplStack.pop();
        tpl = tplOpen.pop();
        const xs = exprStart.pop();
        if (!tpl.exprs) tpl.exprs = [];
        if (tpl.exprs.length < 32) tpl.exprs.push(text.slice(xs, Math.min(i, xs + 80)));
        i = continueTemplate(i + 1);
        continue;
      }
      prev = "punct"; i++; continue;
    }
    if (c === 41 || c === 93) { prev = "close"; i++; continue; }
    prev = "punct"; i++;
  }
  if (tpl) pushLiteral({ s: tpl.s, e: n, q: "`", v: tpl.parts.join("{EXPR}"), esc: tpl.esc, tpl: tpl.hasSub });
  return { literals, comments, truncated };
}

// JS / JSON escape decoding (\n \t \xHH \uHHHH \u{...} \/ octal).
function unescapeJs(s) {
  return String(s).replace(/\\(u\{[0-9a-fA-F]{1,6}\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[0-7]{1,3}|.)/g, (m, e) => {
    if (e[0] === "u" && e[1] === "{") { try { return String.fromCodePoint(parseInt(e.slice(2, -1), 16)); } catch (x) { return ""; } }
    if (e[0] === "u") return String.fromCharCode(parseInt(e.slice(1), 16));
    if (e[0] === "x") return String.fromCharCode(parseInt(e.slice(1), 16));
    if (/^[0-7]/.test(e)) return String.fromCharCode(parseInt(e, 8));
    return { n: "\n", t: "\t", r: "\r", b: "\b", f: "\f", v: "\v" }[e] || e;
  });
}

module.exports = { tokenize, unescapeJs };
