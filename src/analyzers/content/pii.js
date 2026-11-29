"use strict";

// PII and error-disclosure counting over raw response text (body worker).
// Counts by type only - no value ever leaves this module.

const EMAIL = /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,6}\.[A-Za-z]{2,24}\b/g;
const PHONE = /(?:^|[^\d+])(\+[1-9]\d{7,14})(?!\d)/g;
const IBAN = /\b([A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?)\b/g;
const CARD = /(?:^|[^\d+])((?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|3[47]\d{2}|6(?:011|5\d{2}))(?:[ -]?\d{4}){2}[ -]?\d{1,4}\d{0,3})(?!\d)/g;
const KEY_HINTS = { dob: /"(dob|date_?of_?birth|birth_?date|birthday)"\s*:/gi, address: /"(street|address(_?line)?\d?|postcode|postal_?code|zip(_?code)?)"\s*:/gi, ssn: /"(ssn|social_?security|national_?id|tax_?id)"\s*:/gi, name: /"(first_?name|last_?name|full_?name|given_?name|family_?name)"\s*:/gi, phone: /"(phone|mobile|tel(ephone)?)(_?number)?"\s*:/gi };
const TEST_CARDS = new Set(["4242424242424242", "4000056655665556", "5555555555554444", "2223003122003222", "5200828282828210", "378282246310005", "371449635398431", "6011111111111117", "4111111111111111", "5105105105105100"]);

function luhn(d) { let s = 0, alt = false; for (let i = d.length - 1; i >= 0; i--) { let n = d.charCodeAt(i) - 48; if (alt) { n *= 2; if (n > 9) n -= 9; } s += n; alt = !alt; } return s % 10 === 0; }
function ibanOk(v) { const s = v.replace(/ /g, ""); if (s.length < 15 || s.length > 34) return false; const r = s.slice(4) + s.slice(0, 4); let m = 0; for (const ch of r) { const c = /[A-Z]/.test(ch) ? String(ch.charCodeAt(0) - 55) : ch; for (const dg of c) m = (m * 10 + (dg.charCodeAt(0) - 48)) % 97; } return m === 1; }

function countPii(text, kind) {
  const t = String(text || "").slice(0, 8 * 1024 * 1024);
  const out = { email: 0, phone: 0, iban: 0, card: 0, testCard: 0 };
  let m, n = 0;
  EMAIL.lastIndex = 0; while ((m = EMAIL.exec(t)) && n++ < 100000) if (!/@(example\.(com|org|net)|2x|3x)$/i.test(m[0]) && !/\.(png|jpe?g|svg|gif|webp|js|css)$/i.test(m[0])) out.email++;
  if (kind === "json" || kind === "text") { n = 0; PHONE.lastIndex = 0; while ((m = PHONE.exec(t)) && n++ < 100000) out.phone++; }
  let t2 = t;
  n = 0; IBAN.lastIndex = 0; while ((m = IBAN.exec(t)) && n++ < 10000) if (ibanOk(m[1])) { out.iban++; t2 = t2.replace(m[1], " ".repeat(m[1].length)); }
  if (kind !== "js") { n = 0; CARD.lastIndex = 0; while ((m = CARD.exec(t2)) && n++ < 10000) { const d = m[1].replace(/[ -]/g, ""); if (d.length >= 13 && d.length <= 19 && luhn(d)) { if (TEST_CARDS.has(d)) out.testCard++; else out.card++; } } }
  if (kind === "json") for (const [k, re] of Object.entries(KEY_HINTS)) { re.lastIndex = 0; const c = (t.match(re) || []).length; if (c) out[k + "Keys"] = c; }
  for (const k of Object.keys(out)) if (!out[k]) delete out[k];
  return out;
}

const ERRORS = [
  [/Traceback \(most recent call last\)/, "Python traceback"], [/SQLSTATE\[|SQL syntax.{0,40}MySQL|ORA-\d{5}|PG::[A-Z]\w+Error|sqlite3?\.OperationalError/, "SQL error"],
  [/\bat [\w$.]{1,80}\([\w/.-]{1,120}\.java:\d{1,6}\)/, "Java stack trace"], [/Exception in thread "/, "Java exception"],
  [/\n\s{2,}at (?:[\w$.<>]{1,80} )?\((?:\/|[A-Z]:\\|node:|file:)[^)\n]{1,200}:\d{1,6}:\d{1,6}\)/, "Node.js stack trace"],
  [/\bDEBUG\s*=\s*True\b|Django Version:|Werkzeug Debugger|Whoops! There was an error|Laravel\b.{0,40}Exception|ActiveRecord::\w+|Rails\.root:/, "debug error page"],
  [/(Fatal error|Parse error|Warning): .{1,200} on line \d{1,6}/, "PHP error"], [/System\.\w+Exception|Server Error in '\/' Application|ASP\.NET is configured to show verbose error/, ".NET error"],
];
function errorDisclosure(text) {
  const t = String(text || "").slice(0, 2 * 1024 * 1024);
  return ERRORS.filter(([re]) => re.test(t)).map(([, k]) => k);
}

function isJsonp(text, url) {
  return /[?&](callback|jsonp|cb)=/i.test(String(url || "")) && /^\s*(\/\*\*\/\s*)?[\w$.]{1,60}\s*\(\s*[{["]/.test(String(text || "").slice(0, 200));
}

module.exports = { countPii, errorDisclosure, isJsonp, luhn, ibanOk };
