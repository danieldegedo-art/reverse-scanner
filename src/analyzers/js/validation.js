"use strict";

// Client-side validation rules in first-party code (v3 M8 extension: the
// client validation mirror). Recognises schema-validation chains of zod, yup
// and Joi - `email: z.string().email().max(120)` - and returns field names
// (publishable identifiers only) with the rule kinds and numeric bounds
// written in the code. No values from users exist in code; regex bodies are
// not kept (only that a pattern exists). Bounded, linear regexes.

const { mayPublishIdentifier } = require("../../redact/publish");

const MAX = 150;
// field: lib.type()(.rule(args))*   - args without nested parentheses
const CHAIN = /([A-Za-z_$][\w$]{0,40})\s*:\s*(z|zod|yup|Joi|joi)\s*\.\s*(string|number|boolean|date|array|object|bigint|enum|literal)\s*\(([^()]{0,200})\)((?:\s*\.\s*[A-Za-z]{1,20}\s*\([^()]{0,200}\)){0,12})/g;
const RULE = /\.\s*([A-Za-z]{1,20})\s*\(([^()]{0,200})\)/g;
const NUM = /^\s*(-?\d{1,12}(?:\.\d{1,6})?)\s*(?:,|$)/;

function extractValidation(text) {
  const out = [];
  const src = String(text || "");
  CHAIN.lastIndex = 0;
  let m, n = 0;
  while ((m = CHAIN.exec(src)) && n++ < 5000 && out.length < MAX) {
    const field = m[1];
    if (!mayPublishIdentifier(field) || /^(type|default|id|key|value|then|catch)$/.test(field) && !m[5]) continue;
    const lib = /^z/.test(m[2]) ? "zod" : /^yup$/.test(m[2]) ? "yup" : "joi";
    const rules = {};
    RULE.lastIndex = 0;
    let r;
    while ((r = RULE.exec(m[5] || ""))) {
      const name = r[1], arg = r[2];
      const num = NUM.exec(arg);
      if (/^(min|minLength|gte|gt|length)$/.test(name) && num) rules.min = Number(num[1]);
      else if (/^(max|maxLength|lte|lt)$/.test(name) && num) rules.max = Number(num[1]);
      else if (/^(email|url|uuid|cuid|ulid|datetime|ip|int|positive|nonnegative|negative|integer|uri)$/.test(name)) rules[name === "uri" ? "url" : name === "integer" ? "int" : name] = true;
      else if (/^(regex|matches|pattern)$/.test(name)) rules.pattern = true;
      else if (/^(required|nonempty)$/.test(name)) rules.required = true;
      else if (/^(optional|nullable|nullish|notRequired)$/.test(name)) rules.optional = true;
      else if (/^(oneOf|valid)$/.test(name)) rules.enum = true;
    }
    if (lib === "zod" && !rules.optional) rules.required = true;
    out.push({ lib, field, type: m[3], rules });
  }
  return out;
}

module.exports = { extractValidation };
