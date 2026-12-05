"use strict";

// In-page scripts are template literals: a "\b" written with one backslash
// becomes a backspace character and silently breaks the regex in the page
// (it happened to the login / logout, upgrade-offer and card-field
// detectors). Every in-page source must be free of control characters and
// parse as JavaScript.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");

const DIR = path.join(__dirname, "..", "..", "src", "collectors", "inpage");

test("in-page scripts hold no control characters and parse", () => {
  let n = 0;
  for (const f of fs.readdirSync(DIR).filter((x) => x.endsWith(".js"))) {
    const m = require(path.join(DIR, f));
    for (const [k, v] of Object.entries(m)) {
      if (typeof v !== "string" || v.length < 200) continue;
      n++;
      const bad = /[\x00-\x08\x0b\x0c\x0e-\x1f]/.exec(v);
      assert.ok(!bad, f + " " + k + ": control character 0x" + (bad ? bad[0].charCodeAt(0).toString(16) : "") + " near " + (bad ? JSON.stringify(v.slice(Math.max(0, bad.index - 40), bad.index + 10)) : ""));
      assert.doesNotThrow(() => new Function("return " + v.replace(/\/\/# sourceURL=.*$/m, "")), f + " " + k + " parses");
    }
  }
  assert.ok(n >= 2, "found the in-page sources");
});

test("upgrade-offer and login detectors match plain button text", () => {
  const { DOMSCAN_SOURCE } = require(path.join(DIR, "domscan.js"));
  const grab = (name) => { const i = DOMSCAN_SOURCE.indexOf("[\"" + name + "\", /"); const j = DOMSCAN_SOURCE.indexOf("/i]", i); return new Function("return " + DOMSCAN_SOURCE.slice(DOMSCAN_SOURCE.indexOf("/", i), j + 2))(); };
  assert.ok(grab("access").test("Request access"));
  assert.ok(grab("credits").test("Buy credits"));
  assert.ok(grab("trial").test("Start your free trial"));
  assert.ok(grab("seats").test("Add seats"));
  const i = DOMSCAN_SOURCE.indexOf("logout: /"); const re = new Function("return " + DOMSCAN_SOURCE.slice(i + 8, DOMSCAN_SOURCE.indexOf("/i,", i) + 2))();
  assert.ok(re.test("Sign out"), "a text-only Sign out button counts");
});
