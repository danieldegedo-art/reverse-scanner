"use strict";

// v3 M3 end-to-end: the API contract decoded from a Conduit-style app is
// scored against the fixture's ground truth (exercised-endpoint recall,
// template precision, schema fields, auth enforcement, pagination), the
// OpenAPI export is structurally valid, and no personal value leaks.

const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const { createFixtureServer } = require("../fixtures/server");
const { runScan, e2eAvailable, tmpDir } = require("./harness");
const { sweep } = require("../lib/canary");
const site = require("../fixtures/sites/bench-conduit");

const avail = e2eAvailable();
const skip = avail.ok ? false : avail.reason;

const norm = (t) => t.replace(/\{[^}]+\}/g, "{}");

test("API contract decoded from a Conduit-style app matches the ground truth", { skip, timeout: 300000 }, async () => {
  const server = createFixtureServer({ sites: [site] });
  await server.start();
  const dir = tmpDir("rs-conduit-");
  fs.writeFileSync(path.join(dir, "s.json"), JSON.stringify(site.sessionState()));
  try {
    const res = await runScan({ url: server.url("conduit.rsbench.test", "/"), seedStatePath: path.join(dir, "s.json"), timeoutMs: 280000, env: { RS_SEED_NAME: "Bench" } });
    assert.strictEqual(res.code, 0, res.stdout.slice(-3000) + res.stderr.slice(-1500));
    const ops = res.bundle.facts.api.operations;
    const observed = ops.filter((o) => !o.codeOnly && o.host.startsWith("conduit.rsbench.test"));
    const pred = new Set(observed.map((o) => o.method + " " + norm(o.template)));
    const truth = site.TRUTH.endpoints.filter((e) => e.exercisedBy !== "never").map((e) => e.method + " " + norm(e.template));
    const tp = truth.filter((t) => pred.has(t)).length;
    const recall = tp / truth.length, precision = tp / pred.size;
    assert.ok(recall >= 0.95 && precision >= 0.95, "recall " + recall + " precision " + precision + "\npredicted: " + Array.from(pred).join(" | "));
    // No under-generalized template (a literal slug / username in a template).
    for (const o of observed) for (const v of site.SLUGS.concat([site.USERS.jake.username])) assert.ok(!o.template.includes(v), "literal value in template " + o.template);
    // Schema fields of the article endpoint.
    const art = observed.find((o) => o.method === "GET" && norm(o.template) === "/api/articles/{}");
    const { flattenShape } = require("../../src/protocols/shapes");
    const fields = new Set(flattenShape(art.responses["200"].shape).map((f) => f.path));
    const want = site.TRUTH.fields["GET /api/articles/{slug}"];
    const fr = want.filter((f) => fields.has(f)).length / want.length;
    assert.ok(fr >= 0.95, "field recall " + fr + ": " + Array.from(fields).join(", "));
    // Auth enforcement and pagination.
    const user = observed.find((o) => o.method === "GET" && o.template === "/api/user");
    const enf = user.auth.find((a) => a.scheme === "enforcement").enforcement;
    assert.strictEqual(enf.required, true); assert.strictEqual(enf.label, "CONFIRMED");
    assert.strictEqual(observed.find((o) => o.method === "GET" && o.template === "/api/articles").pagination.style, "offset-limit");
    // POST with a 422 error envelope.
    const post = observed.find((o) => o.method === "POST" && o.template === "/api/articles");
    assert.ok(post && post.responses["422"] && post.request, "POST with request schema and 422");
    // Code-only endpoint (never called) is INFERRED, never CONFIRMED.
    const feed = res.bundle.graph.nodes.find((n) => /\/api\/articles\/feed/.test(n.id));
    if (feed) assert.notStrictEqual(feed.label, "CONFIRMED");
    // OpenAPI export.
    const oa = JSON.parse(fs.readFileSync(path.join(res.scanDir, "openapi.json"), "utf-8"));
    assert.strictEqual(oa.openapi, "3.1.0");
    assert.ok(Object.keys(oa.paths).some((p) => /^\/api\/articles\/\{articleSlug\}$/.test(p)), Object.keys(oa.paths).join(", "));
    for (const [p, item] of Object.entries(oa.paths)) for (const [m, op] of Object.entries(item)) assert.ok(op.responses && Object.keys(op.responses).length, p + " " + m + " has responses");
    // Exports hub (M9): Postman, CycloneDX and the knowledge graph next to the OpenAPI file.
    const pm = JSON.parse(fs.readFileSync(path.join(res.scanDir, "postman.json"), "utf-8"));
    assert.ok(pm.item.length && /v2\.1\.0/.test(pm.info.schema));
    assert.strictEqual(JSON.parse(fs.readFileSync(path.join(res.scanDir, "bom.cdx.json"), "utf-8")).specVersion, "1.7");
    assert.ok(JSON.parse(fs.readFileSync(path.join(res.scanDir, "bkg.json"), "utf-8")).nodes.length);
    // Backend Atlas (M10): self-contained, with the decoded operations in its data block.
    const atlas = fs.readFileSync(path.join(res.scanDir, "atlas.html"), "utf-8");
    assert.match(atlas, /default-src 'none'|default-src &#39;none&#39;/);
    assert.match(atlas, /"template":"\/api\/articles\/\{article_slug\}"/);
    assert.match(res.report, /DECODED API CONTRACT/);
    // Validation mirror (M8 ext): the 422 envelope names title and body as server-validated.
    const vm = res.bundle.facts.validation;
    assert.ok(vm && ["title", "body"].every((f) => vm.mirror.some((m) => m.field === f && m.status === "server only")), JSON.stringify(vm));
    // M10: live "backend materializing" progress after each pass.
    const live = res.stdout.split("\n").filter((l) => /\[smoke\] live: Backend materializing/.test(l));
    assert.ok(live.length >= 2, "one live update per pass:\n" + live.join("\n"));
    assert.match(live[live.length - 1], /states?/);
    // Part 0 states the confirmed auth requirement with an evidence citation.
    assert.match(res.report, /0\. DECODED BACKEND/);
    assert.match(res.report, /\[CONFIRMED\] \d+ operations? requires? authentication[^\n]*\[E\d+/);
    // Nothing personal anywhere.
    const hits = sweep({ canaries: { email: site.USERS.jake.email, username: site.USERS.jake.username, bio: site.USERS.jake.bio, body: site.BODY_TEXT }, dirs: [path.join(res.userData, "reverse-scanner")], texts: { stdout: res.stdout } });
    assert.deepStrictEqual(hits.slice(0, 10), [], hits.slice(0, 10).map((h) => h.canary + " in " + h.where).join("\n"));
  } finally { await server.stop(); }
});
