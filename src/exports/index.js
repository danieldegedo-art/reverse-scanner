"use strict";

// Exports hub (v3 M9): every value-free export of a decode, by file name.
// OpenAPI 3.1 and .d.ts are written by the runner (src/api/openapi.js);
// this hub adds Postman 2.1, AsyncAPI 3.0, CycloneDX 1.7 (SBOM + SaaS BOM),
// the knowledge graph and a disclosure draft (never sent by the tool).
// The partial GraphQL SDL and .proto come from the protocol decoders (M4); the ERD /
// DBML files are written by the runner from the data-model facts (M6).

const { provenance } = require("./common");

const EXPORTERS = [
  { file: "postman.json", when: (b) => !!(b.facts && b.facts.api && b.facts.api.operations && b.facts.api.operations.some((o) => !o.outOfScope)), build: (b) => require("./postman").buildPostman(b) },
  // AsyncAPI: the protocol decoders' document (message types per framing,
  // M4) when they recognised the real-time traffic, else the generic one.
  { file: "asyncapi.json", when: (b) => (b.passes || []).some((p) => (p.evidence.channels || []).length), build: (b) => {
    const rt = b.facts && b.facts.protocols && b.facts.protocols.realtime;
    if (rt && rt.asyncapi) { const doc = JSON.parse(JSON.stringify(rt.asyncapi)); doc.info = Object.assign({}, doc.info, { "x-rs-provenance": provenance(b) }); return doc; }
    return require("./asyncapi").buildAsyncApi(b);
  } },
  { file: "schema.partial.graphql", when: (b) => !!(b.facts && b.facts.protocols && b.facts.protocols.graphql && b.facts.protocols.graphql.sdl), build: (b) => b.facts.protocols.graphql.sdl },
  { file: "schema.partial.proto", when: (b) => !!(b.facts && b.facts.protocols && b.facts.protocols.protobuf && b.facts.protocols.protobuf.proto), build: (b) => b.facts.protocols.protobuf.proto },
  { file: "bom.cdx.json", when: () => true, build: (b) => require("./cyclonedx").buildCycloneDx(b) },
  { file: "bkg.json", when: (b) => !!b.graph, build: (b) => Object.assign({ "x-rs-provenance": provenance(b) }, b.graph) },
  { file: "disclosure-draft.md", when: (b) => require("./disclosure").reportable(b).length > 0, build: (b) => require("./disclosure").buildDisclosure(b) },
];

// -> { files: { name: object|string }, errors: [{ file, error }] }
function buildExports(bundle) {
  const files = {}, errors = [];
  for (const e of EXPORTERS) {
    try { if (e.when(bundle)) files[e.file] = e.build(bundle); }
    catch (err) { errors.push({ file: e.file, error: String(err && err.message || err).slice(0, 200) }); }
  }
  return { files, errors };
}

module.exports = { buildExports, EXPORTERS };
