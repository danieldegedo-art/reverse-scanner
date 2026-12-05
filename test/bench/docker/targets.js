"use strict";

// Docker bench targets (test-only): local copies of public, intentionally
// vulnerable or demo applications, pinned by version AND digest. Each
// target names how to reach it, when it is ready, the operator script that
// stands in for the person recording, and where its ground truth comes from:
//   spec   the app's own OpenAPI document (fetched by the bench, not the
//          scanner) -> endpoint precision / recall gated on what the tap saw
//   tap    no spec: coverage of what the browser exercised (tap log) and
//          template precision
// crAPI is started from its official compose file at a pinned release
// (see .github/workflows/docker-bench.yml); it is skipped when not running.

module.exports = [
  { id: "petstore", image: "swaggerapi/petstore3:1.0.29@sha256:97e5aa178dd4d160af9e31a900a685a943cd715cab7ba6ca6377fe976e95d1cf", base: "http://127.0.0.1:8080", ready: "/api/v3/openapi.json", start: "/", driver: "swagger-ui.js", recordMs: 45000, spec: { url: "/api/v3/openapi.json", basePath: "/api/v3" } },
  { id: "vampi", image: "erev0s/vampi@sha256:0a5a224b6e14ae7da6a6ea265178ff71286ff903aec74adee98f660bb0e4ca12", base: "http://127.0.0.1:5000", ready: "/", start: "/ui/", driver: "swagger-ui.js", recordMs: 40000, spec: { url: "/openapi.json", basePath: "" } },
  { id: "juice-shop", image: "bkimminich/juice-shop:v20.4.0@sha256:9bbaecc41791f00b002bc65931cc5ff355fbdb941fa72b06558c18dace43197b", base: "http://127.0.0.1:3000", ready: "/rest/admin/application-version", start: "/", driver: "juice-shop.js", recordMs: 40000 },
  { id: "dvga", image: "dolevf/dvga:2.2.0@sha256:040aa33c199d99f3380c9ff9a1ee5d725e9abca7b189c63a35a2a73bda79c957", base: "http://127.0.0.1:5013", ready: "/", start: "/", driver: "dvga.js", recordMs: 30000, graphql: true },
  { id: "crapi", base: "http://127.0.0.1:8888", ready: "/", start: "/login", driver: null, recordMs: 25000, optional: true },
];
