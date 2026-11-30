"use strict";

/*
 * Reverse Scanner - main process entry.
 *
 * Electron tool for authorized, observe-only, evidence-based analysis of a
 * paywall's structure, behavior, endpoints, network activity and exposed
 * secrets. The implementation lives in src/ (see docs/IMPLEMENTATION_PLAN.md):
 *   src/app        lifecycle, windows, IPC, manual login
 *   src/engine     scan runner, capture passes, CDP, settle, source maps
 *   src/collectors pure reducers over redacted journal events
 *   src/analyzers  pure analyzers -> findings
 *   src/model      finding/evidence schemas, bundle pipeline
 *   src/report     renderers (txt, json, html, md, sarif, har)
 *   src/redact     redaction at ingest, URL masking, leak guard
 *   src/store      journals, scrubbed code store, scan directories
 *   src/workers    worker pool for raw-body work
 */

require("./src/app/lifecycle");
