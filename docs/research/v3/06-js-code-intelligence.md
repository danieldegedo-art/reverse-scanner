# v3 / 06 — Client code intelligence: decoding the backend from shipped JS (and WASM)

Status: IN PROGRESS (skeleton written first so progress survives interruption).

## 1. TL;DR

(pending)

## 2. What exists today

Early measurements (real production bundles from PyPI wheels: Airflow 3.4 UI, MLflow 3.18 UI,
Dagster webserver 1.13 Next.js UI, Arize Phoenix 22.1 UI, JupyterLab 4.6; ~85 MB JS):

- current pipeline throughput ~10 MB/s on a 2024-class core; extractors are ~85% of the time.
- MLflow: 198 distinct `ajax-api/...` endpoint literals in the bundle, current extractor finds 0
  (relative paths without a leading `/` are rejected by `endpointKind`, extractors.js:28-36).
- Dagster: 327 GraphQL definitions (151 queries, 34 mutations, 2 subscriptions, 140 fragments),
  current extractor finds 0 (regex runs on raw escaped literal text, `\n` is not whitespace; extractors.js:95).
- Phoenix: 410 Relay operations, current finds 101 (per-file cap CAP.graphql=100, extractors.js:16).
- Webpack chunk maps: 0 chunks recovered for MLflow and Dagster (ternary `.u=` form not matched, extractors.js:226).
- Snake_case API path segments >= 20 chars are redacted as tokens (mask.js:37-47), e.g. `/ui/dags/recent_task_instance_state_counts`.
- Deep profile: `Debugger.getScriptSource` results are statically analyzed but `static` is dropped (pass.js:776-779).

## 3. Capabilities to add (ranked by leverage)

(pending)

## 4. Moonshots

(pending)

## 5. Prior art

(pending)

## 6. Must NOT do

(pending)

## 7. Tests & fixtures

(pending)

## 8. User decisions

(pending)

## 9. Verification log

(pending)
