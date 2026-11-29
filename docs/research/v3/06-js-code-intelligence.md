# v3 / 06 — Client code intelligence: decoding the backend from shipped JS (and WASM)

Angle: what the JavaScript/WASM a site ships reveals about its backend, measured on real
production bundles, and a parser-based pipeline that plugs into `src/analyzers/js/*` and the body worker.
All numbers below come from scratch experiments in
`/tmp/claude-0/-home-user-reverse-scanner/9b4dcae2-4ae2-5b39-b478-53c156484782/scratchpad/jsintel/`
(scripts in `scripts/`, outputs in `out/`). Live websites were blocked by this session's egress proxy,
so the corpus is real production front-end builds shipped inside public PyPI wheels (ground truth available):

| App (wheel version) | Bundler | Files / MB | Ground truth |
|---|---|---|---|
| Airflow UI (apache-airflow-core 3.4.0) | Vite/rolldown | 230 / 15.9 | OpenAPI yaml in the wheel: 168 ops, 128 paths |
| MLflow UI (mlflow 3.18.0) | CRA, webpack 5 | 246 / 21.8 | 198 distinct `ajax-api/...` literals (grep) |
| Dagster UI (dagster-webserver 1.13.31) | Next.js pages, webpack 5, **64 source maps** | 52 / 5.6 | 327 `gql` docs (grep) |
| Phoenix UI (arize-phoenix 22.1.0) | rolldown, Relay | 12 / 28.5 | 410 Relay operations (grep) |
| JupyterLab 4.6.6 | webpack 5 module federation | 264 / 12.8 | 16 REST roots (grep), Jupyter Server REST API |

## 1. TL;DR

1. **Fix four silent misses first (S, ~120 lines):** unescape literals before GraphQL matching (Dagster 0 -> 392 docs), accept relative API paths (MLflow 0 -> 173 of 198 endpoints), lift per-file caps (Phoenix 101 -> 410 Relay ops), and stop dropping `static` from deep-profile script sources.
2. **Vendor acorn 8.19.0 + acorn-walk 8.3.5 (MIT, 263 KB raw / ~66 KB gz, zero deps)** as the one code dependency. It parsed 804/804 real bundles (84.6 MB) at 8.5 MB/s with the lowest heap of the full parsers. Do not vendor meriyah (1.7x heap), Babel (2x size), esprima (318/804 failures) or SWC/OXC WASM (MBs).
3. **API-client decoder over the AST:** object-literal request descriptors (`{method,url,path,query,body,errors}`), `fetch`/axios/ky/ofetch calls, constant propagation, `URLExt.join`/template/`+` folding, inlining of single-return helpers, and **wrapper-method inference through webpack export maps**. Measured on Airflow: 165/168 method+path, 165/165 exact operationIds, 95/95 query-parameter lists, 1 false positive.
4. **GraphQL schema mirror:** string, Relay (`operationKind/name/text`, `concreteType`) and DocumentNode forms. Phoenix exposes 248 backend GraphQL type names and every operation's variable types. That rebuilds a partial SDL with no introspection query.
5. **Bundler runtime decoding by a bounded symbolic evaluator** (ternary chains, `+`, object lookups; no `eval`): MLflow chunk URLs 0 -> 236. The same evaluator yields the webpack module graph and module-id -> source-path mapping when maps exist.
6. **Body capture caps destroy the highest-value code.** 6/804 files are larger than 3 MB, including the main app bundles. 208 of Phoenix's 409 operations sit beyond the 3 MB `maxBodyBytes` cut. Parse-on-capture needs a separate JS cap of 12 MB per script and a "vendor triage" stage.
7. **Schema mirrors** (zod/yup/valibot/typebox builder chains, TS enums, error maps, RTK Query `createApi` endpoints, tRPC paths) via one abstract interpreter over call chains. Output is JSON-Schema-like shapes, never values.
8. **WASM is cheap and revealing:** an 89 ms section walk of Airflow's 3.5 MB module gave the toolchain (wasm-bindgen 0.2.125, rustc 1.99.1), its 20 exports (`parse_sql`, `format_sql`, ...) and a crate SBOM with versions taken from panic paths. Today WASM bodies are skipped as "not text".

## 2. What exists today

**Pipeline.** `src/workers/tasks.js:54-64` `analyzeJs()` runs one `tokenize()` (tokenizer.js:17-160) and then `extract()` (extractors.js:68-213), `retire.detect()` and the secret scanner over the same tokens. Results go to `facts.static` (static.js:37-127). Source maps run `inventory()` plus `extract()` over at most 5 MB of first-party `sourcesContent` (tasks.js:85-92). The body worker pool has size 1 and a 30 s timeout (context.js:47).

**Measured depth (repo code run unmodified on the corpus, `scripts/current.js`):**

| Set | Throughput | Endpoints (with method) | What it missed |
|---|---|---|---|
| Airflow | 9.7 MB/s | 515 (165) | path recall 0.945, method+path 0.958 (good: codegen literals sit right next to each other); **0 operationIds, 0 params, 0 error codes**; ~350 of the 515 are chunk file names / XML namespaces (noise); framework misdetected as "Remix/React Router" |
| MLflow | 12.2 MB/s | 393 (1) | **0 of 198 `ajax-api/2.0/...` endpoints** (relative path without a leading `/` is rejected, extractors.js:32); method comes *after* the URL (`ff(we("ajax-api/.."),{method:"POST",body:{experiment_ids..}})`), but `methodFrom` only looks 41 chars back (extractors.js:37-44, 83); chunk map 0 (ternary `n.u=e=>7340===e?"static/js/7340.27a16a3f.chunk.js":...` not matched, extractors.js:226) |
| Dagster | 9.4 MB/s | 298 (0) | **0 of 327 GraphQL documents**. They are `_taggedTemplateLiteral(["\n  query X {..."])` strings, and the regex `^\s*(query|...)` runs on *raw* literal text, where `\n` is two characters (extractors.js:95; `unescapeJs` exists in tokenizer.js:163 but is unused here); 0 chunks |
| Phoenix | 11.6 MB/s | 195 (5) | 101 of 410 Relay ops (cap `CAP.graphql=100` per file, extractors.js:16); 248 `concreteType` names ignored |
| JupyterLab | 9.8 MB/s | 107 (0) | 2 of 16 API roots: constants `t.SESSION_SERVICE_URL="api/sessions"` + `URLExt.join(...)` + `makeRequest(o,{method:"DELETE"},t)` need dataflow |

Tokenizer alone runs at 93.5 MB/s. ~85% of the time goes to the extractor regex passes over the whole text: every one of the ~14 families re-scans `text` (extractors.js:103-200).

**Bugs / shallowness found (file:line):**
- B1 GraphQL on escaped text (extractors.js:95): Dagster 0/327.
- B2 `endpointKind` (extractors.js:28-36) rejects `api/x/y` relative paths: MLflow 0/198, JupyterLab 14/16 missed.
- B3 Per-file caps (extractors.js:16) truncate silently. `graphql.ops` has no `dropped` counter, so the report cannot disclose the cut. This violates "every cap disclosed".
- B4 Deep profile `scriptInventory:"source"`: `Debugger.getScriptSource` text is fully analyzed in the worker, but only `{sha256,size,stored}` is emitted (pass.js:773-780). eval/inline/`sourceURL` code (often the config/bootstrap) never reaches `facts.static`.
- B5 `maxBodyBytes` 3 MB (context.js:22; 1 MB in quick, profiles.js:18) truncates main bundles: Airflow `index` 6.2 MB, MLflow `main` 4.3 MB, Phoenix `index` 5.1 MB, where **208/409 Relay ops are past 3 MB**. A truncated JS body is still analyzed as if it were whole, and the cut is not reported per extractor.
- B6 Redaction of code-derived paths: `looksTokenSegment` (src/redact/mask.js:37-47) redacts snake_case segments of 20 or more characters. Example: `/ui/dags/recent_task_instance_state_counts` becomes `/ui/dags/[REDACTED:len=33]` (4 Airflow API paths lost). Braces are URL-encoded (`%7Bdag_id%7D`), so the `observed` join in static.js:55 can never match templated paths against traffic.
- B7 Chunk-map regex (extractors.js:226) covers only the `"p"+{id:"h"}[e]+".js"` form. It misses webpack 5 ternary chains, `""+e+".hash.js"`, named+hash maps (`({..names}[e]||e)+"."+{..}[e]`) and rolldown/Vite `__vite__mapDeps`.
- B8 WASM: `TEXT_MIME` (pass.js:45, 270) skips `application/wasm`; only a count `wasm=` from `scriptParsed.scriptLanguage` exists (extras.js:159).
- B9 No service-worker script analysis. SW registrations/versions are recorded (extras.js:132), but Workbox precache manifests are not decoded.
- B10 `obfuscatorDetected` is `_0x` count >= 50 (secrets/decode.js:103). Detection only: no string-array recovery, no control-flow-flattening signal, no packer handling.
- B11 retire.js `filecontent` regexes run over the full text, 2.5 s budget per file (retire.js:110). There is no bundled-library fingerprinting for code without banners; most webpack/rolldown vendor chunks have no banner.

## 3. Capabilities to add (ranked by leverage)

Leverage = backend facts recovered per CPU second on the 2015 dual-core budget. A2-A5 share one AST
pass, so their marginal cost is small once A1 is paid for.

### A0. Quick fixes in the current tokenizer path (S, ~120 lines) — do first, no new dependency
- B1: run GraphQL matching on `l.esc ? unescapeJs(l.v) : l.v`. Also add the `["\n  query ...` taggedTemplateLiteral helper form. Recall 0 -> ~100% on Dagster (prototype found 392 definitions).
- B2: add kind `"relpath"`: `^[a-z][\w-]*(\/[\w{}\-.:%]+){1,12}\/?$`, no extension, at least one segment in an API lexicon (`api|ajax-api|v\d+|graphql|rest|rpc|trpc|lab/api`) **or** in call/url context (`url:`, `relativeUrl:`, first argument of a call). Then look **forward** 200 chars for `method:` inside the same `{}` (brace-balanced via token offsets).
- B3: lift the per-file caps to aggregate caps with `dropped` counts that the report prints.
- B4: emit `res.static` for script sources (`rs.static` with the `scriptId`), so static.js `collect()` picks it up.
- B6: for code literals, keep words-only snake/kebab segments (`^[a-z]+([_-][a-z0-9]+){1,8}$`, each part at most 16 chars, no digit run of 4 or more) and emit `{name}` braces unencoded.
- Single-pass prefilter: one combined sticky alternation (`fetch\(|axios|\.(get|post)\(|method:|query |mutation |operationKind|createApi|z\.object|\.from\(|collection\(`). Then run extractor families only in windows around hits instead of re-scanning the whole text 14 times. Expected extractor speedup: 3-5x (unverified; tokenizer-only throughput is 93.5 MB/s against 10 MB/s for the full pass today).

### A1. Vendored parser + "AST islands" stage in the worker (M, ~450 lines + vendor)
**Decision:** acorn 8.19.0 + acorn-walk 8.3.5 (MIT; acorn.js 246,643 B, 58 KB gz; walk.js 16.7 KB; no runtime deps).

Benchmark: Node 22.23, Xeon 2.1 GHz, the 804-file corpus (84.6 MB), one process per parser, `scripts/bench.js`:

| Parser | Throughput | Parse failures | Peak heap | Notes |
|---|---|---|---|---|
| repo tokenizer | 93.5 MB/s | 0 | 115 MB | literals and comments only |
| es-module-lexer 3.0.5 (MIT) | 205.6 MB/s | 0 | 45 MB | import/export specifiers only (asm.js/WASM); 45 KB |
| acorn tokenizer | 25.6 MB/s | 0 | 146 MB | |
| **acorn 8.19.0 full AST** | **8.5 MB/s** | **0** | **536 MB** | 6.2 MB file: 1.05 s, 191 MB heap (~31x source) |
| meriyah 7.4.3 (ISC), `ranges` | 10.4 MB/s | 0 | 923 MB | 6.2 MB file: 359 MB heap; 313 KB |
| @babel/parser 7.28.5 (MIT) | 7.5 MB/s | 0 | 686 MB | 512 KB / 100 KB gz; v8 is ESM-only |
| esprima 4.0.1 (BSD-2) | 41.7 MB/s | **318** | 140 MB | no ES2018+ support; rejected |

On a 2015 MacBook Air (i5-5250U), assume ~3x slower per core (unverified). That puts acorn at about 3 MB/s, or ~13 s for 40 MB of JS on one worker. Meriyah is ~20% faster but uses 1.7-1.9x the heap: on an 8 GB machine, heap risk outweighs speed. Acorn also has `parseExpressionAt(src, offset)`, which the island strategy relies on. SWC/OXC as WASM are several MB per engine and need WASM threads or napi; not worth it (unverified for OXC's WASI build size; `oxc-parser` npm 0.160.0 unpacked is 3.2 MB without the binary).

**Staging (per script, inside the body worker):**
1. **Triage (tokenizer, already paid):** compute a *hot score*: hits of the prefilter lexicon per KB, plus first-party host, plus not a vendor file. A vendor file is one with a fingerprint DB hit (A6), a name hint (`vendor-`, `framework-`, `chunk-vendors`, `shiki`, `monaco`, `mermaid`), or a string-mass ratio over 0.6. Example: Phoenix's 17.1 MB `vendor-shiki` is grammars, with no API surface.
2. **Whole-file parse** if hot and at most 12 MB. Use acorn `ecmaVersion:"latest"`, module then script fallback, `locations:false`. This runs in a dedicated *parse worker* with `resourceLimits:{maxOldGenerationSizeMb:768}`; an OOM kills only that worker (the pool restarts it, pool.js:69-74).
3. **Island parse otherwise** (over 12 MB, or not hot but with hits): from each anchor hit, go back to the enclosing module boundary. The tokenizer already tracks brace depth: a webpack `12345(e,t,n){` / `function(e,t,n){` property, or a rolldown top-level statement. Then `parseExpressionAt` that span (max 256 KB per island, 2,000 islands per file).
4. Caps: 25 s AST budget per scan (profile-dependent); at most 200 ms per MB per file, otherwise record `astPartial`. Every skip is recorded with a reason, so the report says "API extraction: 37/41 first-party scripts parsed fully, 4 by islands, 2 vendor-skipped".
5. Capture: add a **separate JS cap** `maxScriptBodyBytes: 12 MB` (bundles only, first-party plus `script` resource type). Stream to the worker as a transferable ArrayBuffer, never held twice. Fixes B5.

### A2. API-client decoder (L, ~700 lines) — the core "backend decoder" artifact
Decodes the endpoint list with **method, path template, path/query parameter names, body shape, response error codes, client operation name, and the wrapper/library used**. It works without any traffic, and when traffic exists it explains it.

Algorithm (prototype `scripts/astx.js`, ~250 lines):
- **Symbolic string evaluator `val(node, depth<=6)`**: Literal; TemplateLiteral (cooked quasis, `${e.dagId}` becomes `{dagId}` from the member/identifier hint); `+`; Identifier resolved to its nearest preceding binding in the enclosing function scopes; module-level constants (`x="lit"`, `t.KEY="lit"`); member access on a const object literal (`l.POST`, where `l={GET:"GET",POST:"POST"}`); `X.join(a,b,c)` (URLExt/path); inlining of single-`return` helper functions with argument substitution (depth 1). Unknown parts become `{p}`. A leading unknown becomes `{base}`.
- **Descriptor objects**: any ObjectExpression with a URL key (`url|relativeUrl|endpoint|uri|path|apiPath|route`) whose value folds to an API-ish path. Record `method|type`, keys of `path`, `query|params`, `body|data` (keys if literal, else `expr`), keys of `errors` (status codes), `mediaType`, and the operation name from the nearest MethodDefinition/Property/assignment target. This alone covers openapi-typescript-codegen / hey-api (`request(OpenAPI,{method,url,path,query,errors})`), orval/axios configs, RTK Query `query:()=>({url,method,body})` and `$fetch(url,{method})`.
- **Calls**: `fetch(u,init)`, `.get/.post/.put/.patch/.delete(u)`, `axios(cfg)`, `ky/ofetch/$fetch/makeRequest/request/ajax`, and any `(0,x.Y)(u, init)`; `init` may be an identifier resolved to an object.
- **Wrapper-method inference (bounded interprocedural):** webpack 5 export maps `X.d(exports,{B2:()=>S})`. Resolve `S` inside the same module function and collect the `method:` values in its body (literal or `ENUM.POST` member name). If exactly one method is found, every `(0,i.B2)({relativeUrl:...})` call site inherits it. Results: MLflow ajax-api endpoints with a method went 43 -> 92 of 181; total cost of the stage +2 s on 21.8 MB after memoizing per-module function tables. Extensions: rolldown/esm exports (`export{S as B2}`) and cross-chunk resolution via the module graph (A4).
- **Traffic join:** compile each template to a segment matcher (`{x}` = `[^/]+`). Match observed requests (method + path) to label endpoints `observed: true` and to infer wrapper methods statistically. If at least 2 call sites of wrapper W match observed requests that all have method M, every other W site gets M as INFERRED.

**Measured (prototype vs ground truth):**
- Airflow: **165/168 method+path (98.2%), 165/165 exact operationIds** (client method `getDagRun` = camelCase of `get_dag_run`), **95/95 operations with exactly the right query-parameter names**, 112 correct path-parameter counts, 1 false positive (`codelens/cache2`, a Monaco string).
- MLflow: 173/198 ajax-api URLs (87%; 0 today), operation names for 131.
- JupyterLab: 27 endpoints including `POST/DELETE api/kernels/{p}`, `POST .../restart|interrupt`, `POST api/sessions`, `POST/DELETE api/terminals/{p}`, `POST api/shutdown` (2 roots, no methods today).
- Prototype throughput incl. parse: 2.3-5.6 MB/s on this box, unoptimized. Two full walks plus an ancestor walk; a single fused walk should approach parse speed.

**Confidence:** CONFIRMED when the endpoint also appears in observed traffic (method + template match), or when a literal method sits in the same descriptor. INFERRED when the method comes from wrapper inference or a default (`fetch` without init = GET). UNKNOWN when the method cannot be resolved. Path templates found only in code are labelled "declared in client code, not observed". Third-party hosts are kept separate (static.js already computes `thirdParty`).
**Output:** `facts.static.api[]` = `{method, template, host|base, params:{path[],query[]}, body:{kind, keys[]}, errors[], op, via, sources[], observed, confidence}`. Also an `api.openapi.json` report artifact (OpenAPI 3.1 skeleton: paths, operationIds, parameters, `x-rs-evidence`, no examples). This is the artifact that makes the result "magic": a reconstructed OpenAPI document from a page load.
**Risks:** false positives from docs/help URLs (mitigate: require call or descriptor context plus a first-party or base host; list docs links separately); scope confusion in minified code (nearest-preceding-binding is heuristic, so every resolved value records `via:"const-prop"`).
**Privacy:** templates and parameter *names* only. Literal values inside bodies (filters, IDs) are never kept: keys only. Body template literals keep `{p}` placeholders.

### A3. GraphQL schema mirror (M, ~300 lines)
- Sources: (a) any cooked string or template quasi matching `^\s*(query|mutation|subscription|fragment)\s+\w+`; (b) Relay `params:{operationKind,name,text,id|cacheID}` objects, plus `concreteType`, `storageKey`, argument names from ReaderFragment/NormalizationAST; (c) graphql-codegen / babel-plugin-graphql-tag DocumentNode objects `{kind:"OperationDefinition",operation,name:{value}}`; (d) persisted-query manifests (`sha256Hash` + `operationName`, Apollo APQ) and Relay `id` documents.
- Parse each document with a ~200-line GraphQL tokenizer/parser (selection sets, variables with types, fragments, directives). Build a **partial SDL**: types from fragment `on T`, `__typename` and `concreteType`; fields per type from the selection sets; argument names and types from variable definitions (`$selector: PipelineSelector!` means an input type `PipelineSelector` exists); root fields per operation; mutations as a write-surface list.
- Measured: Phoenix 410 operations (255 queries, 153 mutations, 2 subscriptions, 157 fragments), **248 distinct backend type names**; Dagster 392 definitions (155 queries, 34 mutations, 3 subscriptions, 200 fragments). Today: 101 and 0.
- Confidence: a type or field is CONFIRMED-in-client when it is selected in a document that the page also *sent* (match by operationName or persisted hash in captured traffic, which the network capture already sees). Otherwise INFERRED ("client knows this field"). Fields present in responses but in no document are CONTRADICTED-or-UNKNOWN material for the response-shape angle.
- Privacy: document text is code, not user data. Store the normalized documents with literal arguments replaced by `$lit`.

### A4. Bundle structure recovery and module graph (L, ~600 lines)
- **Runtime decoder (bounded symbolic evaluator, `evalChunkFn` in the prototype):** find `X.u=`, `X.miniCssF=`, `X.p=`, `__vite__mapDeps([...])`, `__vitePreload`, Turbopack `TURBOPACK` push arrays, SystemJS `System.register`, and the Parcel `parcelRequire` registry. Evaluate the `.u` function for every chunk id collected from `X.e(<num>)` (and `Promise.all([X.e(1),X.e(2)])`) with a 20k-step budget; only Literal, Identifier(param), `?:`, `===`, `+`, `||`, and member access on an object literal are allowed. Anything else stops evaluation (never `eval`). Measured: MLflow 241 chunk ids -> **236 URLs** (today 0); Dagster 57 ids across 6 runtimes. The output feeds the existing opt-in `lazychunks.js` (unchanged policy) with exact URLs.
- **Module map:** webpack 4/5 module objects/arrays (`{12345:(e,t,n)=>{...}}`, `12345(e,t,n){}` shorthand as in JupyterLab), the `n(12345)` require edges, `n.d(t,{name:()=>x})` export names, and `n.r` ESM markers. rolldown/esbuild: top-level `var init_x=__esm(...)`, `__export(x,{...})`. Output: graph of module id -> {exports, requires, chunk, bytes, hotScore}.
- **Module naming:** (1) source map `sources[]` via the `ignoreList` and mappings of the module's start offset (exact, CONFIRMED); (2) string hints inside the module (`"use client"`, displayName, error-message prefixes like `[MobX]`, `[vite]`); (3) package fingerprint (A6).
- Next.js: decode `_buildManifest.js` through the same evaluator (Dagster's is `function(e,r,t){return{...}}(0,1e-4,NaN)`: call-with-literals inlining), `__routerFilterStatic/Dynamic`, `_ssgManifest`, app-router `self.__next_f.push` flight data (route tree and **server action ids** `$$id`/`createServerReference("hex40", ...)`, which name server-side functions).

### A5. Schema mirrors in client code (L, ~650 lines, one abstract interpreter)
- **Builder-chain interpreter:** fold call chains `z.object({...}).strict()`, `z.string().email().min(3)`, `yup.object().shape({...})`, `v.object({...})` (valibot), `Type.Object({...})` (typebox), `Joi.object().keys({...})`. The receiver root is recognised by identifier hint or by its chain vocabulary: `.object/.string/.number/.array/.enum/.optional/.nullable/.min/.max/.email/.uuid/.regex`. A vocabulary score of 3 or more distinct methods replaces the minified name. Map to JSON Schema: type, required, enum, minLength/maximum, format. Regex literals are kept as `pattern` only if they are at most 200 chars and contain no literal user data (they are code).
- **Link schemas to endpoints:** a schema identifier passed as the `body`/`data` of an A2 descriptor, or `.parse(` applied to `await res.json()` inside the same function, attaches `requestSchema`/`responseSchema` (INFERRED, `via:"same-function dataflow"`).
- TS enums: the `(function(e){e[e.A=0]="A",...})(X||(X={}))` and string-enum `e.PENDING="PENDING"` forms (MLflow job states appear exactly like this). Redux action-type constants; RTK Query `createApi({endpoints:b=>({getX:b.query({query:a=>`x/${a}`}),...})})` (an endpoint list with query vs mutation = read vs write); tRPC `[procedurePath]` strings in `createTRPCProxyClient` calls and `httpBatchLink({url})`; Socket.IO `emit("event")` / `on("event")`; Supabase `.from("table").select("a,b")` (table and column names); Firebase `collection(db,"x")`/`doc(...,"x",id)`.
- Error-code maps (`{401:"Unauthorized",...}` objects of 3 or more status keys), permission/role constants, plan/price tables (objects with `price|amount|currency|interval|tier|limit` keys: shape and keys only, numbers summarized as type plus a count).
- Output: `facts.static.schemas[]` (JSON Schema per named schema plus provenance), `enums[]`, `dataModel` hints feeding the entity-relation angle.

### A6. Library fingerprinting without banners (M, ~350 lines + data file)
- Normalized AST shape hashing: for each top-level function or module, serialize node types plus *non-identifier* literals (strings, numbers, property names), with identifiers alpha-renamed. Take a 64-bit hash of shingles of 5 consecutive statement shapes (winnowing, window 4). Library ID = Jaccard overlap at or above 0.6 against a vendored **fingerprint DB built offline from npm tarballs** of the top ~300 front-end packages × major versions (data, not code; built by a repo script from `registry.npmjs.org`, checksummed, dated). Version resolution: string constants (`VERSION="x.y.z"`, `"18.3.1"` beside `react`), then the best-matching version shard.
- Feeds: retire.js vulns for bannerless copies, vendor triage for A1 (skip fingerprinted vendor modules), and the tech-stack angle (axios, apollo-client, relay-runtime, @tanstack/query, zod, socket.io-client, firebase, supabase-js versions). Confidence INFERRED with the similarity score; CONFIRMED with a banner, version string or sha1 hit.

### A7. Source maps beyond inventory (S-M, ~250 lines)
- Run A2-A5 over first-party `sourcesContent`. Acorn cannot parse TypeScript or JSX, so `.ts/.tsx/.jsx/.vue/.svelte` sources go through the tokenizer path plus the A0 fixes, and the AST runs only on `.js/.mjs` (a TS type-stripper is not worth it: the compiled bundle carries the same calls). Dagster ships 64 maps with `sourcesContent`: the original `*.graphql.ts`, generated `types/*.ts` (graphql-codegen output = the **typed schema of every operation**), and the API client sources.
- Reconstruct the original file tree (top dirs already done), `process.env.X`/`import.meta.env.X` usage per file, comments with TODO/security tags (already), and map module id -> original path for A4.
- TS interfaces in `sourcesContent` become direct schema mirrors (`interface DagRun { dag_id: string; state: DagRunState }`): a ~200-line TS-type-literal parser gives exact request/response types (INFERRED; CONFIRMED when a response shape matches).

### A8. WASM decoder (S, ~200 lines)
- Capture `application/wasm` bodies (binary-safe, max 20 MB, hash plus derived metadata only; never stored). Walk sections: type, import, export, custom (`name`, `producers`, `target_features`, `sourceMappingURL`, `external_debug_info`), data. Measured on Airflow's 3.5 MB module: 89 ms; **wasm-bindgen 0.2.125 / rustc 1.99.1 / walrus 0.26.4**; 36 imports (`__wbg_*`), 20 exports (`parse_sql`, `format_sql`, `get_supported_dialects`, ...); 2,955 printable data strings. Panic paths give a **crate SBOM with versions** (`.cargo/registry/src/.../serde-wasm-bindgen-0.6.5`, `js-sys-0.3.102`, ...), plus the CI user/home (`/runner/`, masked like devPaths).
- Toolchain rules: `__wbindgen_`/`__wbg_` = wasm-bindgen; `go.`/`gojs.runtime.` imports or `go:buildid` = Go; `env.emscripten_*`/`__syscall_*` with an `asm.js` loader = Emscripten; `wasi_snapshot_preview1` = WASI (TinyGo adds `runtime.` names); `dotnet.native.wasm` / `blazor.boot.json` / `_framework/` = .NET (the boot JSON lists assemblies: an SBOM of .NET packages).
- Data-segment strings run through the same endpoint/host extractors (Go binaries embed URL literals in plain text).

### A9. Service workers and Workbox (S, ~150 lines)
- SW scripts are already reachable as worker targets (CDP auto-attach) and their bodies pass through the body pipeline. Add: `precacheAndRoute([{url,revision},...])` / `self.__WB_MANIFEST` arrays (every precached route and asset), `registerRoute(new RegExp(...)|({url})=>url.pathname.startsWith("/api/"), new NetworkFirst({cacheName}))` (API route prefixes plus cache strategy = staleness tolerance), `BackgroundSyncPlugin("queue")` (which writes are queued offline), push handlers (`self.addEventListener("push")` plus `showNotification`), and `navigationPreload`. Angular `ngsw.json` (already listed as a manifest) gets `dataGroups[].urls` (API patterns with freshness/performance strategy). Format from Workbox docs (unverified in this session). Output: `facts.static.sw = {precache:{count, routes[]}, runtimeRoutes[], strategies, sync[], push}`.

### A10. Deobfuscation (scope decision; S-M, ~250 lines)
- In scope, static and bounded: (1) obfuscator.io string arrays: find the array function (`function _0x...(){const a=[...strings];return ...}`), the rotation IIFE (`while(!![]){try{const x=-parseInt(...)...;if(x===N)break;else a.push(a.shift())}...}`) and the decoder (base64/RC4 variants). Recover the rotation count by **solving offline**: try k = 0..n-1 rotations and evaluate the `parseInt` checksum expression with our literal-only evaluator, then decode with a reimplemented base64/RC4 (no page code runs). Replace `_0xabc(0x1f)` calls in the token stream for the extractors only. (2) Packers `eval(function(p,a,c,k,e,d){...}('...',62,1234,'a|b|c'.split('|'),0,{}))`: the dictionary substitution is a known algorithm; reimplement it. (3) Control-flow flattening: detect only (`while(!![]){switch(order[i++])}` with a `"3|1|0|2".split("|")` order string); report it, no reconstruction.
- Out of scope: running any decoder function from the page, VM-based obfuscators (Jscrambler, PerimeterX/Akamai sensor code). Detecting them is fine, decoding them would amount to anti-bot circumvention research.

### Pipeline design (plugs into the existing analyzers)
```
capture (pass.js)            body worker #1 (tasks.js, existing)        parse worker #2 (new, js/ast/*)
-----------------            -----------------------------------        -------------------------------
script/xhr/wasm body  --->   hash, secrets, scrub, store (unchanged)
 JS cap 12 MB (new)          tokenize -> A0 extractors (fixed)
 wasm cap 20 MB (new)        triage: hotScore, vendor? (A6 hash index)
                             if hot: transfer text ------------------>  acorn parse (<=12 MB) or islands
                                                                         one fused walk: A2 api, A3 gql,
                                                                         A4 runtime/module map, A5 schemas,
                                                                         A9 SW, A10 string arrays
                             wasm: A8 section walk (no store)    <----  facts only (no source text)
scan level (runner.js)       join: module graph across chunks, wrapper methods across chunks,
                             source-map module names (A7), traffic join -> confidence
analyzer (static.js -> new api-surface.js, pure)  -> facts.static.api/gql/schemas/bundle/wasm/sw
report: OpenAPI skeleton, partial SDL, module graph summary, coverage table with every cap
```
- **Workers:** keep pool size 1 for raw bodies and add a second, lazily started parse worker (2 cores: main/CDP thread plus 2 workers is the maximum). Parse jobs are queued behind captures and run while the pass settles. Per-job timeout of 20 s; the worker is replaced on timeout or OOM (pool.js:57 already does this).
- **Order by yield/sec:** (1) A0 everywhere; (2) A8/A9 (tiny inputs, high yield); (3) A2+A3+A4 on the top-k hot first-party scripts (k by budget); (4) A5; (5) A6 hashing on vendor-suspect files only; (6) A7 over `sourcesContent` with the remaining budget.
- **Budgets (default/deep):** AST 25 s / 90 s per scan; 12 MB per file; islands 256 KB, 2,000 per file; evaluator 20k steps per expression, depth 6; helper inlining depth 1 (2 in deep); wrapper inference across at most 2 module hops. All disclosed in the report's "Limits in effect" (txt.js:167 pattern).
- **Determinism:** sort outputs and fingerprint endpoints by `method + template`, so diff.json can show "API added/removed since baseline" (a strong change-over-time signal).

## 4. Moonshots

1. **"OpenAPI from a page load" with typed bodies.** Combine A2 descriptors + A5 schemas + response-shape observations from other angles into one OpenAPI 3.1 document, each element carrying `x-rs-confidence` and `x-rs-evidence`. Feasibility: HIGH for codegen clients (Airflow already gives 98% method+path, 100% operationIds, 100% query-parameter names); MEDIUM for hand-written fetch wrappers (MLflow 87% paths, ~50% methods). MVP: A2 output serialized to OpenAPI paths/parameters, no schemas.
2. **Cross-chunk whole-program dataflow without executing anything.** Treat the webpack module graph as a program and run a bounded, flow-insensitive points-to analysis (Andersen-style over `n(id)` imports and `n.d` exports, with string domains limited to concatenation and templates). That resolves `baseURL` configured in one chunk (`axios.create({baseURL: env.API})`) and used in another. Feasibility: MEDIUM-LOW on a 2015 laptop if you go whole-program; MVP: exports-only summaries (each exported function -> its method/URL shape), composed at the call site. That is the wrapper inference already prototyped, generalized.
3. **Client/server version skew detector.** Compare operation sets across chunks with different content hashes (stale lazy chunks still on the CDN), and the GraphQL fields selected vs fields that responses contain. A field that responses contain but no document selects means the server is ahead of the client; operations whose documents are present but never sent mark dead code. Feasibility: MEDIUM, needs A3 plus the response-shape capture. MVP: list operations by "sent in traffic / present only in code".
4. **Fingerprint-DB-backed "Wappalyzer for npm" with versions from AST shapes.** Offline-built winnowed shape hashes for about 300 packages × versions. Turns every bannerless vendor chunk into an SBOM entry with a version, feeding retire.js and an OSV data snapshot. Feasibility: HIGH technically; the cost is the build pipeline and a data file of ~5-15 MB (unverified estimate). MVP: 30 high-signal packages (react, axios, apollo, relay, tanstack-query, zod, socket.io-client, firebase, supabase-js, lodash, moment, jquery).
5. **Relay/codegen artifacts -> entity-relation graph.** `concreteType` plus the fields of type T that resolve to type U give the edges of the backend object graph (Phoenix: 248 types). Feasibility: HIGH. MVP: a type adjacency list from Relay normalization ASTs.

## 5. Prior art

| Tool / paper | License | What to borrow / how ours differs | URL |
|---|---|---|---|
| jsluice (Bishop Fox, Go, tree-sitter) | MIT (verified LICENSE) | URL extraction from `fetch`/XHR/`$.ajax`/`location` assignments with method/header/body context; string concat resolution. Ours adds descriptor objects, operationIds, wrapper inference, and the traffic join | https://github.com/BishopFox/jsluice |
| LinkFinder | MIT (verified) | regex endpoint families (already used, extractors.js:28) | https://github.com/GerbenJavado/LinkFinder |
| xnLinkFinder | MIT (verified) | wide link harvesting incl. relative paths; noisy. We gate by call/descriptor context | https://github.com/xnl-h4ck3r/xnLinkFinder |
| webcrack | MIT (verified) | webpack/browserify unpacking, obfuscator.io string-array decoding *by evaluation in a sandbox* (we must not evaluate; borrow the pattern catalogue only) | https://github.com/j4k0xb/webcrack |
| wakaru | Apache-2.0 (verified) | unminify transforms, bundler detection catalogue (webpack, esbuild, browserify, metro) | https://github.com/pionxzh/wakaru |
| humanify | MIT (verified) | LLM-based identifier renaming. Out of scope (cost, nondeterminism); our names come from operationIds, export maps and source maps | https://github.com/jehna/humanify |
| retire.js | Apache-2.0 | already vendored DB; add shape fingerprints for bannerless code | https://github.com/RetireJS/retire.js |
| acorn / acorn-walk | MIT | the parser to vendor (8.19.0 / 8.3.5) | https://github.com/acornjs/acorn |
| meriyah | ISC | faster, heavier; rejected on heap | https://github.com/meriyah/meriyah |
| es-module-lexer | MIT | 205 MB/s import/export scan; optional for ESM-only (Vite/rolldown) module graphs | https://github.com/guybedford/es-module-lexer |
| JSNice (Raychev et al., POPL'15), DeGuard | paper / concept | statistical name recovery; we use deterministic anchors instead (operation names survive minification as property keys) | https://www.srl.inf.ethz.ch/papers/jsnice15.pdf |
| CodeQL JS / Semgrep JS | proprietary-free-for-OSS / LGPL engine | concepts only: "remote flow sources", `ClientRequest` models for fetch/axios/superagent; do not vendor | https://codeql.github.com/ |
| Wappalyzer (now proprietary) / webappanalyzer fork | GPL-3.0 fork | do NOT copy code/data (GPL); our A6 is AST-shape based, not regex | https://github.com/enthec/webappanalyzer |
| Workbox | MIT | precache manifest format `{url,revision}`, strategy class names | https://developer.chrome.com/docs/workbox |
| WebAssembly spec (binary format) | W3C | section ids/encodings for A8 | https://webassembly.github.io/spec/core/binary/ |

## 6. Must NOT do

- Never `eval`, `new Function`, `vm.runIn*`, or a WASM instantiation of page code, string-array decoders or packers, not even "sandboxed". Only the literal-only evaluator (whitelisted node types, step budget) is allowed.
- Never request endpoints recovered from code, not even GraphQL documents found in code, persisted-query hashes, server action ids or OpenAPI paths. "Declared in client code, not observed" is the strongest claim allowed without traffic. Lazy chunks stay behind the existing opt-in (lazychunks.js) and A4 only makes that list exact.
- Never fetch third-party source maps or WASM that the page did not load (sourcemaps.js:53 policy stays).
- Never store request-body *values* or regex-captured literal data from code beyond names/keys/types. Never store recovered obfuscated strings in full; they pass to the secret scanner (which masks) and the extractors (which emit templates).
- Never run an LLM renamer or upload code to a service. Never decode VM obfuscation or anti-bot sensors (bot-detection evasion is excluded by the brief).
- Never vendor GPL code/data (Wappalyzer forks, some fingerprint sets).
- Never present INFERRED wrapper methods as CONFIRMED.

## 7. Tests & fixtures

- **Real-bundle regression corpus (offline, pinned):** a repo script downloads the 5 wheels above by exact version and sha256 from PyPI (`fixtures/realworld/manifest.json`; not committed, CI-cached; opt-in `npm run test:realworld`). Metrics with ground truth, gated as thresholds:
  - Airflow: method+path recall ≥ 0.95, operationId exact ≥ 0.95, query-name exactness ≥ 0.95, false positives ≤ 3 (from `v2-rest-api-generated.yaml` + `_private_ui.yaml`);
  - MLflow: ajax-api recall ≥ 0.85, method coverage ≥ 0.45;
  - Dagster: GraphQL definitions ≥ 327; Phoenix: Relay ops = 410, `concreteType` ≥ 240;
  - JupyterLab: ≥ 12 of 16 roots, with `POST api/sessions`, `DELETE api/kernels/{p}`;
  - chunk URLs: MLflow ≥ 230.
- **Synthetic fixture sites** (`test/fixtures/sites/*`, tiny, committed):
  - `api-codegen/` (hey-api style descriptors + zod bodies);
  - `api-wrappers/` (fetch wrapper exported through a hand-written webpack-5-shaped module map);
  - `gql-forms/` (raw string, `\n`-escaped helper, Relay params, DocumentNode, APQ hash);
  - `rtk-trpc/`; `sw-workbox/` (precache + `registerRoute`);
  - `wasm/` (three 1-2 KB hand-assembled modules with bindgen/go/emscripten import names);
  - `obfuscated/` (obfuscator.io output of a known string set, generated offline, committed as data);
  - `packer/`.
- **Unit tests:**
  - the evaluator rejects every non-whitelisted node (a property-based test over random ASTs: no side effects, step budget honoured);
  - an adversarial 12 MB file stays within the heap limit;
  - island boundaries on webpack shorthand modules;
  - B1-B6 regressions (each a 3-line fixture).
- **Performance test:** 40 MB synthetic-plus-real mix in the parse worker with `--max-old-space-size=768`, wall time recorded in CI. Fail if over 2x the baseline. Record MB/s in the report footer.
- **Privacy tests:** leak guard over all new facts with seeded secrets/PII in body literals, query strings and zod `.default("...")` values. Assert keys survive and values do not.

## 8. User decisions

1. **Vendor acorn 8.19.0 + acorn-walk 8.3.5 (MIT, ~263 KB, ~66 KB gz)?** Recommend YES. Without it, A2-A5 stay regex-grade (MLflow and JupyterLab methods, wrappers, constants and schemas are unreachable). Alternative: A0 only.
2. **Raise the JS body cap to 12 MB (separate from the 3 MB general cap) and add a 20 MB WASM cap?** Recommend YES. 208/409 Phoenix operations are lost today. Memory: transient ~31x source in the parse worker only.
3. **Second worker thread for parsing?** Recommend YES (lazy start, 768 MB old-space limit). On 2 cores the UI stays responsive because CDP handling is I/O-bound (unverified on the target laptop).
4. **Build and ship a library shape-fingerprint DB (data file, 5-15 MB est.)?** Recommend LATER (after A2/A3). Start with 30 packages.
5. **Static string-array decoding for obfuscator.io (reimplemented algorithm, no page code executed)?** Recommend YES for detection plus string recovery fed only to the extractors and the secret scanner. NO for control-flow unflattening.
6. **Emit the reconstructed OpenAPI/SDL as report artifacts?** Recommend YES, marked "reconstructed from client code; not an official spec", with no examples.

## 9. Verification log

Verified in this session (scripts and outputs in the scratch dir above):
- npm metadata (`npm view`): acorn 8.19.0 MIT, acorn-walk 8.3.5 MIT, meriyah 7.4.3 ISC, @babel/parser 8.1.3 MIT (ESM-only; depends on @babel/types), es-module-lexer 3.0.5 MIT, esprima 4.0.1 BSD-2, oxc-parser 0.160.0 MIT, @swc/wasm-web 1.16.22 Apache-2.0 (18.4 MB unpacked). File sizes measured from the tarballs (`npm pack`).
- Parser benchmark (`scripts/bench.js`) on 804 files / 84.6 MB: numbers in A1. Heap is peak `heapUsed` per process.
- Current-pipeline yield (`scripts/current.js`, repo code unmodified) and prototype yield (`scripts/astx.js`); Airflow ground truth parsed from the wheel's OpenAPI yaml (`scripts/gt_airflow.py`, `scripts/score_airflow.js`).
- Grep-based ground truth: MLflow 198 ajax-api literals; Dagster 327 tagged-template GraphQL definitions; Phoenix 410 Relay operations, 248 `concreteType`s; JupyterLab 16 API roots; 208/409 Phoenix ops past 3 MB.
- Code facts: every file:line in section 2 was read in this session (extractors.js, tokenizer.js, static.js, tasks.js, pass.js, extras.js, context.js, profiles.js, mask.js, secrets/decode.js, sourcemaps.js, lazychunks.js).
- WASM section walk (`scripts/wasm.js`) on Airflow's `sqlparser_rs_wasm_bg` module: producers, imports and exports as quoted; crate paths via `strings`.
- Licenses of jsluice, LinkFinder, xnLinkFinder, webcrack (MIT), humanify (MIT) and wakaru (Apache-2.0) from their LICENSE files on raw.githubusercontent.com.

Unverified:
- the ~3x slowdown factor for a 2015 MacBook Air;
- the 3-5x speedup from the A0 prefilter;
- the fingerprint-DB size;
- Workbox/ngsw formats (from memory of the docs);
- OXC/SWC WASM practicality;
- obfuscator.io's current rotation/encoding variants;
- Turbopack/Parcel/SystemJS runtime shapes (no sample in the corpus);
- Next.js app-router server-action encoding (the Dagster build uses the pages router);
- tRPC/RTK/zod/Supabase/Firebase patterns (no sample in this corpus; designs follow the libraries' public APIs);
- the Wappalyzer fork's license;
- the CodeQL licence wording.

Live sites (e.g. nextjs.org) were blocked by this session's egress proxy, so no live-site measurements were made.
