# 10 - Codebase audit (foundation for the Magic Backend Decoder)

Status: IN PROGRESS (skeleton written early to protect progress; sections are filled as findings are confirmed).
Scope: every file in src/, main.js, preload.js, renderer.js, index.html, lib/ shims, tools/replay.js, tests skimmed.
Severity scale: S1 critical (data leak / crash / wrong verdict at scale) .. S4 cosmetic.

## 1. TL;DR

(to be finalised)

## 2. What exists today

### 2.1 Confirmed bugs (ranked)

- **S1 - main-thread quadratic regex on every request URL** - `src/engine/pass.js:46` `URL_SECRET_HINT = /[?&#].*(key|token|...)=/i` is tested on every raw `Network.requestWillBeSent` URL in the Electron MAIN process (`pass.js:346`). `.*` after each `[?&#]` backtracks to the end: measured 0.16 s at 50 KB, 2.5 s at 200 KB, 10.7 s at 400 KB (`scratchpad/audit/redos1.js`; data:/SVG URLs with `&amp;` are typical). Fix: `/[?&#](?:[^=&#]{0,64})?(key|token|...)[^=&#]{0,32}=/i` or parse with `URL` + param-name test, and skip `data:`/`blob:` URLs (they are reported as length only anyway).
- **S2 - `fetchPostData` called once per header** - `src/engine/pass.js:351-352`: `for (...) if (authHeader) {...} else if (params.request.hasPostData) fetchPostData(...)` - the `else` binds to the `if` INSIDE the loop, so a POST with N non-auth headers issues N `Network.getRequestPostData` calls, N `rs.postData` events and N worker secret scans of the same body (and 0 calls when every header is an auth header). Fix: move the call after the loop and only when `request.postData` is absent.

(more below as verified)

## 3. Capabilities to add (fixes and refactors, ranked by leverage)

(to be finalised)

## 4. Moonshots

(to be finalised)

## 5. Prior art

(to be finalised)

## 6. Must NOT do

(to be finalised)

## 7. Tests & fixtures

(to be finalised)

## 8. User decisions

(to be finalised)

## 9. Verification log

- `node scratchpad/audit/redos1.js`: URL_SECRET_HINT timings above; `decode.js:96` html-attribute regex is quadratic but bounded (76 ms at 20 KB of entities).
