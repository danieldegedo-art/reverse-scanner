# Reverse Scanner

Electron desktop tool for **authorized, observe-only** analysis of a website's
paywall: page structure, network and API endpoints, payment/billing flow,
security posture and exposed secrets (always redacted). Every finding is backed
by captured evidence; nothing is guessed, fuzzed or bypassed.

Use it only on sites you are authorized to test.

## Run

```sh
npm install
npm start
```

1. **Sessions** – create a named session (free / subscriber / custom), log in
   manually in the window that opens, press Enter to save. Each session has its
   own persistent browser profile; scans run inside it (cookies, storage,
   IndexedDB and service workers exactly as after login). An encrypted export
   (Electron `safeStorage`, i.e. the macOS Keychain) is the fallback. Without
   OS encryption, sessions are kept in memory only.
2. **Scan** – enter the paywalled URL, tick "I am authorized to test <host>"
   (required), press Start, then download the report.

Paywall analysis (report section 4) gives eight claims (C1-C8: paywall present,
vendor, mechanic, enforcement location, leak, structured-data consistency,
caching risk, crawler cloaking), each CONFIRMED / INFERRED / UNKNOWN /
CONTRADICTED with its evidence. Text is compared across states with per-run
keyed hashes of 8-word shingles held in memory only: no article text is ever
written to disk. Without a logged-in subscriber session, leak claims stop at
INFERRED.

Opt-in checks (off by default, under "Opt-in checks"): leak channels - a load
with JavaScript disabled, a load declaring a crawler user agent, and the page's
own advertised alternates (AMP / feed / print). They need a separate per-site
authorization tick, record counts only, and every extra request is listed in
the report.

Security: every renderer is sandboxed, the UI is served from `app://ui/`,
scan windows deny popups, permissions and downloads (each is recorded as
evidence), and the structural DOM scan runs in an isolated JavaScript world so
the page cannot falsify it.

## Tests

```sh
npm test            # unit + end-to-end
npm run test:unit   # pure logic only (no Electron needed)
npm run test:e2e    # real Electron against local fixture sites
```

End-to-end tests launch the real app against a local, zero-dependency fixture
server (`test/fixtures/`). Fixture hostnames such as `news.rsfix.test` and
`pay.rspay.test` resolve to 127.0.0.1 in test mode only. On Linux without a
display the tests run under `xvfb-run`. Each run uses a throwaway userData
directory, so tests never touch a real saved session.

Golden files live in `test/golden/`; regenerate with `RS_UPDATE=1 npm test` and
review the diff.

Every scan writes a per-scan directory under `<userData>/reverse-scanner/scans/`
containing `report.txt`, `bundle.json` (versioned evidence + findings) and
redacted, gzipped event journals (`scan.ndjson.gz`, `passes/<pass>/events.ndjson.gz`).
`node tools/replay.js <scanDir>` rebuilds the bundle and report offline from the
journals alone. Smoke runs print `[smoke] scanDir=...`.

## Design documents

- `docs/IMPLEMENTATION_PLAN.md` – the v2 plan (milestones M0–M11)
- `docs/research/` – the research the plan is based on
