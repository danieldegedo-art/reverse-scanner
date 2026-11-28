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

1. **Session State** – open the login site, log in manually, press Enter to save.
2. **Scan** – enter the paywalled URL and press Start, then download the report.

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
