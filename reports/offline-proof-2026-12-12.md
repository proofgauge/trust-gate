# offline-proof check of the trust-gate HTML report (2026-12-12)

The HTML report is meant to be safe to open anywhere: one file, no scripts, nothing loaded from outside. We checked that claim with our own tool [offline-proof](https://github.com/proofgauge/offline-proof) (0.1.0, commit `d34c28b`), which opens a page in a real browser (Playwright Chromium 160) and records every network request.

| Report checked | offline-proof verdict | Outside requests | Notes |
|---|---|---|---|
| Demo risky-sample `report.html` (FAIL report, 10 findings) | PASS | 0 | Mentions `example.invalid` URLs as plain text only; none was contacted. CSP `default-src 'none'; style-src 'unsafe-inline'` detected. |
| Demo safe-sample `report.html` (PASS report) | PASS | 0 | CSP detected. |

Both pages loaded in a normal pass and an offline pass (about 3 seconds each) with no page errors.

## Reproduce

~~~
SOURCE_DATE_EPOCH=1767225600 node dist/cli.js --demo --report html --out ./demo-report
# in a checkout of github.com/proofgauge/offline-proof:
node dist/cli.js <path>/demo-report/risky-sample/report.html --report all
~~~

offline-proof watches page start-up and a short idle time. The report has no buttons or forms, so nothing else can run.
