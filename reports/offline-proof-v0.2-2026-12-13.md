# offline-proof check of the trust-gate 0.2.0 HTML report (2026-12-13, JST)

We re-checked the claim "the HTML report loads nothing from outside" with [offline-proof](https://github.com/proofgauge/offline-proof) 0.1.0 (commit `d34c28b`, Playwright Chromium 160, a normal pass and an offline pass, about 3 seconds each).

| Report checked | offline-proof verdict | Outside requests | Notes |
|---|---|---|---|
| Demo risky-sample (FAIL, includes the made-up leaked key rule) | PASS | 0 | CSP `default-src 'none'; style-src 'unsafe-inline'` detected. Three `.invalid` addresses appear as plain text only. |
| Demo safe-sample (PASS) | PASS | 0 | CSP detected. |
| Settings file with a saved secret (WARN, `PERMISSION_RULE_SECRET`) | PASS | 0 | CSP detected. |
| Repository with `--git-history` (FAIL, `SECRET_IN_GIT_HISTORY`, history section) | PASS | 0 | CSP detected. |

No page errors or console errors in any of them. offline-proof watches start-up and a short idle time only; the report has no buttons or forms.

## Reproduce

~~~
SOURCE_DATE_EPOCH=1767225600 node dist/cli.js --demo --report html --out ./demo-report
node dist/cli.js <folder> --git-history --report html --out ./history-report
# in a checkout of github.com/proofgauge/offline-proof:
node dist/cli.js <path>/report.html
~~~
