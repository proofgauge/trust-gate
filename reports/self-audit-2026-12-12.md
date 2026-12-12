# Internal self-audit: our own 15 public repositories (2026-12-12)

**This is an internal self-audit.** proofgauge ran trust-gate on its own public repositories to look for false positives (warnings where nothing is wrong). It is not a third-party audit and it is not evidence that anyone else uses trust-gate.

- Tool: trust-gate 0.1.0, run on 2026-12-12 (JST), `trust-gate <repo> --report json`
- Repositories: shallow clones of the default branch at the commits shown below, read only.

| Repository | Commit | Verdict | Files in scope | FAIL | WARN | INCONCLUSIVE |
|---|---|---|---|---|---|---|
| [grok-receipts](https://github.com/proofgauge/grok-receipts) | `8e52048` | PASS | 1 | 0 | 0 | 0 |
| [xai-docs-watch](https://github.com/proofgauge/xai-docs-watch) | `1a0c920` | PASS | 1 | 0 | 0 | 0 |
| [offline-proof](https://github.com/proofgauge/offline-proof) | `d34c28b` | PASS | 2 | 0 | 0 | 0 |
| [agent-noentry](https://github.com/proofgauge/agent-noentry) | `84afb1a` | PASS | 1 | 0 | 0 | 0 |
| [shinkoku-note](https://github.com/proofgauge/shinkoku-note) | `3411502` | PASS | 1 | 0 | 0 | 0 |
| [fukugyo-note](https://github.com/proofgauge/fukugyo-note) | `e88cccc` | PASS | 1 | 0 | 0 | 0 |
| [iryouhi-note](https://github.com/proofgauge/iryouhi-note) | `fa302b3` | PASS | 1 | 0 | 0 | 0 |
| [kami-excel](https://github.com/proofgauge/kami-excel) | `b74e68f` | PASS | 1 | 0 | 0 | 0 |
| [kinmu-solver](https://github.com/proofgauge/kinmu-solver) | `6a592d0` | PASS | 1 | 0 | 0 | 0 |
| [kojin-jigyo-note](https://github.com/proofgauge/kojin-jigyo-note) | `33aacea` | PASS | 1 | 0 | 0 | 0 |
| [meisai-note](https://github.com/proofgauge/meisai-note) | `532a20e` | PASS | 1 | 0 | 0 | 0 |
| [nenkin-note](https://github.com/proofgauge/nenkin-note) | `3558f28` | PASS | 1 | 0 | 0 | 0 |
| [nenmatsu-note](https://github.com/proofgauge/nenmatsu-note) | `cd5ffd3` | PASS | 1 | 0 | 0 | 0 |
| [okuyami-note](https://github.com/proofgauge/okuyami-note) | `e4a2adb` | PASS | 1 | 0 | 0 | 0 |
| [toban](https://github.com/proofgauge/toban) | `7c09d94` | PASS | 1 | 0 | 0 | 0 |

## What this shows, honestly

- **0 false positives in 15 repositories.** Every verdict is PASS.
- **The evidence is thin.** None of these repositories ships agent settings (no `.grok/`, `.claude/`, `.cursor/`, `.codex/`, `.mcp.json` or `AGENTS.md`). In total 16 files were in scope, all of them top-level README files, so this run mainly confirms that long Japanese and English README text does not trigger the hidden-Unicode rules.
- The rules for hooks, MCP servers, permissions and instruction files are covered instead by the test suite: one generated fixture per rule, plus a realistic benign setup (narrow permissions, emoji with zero-width joiners, Japanese, Arabic and Hindi text, a byte-order mark, CRLF line endings) that must PASS. See `test/fixtures.mjs`.
- trust-gate's own repository is checked on every CI run and must PASS.

## Reproduce

~~~
git clone --depth 1 https://github.com/proofgauge/<repo>.git
node dist/cli.js <repo> --report json
~~~
