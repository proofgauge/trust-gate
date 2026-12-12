# trust-gate 0.2.0 self-audit and test run (2026-12-13, JST)

**This is our own internal check, not a third-party audit.**

## Test suite

| Node.js | Tests | Pass | Fail |
|---|---|---|---|
| 24.22 (Linux) | 153 | 153 | 0 |
| 20.20 (Linux) | 153 | 153 | 0 |

The 99 tests of 0.1.0 are all still there and pass. 54 new tests cover: every provider key format, Bearer/Basic headers, database URLs, `-p` as port versus password, 45+ placeholder and look-alike negatives, saved-rule secrets in every agent format, the Node 20 parse-error message, the global redaction guarantee (text, JSON, Markdown, HTML; English and Japanese), synthetic git repositories (history, other branches, shallow clone, limits, missing git, read-only git commands only, a repository config that tries to start a program), `--audit-home` with decoy credential files, `--demo` and the command-line flags. The only change to an existing test is that the "rule catalog is covered" list names the two new git-history rules, which have their own tests in `test/history.test.mjs`.

## Self-checks

| Check | Result |
|---|---|
| `trust-gate .` on this repository | PASS (0 FAIL, 0 WARN, 0 INCONCLUSIVE) |
| `trust-gate . --git-history` on this repository | PASS, history checked |
| `--git-history` on the 13 of our 15 public repositories that have a local clone | PASS on all 13 (no agent settings files in them, so this only shows there were no false alarms) |

The evidence is thin in the same way as in the 0.1.0 audit: these repositories do not ship agent settings. The detector itself is covered by the test corpus above, not by this table.

## Polish found and fixed while testing

- A Bearer token followed by a known key printed the word "Bearer" as hidden; fixed.
- Keys inside one-line JSON files were missed in git history when the line started with a quote; fixed.
- Codex `prefix_rule` lines in git history are now read as a command, like the current-file check does.
- A placeholder such as `sk-REPLACE_ME` was flagged; fixed.
- Japanese fix lines read more naturally.
