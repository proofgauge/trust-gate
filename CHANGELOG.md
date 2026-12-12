# Changelog

## 0.2.0 (2026-12-13)

- New rule `PERMISSION_RULE_SECRET`: finds keys, tokens, Bearer/Basic headers, passwords in web or database addresses and passwords given as command options that were saved inside "always allow" rules (Claude Code `permissions.allow/ask/deny`, Grok Build `[permission]` and session `permission.toml`, Cursor `terminalAllowlist`/`mcpAllowlist`, Codex `prefix_rule`, skill `allowed-tools`). Values are always hidden; each finding says which service to replace the key at and which environment variable to use instead.
- A secret in a file that is committed to git is FAIL (read-only git lookup, only when a secret is found); untracked or git-ignored files stay WARN.
- New options `--git-history` and `--history-limit <n>`: look through past commits of agent settings files (read-only git; defaults 500 commits, 20 MB, 15 s). New rules `SECRET_IN_GIT_HISTORY` (FAIL) and `GIT_HISTORY_SKIPPED` (INCONCLUSIVE: no git, not a repository, shallow clone, or a limit was reached).
- `--audit-home` now also checks `~/.grok/sessions/*/permission.toml`, `~/.claude/settings.json` and `~/.codex/rules/default.rules` for saved secrets, still without opening any credential file.
- Reports: a "How to fix" line per finding, git status, and a git history section (text, Markdown, HTML). The demo's risky sample now includes a made-up leaked key.
- Redaction: one detector now masks everything printed (a known key prefix such as `sk-ant-` stays, the rest is hidden), a final masking pass runs over every finding, and parse errors on Node 18-20 no longer quote a piece of the broken file.
- Compatible with 0.1: same command line, exit codes and JSON fields (new fields are optional).

## 0.1.0 (2026-12-12)

- First release. Static checks for Grok Build, Claude Code, Cursor / Agents Window and Codex project settings, hidden Unicode and prompt-injection wording.
- Guided mode in English and Japanese (`npm start`), a 5-second demo (`npm run demo`), `--audit-home` for your own saved approvals.
- Reports: text, JSON (English and Japanese explanations), Markdown and a self-contained HTML file. Exit codes 0 PASS, 1 FAIL, 2 INCONCLUSIVE, 3 WARN.
