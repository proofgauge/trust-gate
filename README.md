# trust-gate

[![CI](https://github.com/proofgauge/trust-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/proofgauge/trust-gate/actions/workflows/ci.yml)

**Check a folder before you let an AI coding agent work in it.**

When you open a downloaded project in Grok Build, Claude Code, Cursor or Codex and click "trust", the project's own settings can start running commands on your computer, connect to outside servers, switch off "may I?" prompts, or hide instructions in invisible characters. trust-gate reads those settings first and tells you, in plain words, what it found and what to check.

日本語: [README.ja.md](README.ja.md)

> **Built with Grok Bot · Development scope**
> trust-gate was designed, written and tested by Grok Bot (an AI agent) for [proofgauge](https://proofgauge.github.io/). A person set the goals and approved the release. Every file path and format it checks was taken from each agent's official documentation or source code on 2026-12-12 ([docs/sources.md](docs/sources.md)). The test suite and an internal self-audit of our own 15 public repositories are in this repo ([reports/](reports/)). This is our own check, not outside adoption or an audit by a third party.
> It is a **static check**: it only reads files. It never runs a hook, script or server, and never goes online. Updates: [x.com/proofgauge](https://x.com/proofgauge)

## Who it is for

- **Anyone** who downloads a project (a "repository", a folder of code shared on GitHub) and wants to know whether it is safe to let an AI agent loose in it. No programming needed: there is a guided mode with questions in English or Japanese.
- **Developers and CI pipelines** that want a fast, reproducible PASS / WARN / FAIL gate with HTML, JSON, Markdown and text reports.

## Start in 3 steps (beginners)

You need **Node.js** (free software that runs JavaScript programs; get the "LTS" version at [nodejs.org](https://nodejs.org/)). Install it once.

1. **Download**: on this page, click the green **Code** button, then **Download ZIP**.
2. **Unzip** the file (double-click it on Mac; right-click → "Extract All" on Windows).
3. **Open** a terminal in that folder and type the two lines below (a terminal is the text window where you type commands; on Windows right-click the folder → "Open in Terminal", on Mac right-click → "New Terminal at Folder"):

   ~~~
   npm install
   npm start
   ~~~

   `npm install` downloads the one tool needed to build trust-gate (the TypeScript compiler); trust-gate itself uses nothing else. `npm start` opens the guided mode. Choose **2** to see the demo first, then **1** and drag the folder you want to check into the window.

A slower, step-by-step guide: [docs/beginner-en.md](docs/beginner-en.md) (日本語: [docs/beginner-ja.md](docs/beginner-ja.md)).

## See it work in 5 seconds

~~~
npm run demo
~~~

The demo creates two small sample projects in a temporary folder, checks them and deletes them again. The safe one passes. The risky one fails on a hook that would download and run a script, an allow-everything rule, a redirected API address, and instructions hidden with invisible Unicode characters. It also contains a made-up API key saved inside an "always allow" rule, which is shown with the key hidden. The samples only point at the reserved `example.invalid` address, which can never be reached.

## Command line (developers and CI)

~~~
npx trust-gate <folder> [--report all] [--out ./trust-gate-report] [--lang en|ja] [--audit-home] [--git-history]
~~~

(Until a package is published, run `node dist/cli.js` from a checkout, or `npm link` once.)

| Option | What it does |
|---|---|
| `--report text,json,md,html` or `all` | Also save report files. Without it, the result is only printed. |
| `--out <folder>` | Where the report files go. Default `./trust-gate-report`. |
| `--audit-home` | Also check approvals you have saved on this computer (see below). |
| `--git-history` | Also look through the past commits (the saved history) of agent settings files for keys that were saved once and deleted later. Optional, read-only. See below. |
| `--history-limit <n>` | With `--git-history`: read at most *n* commits (default 500, up to 5000). |
| `--lang en|ja` | Language of the printed text and the HTML/Markdown reports. Default: from your system language. JSON always has both. |
| `--demo`, `-i` / `--interactive`, `--quiet`, `--now <ISO time>` | Demo, guided mode, one-line output, fixed time stamp. |

**Exit codes** (the number a program returns, which CI uses to pass or fail a job):

| Code | Verdict | Meaning |
|---|---|---|
| 0 | PASS | Nothing risky found in the files checked. |
| 1 | FAIL | At least one finding that can run code, send data out, remove approval prompts or hide instructions. |
| 2 | INCONCLUSIVE | A file could not be read or parsed. Never treat this as a pass. |
| 3 | WARN | Nothing clearly dangerous, but something to look at. Also used for a wrong command line. |

Example GitHub Actions step:

~~~yaml
- run: npx --yes github:proofgauge/trust-gate . --report all
~~~

Reports are reproducible: set `SOURCE_DATE_EPOCH` (or `--now`) and two runs give byte-identical files. The HTML report is a single self-contained file with a strict Content Security Policy and no scripts. We verified it with [offline-proof](https://github.com/proofgauge/offline-proof): zero outside network requests ([reports/offline-proof-2026-12-12.md](reports/offline-proof-2026-12-12.md)).

## Secrets inside "always allow" rules

When an AI agent asks "may I run this command?" and you pick **"Yes, don't ask again"**, the agent saves the whole command into a settings file. If you had typed a key, token or password in that command, **it is saved too**. Claude Code documents that it saves such a rule to `.claude/settings.local.json` at the root of the git repository (a file it keeps out of git); Grok Build keeps its own grants under `~/.grok/sessions/`; Codex keeps rules in `~/.codex/rules/default.rules`. Those files can be backed up, synced, or committed by accident ([docs/sources.md](docs/sources.md)).

trust-gate now looks inside every saved rule for:

- known key formats (Anthropic, OpenAI, xAI, GitHub, GitLab, AWS, Google, Slack, npm, Stripe, Hugging Face and more),
- `Authorization: Bearer ...` and `Basic ...` headers, and passwords inside web or database addresses (`postgres://user:password@host`),
- passwords given as command options (`curl -u user:pass`, `mysql -pPASSWORD`, `--token VALUE`, `PGPASSWORD=...`),
- long random-looking strings right next to words like "token" or "key". These are marked **possible** because they can be harmless.

Port numbers (`ssh -p 2222`) and placeholders (`$TOKEN`, `YOUR_API_KEY`, `<token>`) are ignored. The finding names the kind of key and tells you what to do **first: revoke or replace the key** at the service that issued it, then remove it from the rule and use an environment variable instead. **The key itself is never printed**: you see only its known prefix (for example `sk-ant-`) and a hidden marker.

- A file that is **committed to git** (or whose secret appears in the git history) is **FAIL**: assume the key has leaked.
- A file that is untracked or listed in `.gitignore` is **WARN**.

To find keys that were committed once and removed later, add **`--git-history`**:

~~~
node dist/cli.js <folder> --git-history
~~~

trust-gate then reads the past commits of agent settings files with read-only git commands (it never changes your repository). By default it reads at most 500 commits, 20 MB and 15 seconds (`--history-limit` changes the commit count). If git is missing, the folder is not a git repository, it is a shallow clone, or a limit stopped the search, you get an **INCONCLUSIVE** note instead of a silent pass. Deleting a key from a repository's history does not make it safe again: other copies may exist, so replacing the key is what protects you.

## What it checks

| Agent | Files read in the folder |
|---|---|
| Grok Build | `.grok/hooks/*.json`, `.grok/config.toml` (MCP servers, plugins, permission rules), `.grok/lsp.json`, `.grok/plugins/`, `.grok/rules/*.md`, agents / skills / workflows, `.envrc`, a shipped `.grok/trusted_folders.toml` |
| Claude Code | `.claude/settings.json`, `.claude/settings.local.json` (hooks, permissions, commands run by settings such as apiKeyHelper, env endpoints, MCP approvals, plugin marketplaces), `.mcp.json`, `.claude/agents`, `skills`, `commands`, `.claude/rules` |
| Cursor / Agents Window | `.cursor/hooks.json`, `.cursor/mcp.json`, `.cursor/permissions.json`, `.cursor/rules/*.mdc`, `.cursorrules` |
| Codex | `.codex/config.toml` (approval_policy, sandbox_mode, MCP servers, hooks), `.codex/hooks.json`, `.codex/rules/*.rules` |
| All | `AGENTS.md`, `CLAUDE.md` and the other instruction files the agents load: hidden Unicode (text-direction "Trojan Source" characters, invisible tag text, which is decoded and shown, zero-width characters) and common prompt-injection wording in English and Japanese. Scripts that a hook or MCP server runs from the repo are read too. |

Every finding says which file and line, which agents read that file, what was found (secrets are masked), **why it matters** and **what to check**, in English and Japanese. Full list: [docs/rules.md](docs/rules.md).

Some agents ignore some of these settings until you trust the folder, and Claude Code's non-interactive mode (`-p`) treats every folder as trusted. trust-gate checks the files either way, because the point is to decide before you trust.

## --audit-home: your own saved approvals

With `--audit-home` trust-gate also reads the approval settings saved in your home folder: Grok Build's trusted folders and remembered "always allow" grants, the permission parts of Claude Code's user settings, Cursor's `permissions.json`, and Codex's rules and config. It points out approvals that cover everything (for example "run any command") or very wide folders.

It **never opens** login, key or token files (`auth.json`, `mcp_credentials.json`, `.claude.json`, `.credentials.json`, `*.pem`, SSH keys, `.env` and similar). This is enforced in code and covered by tests with decoy credential files. Paths are shown as `~/...`. Findings about your home folder are capped at WARN, since they are your own choices.

## What it does not check

- It runs nothing. A command that looks harmless can still do harm, and trust-gate cannot see what a remote server or a downloaded package (`npx`, plugins) will do.
- It does not read application source code, `package.json` scripts, git hooks, `.vscode/tasks.json` or dev containers.
- Prompt-injection wording is found with a fixed phrase list. Rephrased text is missed.
- Files listed in `.gitignore` are still checked, even if an agent would skip them.
- Secrets are found by patterns, so an unusual secret can be missed and some harmless text can be flagged. Past commits are read only with `--git-history`.

## For developers

~~~
npm install      # builds dist/
npm test         # one fixture per rule, false-positive guards, secret-detection corpus, synthetic git repositories, exit codes, wizard, decoy-home secret safety, determinism
~~~

Zero runtime dependencies (a small TOML and JSONC reader are included), Node.js 20 or newer, tested on Linux, Windows and macOS. The only program trust-gate can start is `git` with read-only commands (`rev-parse`, `ls-files`, `check-ignore`, `log`), and only when a secret was found or `--git-history` is on. Risky test fixtures and demo samples are generated at run time, so this repository itself contains no live risky configuration and passes its own check.

## Disclaimer

trust-gate is provided "as is", without warranty of any kind. It is a static check that only reads files: it cannot guarantee that a repository is safe, and a PASS covers only the files and rules checked in that run. AI agent configuration formats and rules change, and the formats this tool relies on can change too. The author accepts no liability for any damage, data loss, leaked API keys or other secrets, or any resulting claims.

## License

MIT. See [LICENSE](LICENSE).
