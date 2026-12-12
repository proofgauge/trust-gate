# Sources

Every file path, key and format that trust-gate checks was taken from these primary sources on 2026-12-12 (JST). Nothing was guessed. If an agent changes its format, trust-gate may miss or misread the new form until it is updated.

## Grok Build

- Source code and user guide: [github.com/xai-org/grok-build](https://github.com/xai-org/grok-build), commit `2bdd1d6a6369de0e8c68132ea4539e9abd9e14a8`, folder `crates/codegen/xai-grok-pager/docs/user-guide/` (configuration, MCP servers, plugins, hooks, project rules, permissions and safety, config reference) and the Rust sources for the LSP config (`lsp/config.rs`) and remembered session grants (`state.rs`).
- Facts used: project hooks in `.grok/hooks/*.json`; Grok also reads Claude-style hooks in `.claude/settings(.local).json` and `.cursor/hooks.json`; project hooks wait for folder trust; trust is stored in `~/.grok/trusted_folders.toml` (a copy inside a repo is ignored); a project `.grok/config.toml` contributes only `[mcp_servers]`, `[plugins]`, `[permission]` and `[mcp] max_output_bytes`; remembered grants live in `~/.grok/sessions/<encoded folder>/permission.toml` (also `permission_<client>.toml`) with the fields `allowed_bash_commands`, `allowed_bash_globs` and `disallowed_bash_commands`; the guide says these grants are not written into the repository. Commands on the "dangerous" list are remembered as the exact full command, so any key typed in it is kept (used by the v0.2 secret check).

## Grok Build Agents Window (Cursor-style `.cursor/` files)

`cursor.com/docs/...` pages now redirect (HTTP 308) to docs.grok.com:

- [docs.grok.com/build/agents-window/hooks](https://docs.grok.com/build/agents-window/hooks)
- [docs.grok.com/build/agents-window/mcp](https://docs.grok.com/build/agents-window/mcp)
- [docs.grok.com/build/agents-window/rules](https://docs.grok.com/build/agents-window/rules)
- docs.grok.com/build/agents-window/reference/permissions, reference/third-party-hooks, agent/security, help/customization/rules
- [docs.grok.com/build/features/permissions](https://docs.grok.com/build/features/permissions), [docs.grok.com/build/settings/reference](https://docs.grok.com/build/settings/reference)

## Claude Code

- [code.claude.com/docs/en/hooks](https://code.claude.com/docs/en/hooks), [settings](https://code.claude.com/docs/en/settings), [mcp](https://code.claude.com/docs/en/mcp), [permissions](https://code.claude.com/docs/en/permissions), [memory](https://code.claude.com/docs/en/memory), [security](https://code.claude.com/docs/en/security)
- Facts used: hook handler types (command, http, mcp_tool, prompt, agent); non-interactive `-p` sessions treat the folder as trusted; `.mcp.json` server shapes including `headersHelper`; `Bash(*)` equals `Bash` (all commands); when you accept "don't ask again", Claude Code saves the rule to `.claude/settings.local.json` at the root of the git repository, a file it gitignores when it saves a setting to it (v0.2 checks `permissions.allow`, `ask` and `deny`); settings that run commands (apiKeyHelper, statusLine, awsAuthRefresh, awsCredentialExport, gcpAuthRefresh, otelHeadersHelper, fileSuggestion).

## Codex

`developers.openai.com/codex/...` now redirects to learn.chatgpt.com:

- [learn.chatgpt.com/docs/config-file/config-basic](https://learn.chatgpt.com/docs/config-file/config-basic), [config-advanced](https://learn.chatgpt.com/docs/config-file/config-advanced), [config-reference](https://learn.chatgpt.com/docs/config-file/config-reference)
- [learn.chatgpt.com/docs/hooks](https://learn.chatgpt.com/docs/hooks), [learn.chatgpt.com/docs/agent-configuration/agents-md](https://learn.chatgpt.com/docs/agent-configuration/agents-md), learn.chatgpt.com/docs/agent-configuration/rules
- Facts used: `.codex/config.toml` loads only for trusted projects; `approval_policy`, `sandbox_mode = "danger-full-access"`, `[mcp_servers]`, inline `[hooks]`; `.codex/hooks.json`; `.codex/rules/*.rules` with `prefix_rule(pattern=[...], decision=...)`; `AGENTS.override.md` before `AGENTS.md`. For v0.2: commands you allow in the terminal UI are saved as `prefix_rule(...)` lines in `~/.codex/rules/default.rules`, and a command is stored as separate tokens (for example `["curl", "-u", "user:pass"]`), so trust-gate joins the tokens before looking for secrets.

## Unicode

- [UnicodeData.txt](https://www.unicode.org/Public/UCD/latest/ucd/UnicodeData.txt): bidi controls U+202A–U+202E and U+2066–U+2069; zero-width and invisible format characters; tag block U+E0000–U+E007F; variation selectors U+FE00–U+FE0F and U+E0100–U+E01EF.
- N. Boucher and R. Anderson, "Trojan Source: Invisible Vulnerabilities" ([trojansource.codes](https://trojansource.codes/)).
