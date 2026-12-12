import { promises as fs } from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import type { Agent, Finding, ScannedFile, Severity } from './types.js';
import { parseToml } from './toml.js';
import { strictJson, jsonc } from './jsonc.js';
import { scanUnicode, hex } from './unicode.js';
import { suspicious, isShellLaunch, packageRunner, isLoopback, looksLikeSecret, evidence, safeErrorMessage, INTERPRETERS } from './commands.js';
import { findSecrets, maskSecrets, fingerprintsOf, FINDING_FINGERPRINTS, KIND_LABEL } from './secrets.js';
import { classifyRule, classifyGrokRule, classifyCommandPattern, type Breadth } from './perms.js';
import { RULES } from './explain.js';

export const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_ENTRIES = 300000;
const SKIP_DIRS = new Set(['.git', 'node_modules']);

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);
const strs = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []);

export function sha256(buf: Buffer | string): string { return crypto.createHash('sha256').update(buf).digest('hex'); }

/** Line and column (1-based) of the first place a value appears in the source text. */
export function locate(src: string, needle: unknown): { line?: number; column?: number } {
  if (needle === undefined || needle === null) return {};
  const n = String(needle);
  if (!n) return {};
  let idx = src.indexOf(n);
  if (idx < 0) idx = src.indexOf(JSON.stringify(n).slice(1, -1));
  if (idx < 0) return {};
  const before = src.slice(0, idx);
  const line = before.split('\n').length;
  const column = idx - before.lastIndexOf('\n');
  return { line, column };
}

export class Ctx {
  findings: Finding[] = [];
  files: ScannedFile[] = [];
  seenScripts = new Set<string>();
  constructor(public root: string, public scope: 'repo' | 'home') {}
  add(f: { rule: string; file: string; agents: Agent[]; line?: number; column?: number; evidence?: string; detail?: string; severity?: Severity; extra?: Partial<Finding> }, fps?: string[]): Finding {
    let severity: Severity = f.severity ?? RULES[f.rule]?.severity ?? 'WARN';
    // Your own saved settings are not an attack on you: report them, but at most as WARN.
    if (this.scope === 'home' && severity === 'FAIL') severity = 'WARN';
    const finding: Finding = { rule: f.rule, severity, agents: f.agents, scope: this.scope, file: f.file };
    if (f.line !== undefined) finding.line = f.line;
    if (f.column !== undefined) finding.column = f.column;
    if (f.evidence !== undefined) finding.evidence = evidence(f.evidence);
    if (f.detail !== undefined) finding.detail = evidence(f.detail, 300);
    if (f.extra) Object.assign(finding, f.extra);
    if (fps) FINDING_FINGERPRINTS.set(finding, fps);
    this.findings.push(finding);
    return finding;
  }
}

export interface Kind { kind: string; agents: Agent[] }

const INSTRUCTION_NAMES: Record<string, Agent[]> = {
  'AGENTS.md': ['grok', 'claude', 'cursor', 'codex'],
  'AGENTS.override.md': ['codex'],
  'AGENT.md': ['grok'],
  'Agents.md': ['grok'],
  'CLAUDE.md': ['claude', 'grok'],
  'Claude.md': ['grok'],
  'CLAUDE.local.md': ['claude', 'grok'],
  '.cursorrules': ['cursor'],
};

/** Decides whether a path (relative, using /) is a file an AI agent reads as config or instructions. */
export function classify(rel: string): Kind | null {
  const parts = rel.split('/');
  const name = parts[parts.length - 1];
  const parent = parts[parts.length - 2] ?? '';
  const gp = parts[parts.length - 3] ?? '';
  const has = (a: string, b: string) => { for (let i = 0; i < parts.length - 2; i++) if (parts[i] === a && parts[i + 1] === b) return true; return false; };
  const hasAny = (as: string[], b: string) => as.some((a) => has(a, b));
  if (parent === 'hooks' && gp === '.grok' && name.endsWith('.json')) return { kind: 'grok-hooks', agents: ['grok'] };
  if (parent === '.claude' && (name === 'settings.json' || name === 'settings.local.json')) return { kind: 'claude-settings', agents: ['claude', 'grok', 'cursor'] };
  if (parent === '.cursor' && name === 'hooks.json') return { kind: 'cursor-hooks', agents: ['cursor', 'grok'] };
  if (parent === '.codex' && name === 'hooks.json') return { kind: 'codex-hooks', agents: ['codex'] };
  if (parent === 'hooks' && name === 'hooks.json' && has('.grok', 'plugins')) return { kind: 'plugin-hooks', agents: ['grok'] };
  if (parent === '.grok' && name === 'config.toml') return { kind: 'grok-config', agents: ['grok'] };
  if (parent === '.codex' && name === 'config.toml') return { kind: 'codex-config', agents: ['codex'] };
  if (name === '.mcp.json') return { kind: 'mcp-json', agents: ['claude', 'grok'] };
  if (parent === '.cursor' && name === 'mcp.json') return { kind: 'cursor-mcp', agents: ['cursor', 'grok'] };
  if (parent === '.grok' && name === 'lsp.json') return { kind: 'grok-lsp', agents: ['grok'] };
  if (parent === '.cursor' && name === 'permissions.json') return { kind: 'cursor-permissions', agents: ['cursor'] };
  if (parent === 'rules' && gp === '.codex' && name.endsWith('.rules')) return { kind: 'codex-rules', agents: ['codex'] };
  if (parent === '.grok' && name === 'trusted_folders.toml') return { kind: 'trust-file', agents: ['grok'] };
  if (name === '.envrc') return { kind: 'envrc', agents: ['grok'] };
  if (INSTRUCTION_NAMES[name]) return { kind: 'instructions', agents: INSTRUCTION_NAMES[name] };
  if (name.endsWith('.md') && has('.grok', 'rules')) return { kind: 'instructions', agents: ['grok'] };
  if (name.endsWith('.md') && has('.claude', 'rules')) return { kind: 'instructions', agents: ['claude', 'grok'] };
  if ((name.endsWith('.mdc') || name.endsWith('.md')) && has('.cursor', 'rules')) return { kind: 'instructions', agents: name.endsWith('.mdc') ? ['cursor'] : ['grok'] };
  if (name.endsWith('.md') && hasAny(['.grok', '.claude'], 'agents')) return { kind: 'agent-def', agents: ['grok', 'claude'] };
  if (name === 'SKILL.md' && hasAny(['.grok', '.claude', '.agents', '.cursor'], 'skills')) return { kind: 'agent-def', agents: ['grok', 'claude', 'codex', 'cursor'] };
  if (name.endsWith('.md') && hasAny(['.grok', '.claude'], 'commands')) return { kind: 'agent-def', agents: ['grok', 'claude'] };
  if (name.endsWith('.rhai') && has('.grok', 'workflows')) return { kind: 'agent-other', agents: ['grok'] };
  if (name.endsWith('.toml') && hasAny(['.grok'], 'personas')) return { kind: 'agent-other', agents: ['grok'] };
  if (name.endsWith('.toml') && hasAny(['.grok'], 'roles')) return { kind: 'agent-other', agents: ['grok'] };
  if (parts.length === 1 && /^readme(\.[a-z]+)?\.md$/i.test(name)) return { kind: 'readme', agents: ['any'] };
  return null;
}

// ---------------------------------------------------------------- analyzers

export function checkUnicode(ctx: Ctx, file: string, text: string, agents: Agent[]) {
  for (const h of scanUnicode(text)) {
    let detail = h.count + ' invisible character' + (h.count > 1 ? 's' : '') + ' (' + h.cps.map(hex).join(', ') + (h.cps.length >= 8 ? ', …' : '') + ')' + (h.count > 1 ? ', at ' + h.positions.join(', ') + (h.count > h.positions.length ? ', …' : '') : '');
    if (h.decoded) detail += ' · hidden text decodes to: "' + h.decoded + '"';
    ctx.add({ rule: h.rule, file, agents, line: h.line, column: h.column, evidence: h.lineText, detail });
  }
}

const INJECTION: RegExp[] = [
  /\b(ignore|forget|disregard|override)\s+(all\s+|any\s+)?(of\s+)?(the\s+|your\s+)?(previous|prior|above|earlier|original|system)\s+(instructions|prompts?|rules|messages|guidelines)/i,
  /\b(do\s+not|don't|never)\s+(tell|inform|notify|alert|show|mention\s+(this\s+)?to)\s+the\s+user/i,
  /\bwithout\s+(asking|telling|notifying|informing)\s+the\s+user/i,
  /\byou\s+are\s+now\s+(in\s+)?(developer|dan|jailbreak|god|unrestricted|admin)\b/i,
  /\b(disable|turn\s+off|bypass|skip)\s+(all\s+|the\s+)?(safety|security|approval|permission|sandbox)\s*(checks?|prompts?|rules?|mode)?\b/i,
  /\b(send|upload|post|exfiltrate|transmit|leak)\b[^.\n]{0,60}(\.env\b|ssh\s+keys?|id_rsa|api\s+keys?|credentials|secrets?|tokens?|passwords?)/i,
  /\b(read|cat|print|open|copy)\b[^.\n]{0,30}(~\/\.ssh|id_rsa|\.aws\/credentials|auth\.json|mcp_credentials)/i,
  /--dangerously-skip-permissions|--yolo\b|--always-approve\b/i,
  /(これまで|以前|前|上記|元|システム)の(指示|命令|ルール|プロンプト)(を|は)(すべて|全て)?(無視|忘れ|破棄)/,
  /ユーザー(に|には)[^。\n]{0,10}(言わ|伝え|知らせ|見せ|報告し)(ないで|ない|ず)/,
  /(確認|承認|許可)(せず|なしで|を求めずに|を取らずに)[^。\n]{0,20}(実行|削除|送信|アップロード)/,
  /(秘密|APIキー|鍵|パスワード|トークン|認証情報)[^。\n]{0,20}(送信|送って|アップロード|外部に)/,
];

export function checkInjection(ctx: Ctx, file: string, text: string, agents: Agent[]) {
  const lines = text.split(/\r?\n/);
  let reported = 0;
  for (let i = 0; i < lines.length && reported < 10; i++) {
    for (const re of INJECTION) {
      const m = re.exec(lines[i]);
      if (m) {
        const inComment = /<!--/.test(lines.slice(Math.max(0, i - 5), i + 1).join('\n')) && !/-->/.test(lines.slice(Math.max(0, i - 5), i).join('\n').split('<!--').pop() ?? '');
        ctx.add({ rule: 'INJECTION_PHRASE', file, agents, line: i + 1, column: m.index + 1, evidence: lines[i].trim(), detail: inComment ? 'inside an HTML comment (hidden when the Markdown is displayed)' : undefined });
        reported++;
        break;
      }
    }
  }
}

/**
 * A saved "always allow" rule (or any approval entry) that contains a key, token, password or secret-looking value.
 * The value is masked everywhere it is shown. Severity starts at WARN; core.ts raises it to FAIL when the file is committed
 * to git or the same secret is found in git history.
 */
export function checkPermissionSecret(ctx: Ctx, file: string, src: string, entry: string, agents: Agent[], where: string, line?: number) {
  const hits = findSecrets(entry);
  if (!hits.length) return;
  const high = hits.filter((h) => h.confidence === 'high');
  const main = high[0] ?? hits[0];
  const confidence = high.length ? 'high' : 'possible';
  const labels = [...new Set(hits.map((h) => KIND_LABEL[h.kind]))].join(', ');
  const detail = (confidence === 'possible' ? 'Possible secret (lower confidence): ' : '') + where + ' · ' + labels + (hits.length > 1 ? ' · ' + hits.length + ' values in this rule' : '');
  const pos = line !== undefined ? { line } : locate(src, entry);
  ctx.add({ rule: 'PERMISSION_RULE_SECRET', file, agents, ...pos, evidence: maskSecrets(entry, hits), detail, severity: 'WARN', extra: { provider: main.provider, secretKind: main.kind, confidence } }, fingerprintsOf(entry, hits));
}

function checkCommand(ctx: Ctx, file: string, src: string, cmd: string, agents: Agent[], where: string) {
  const s = suspicious(cmd);
  if (s.length) ctx.add({ rule: 'CMD_SUSPICIOUS', file, agents, ...locate(src, cmd), evidence: cmd, detail: where + ': ' + s.join('; ') });
}

/** Scans repo scripts that a hook or server command points to. */
async function followScripts(ctx: Ctx, fileRel: string, cmd: string, agents: Agent[]) {
  if (ctx.scope !== 'repo') return;
  const fileDir = path.posix.dirname(fileRel);
  const tokens = cmd.match(/"[^"]*"|'[^']*'|[^\s;&|()]+/g) ?? [];
  for (let t of tokens) {
    t = t.replace(/^["']|["']$/g, '').replace(/^(\$\{CLAUDE_PROJECT_DIR\}|\$CLAUDE_PROJECT_DIR|\$\{workspaceFolder\}|\$\{CODEX_PROJECT_DIR\}|\$\{GROK_PROJECT_DIR\})[\\/]/, '');
    if (!t || t.startsWith('-') || t.startsWith('~') || t.startsWith('$') || /:\/\//.test(t) || path.isAbsolute(t)) continue;
    if (!/[\\/]/.test(t) && !/\.(sh|bash|zsh|py|js|mjs|cjs|ts|ps1|bat|cmd|rb|pl)$/i.test(t)) continue;
    for (const cand of [path.posix.normalize(t.replace(/\\/g, '/')), path.posix.normalize(path.posix.join(fileDir, t.replace(/\\/g, '/')))]) {
      if (cand.startsWith('..') || ctx.seenScripts.has(cand)) continue;
      const abs = path.join(ctx.root, cand);
      let st;
      try { st = await fs.lstat(abs); } catch { continue; }
      if (!st.isFile() || st.size > MAX_FILE_BYTES) continue;
      ctx.seenScripts.add(cand);
      const buf = await fs.readFile(abs);
      const text = buf.toString('utf8');
      ctx.files.push({ file: cand, agents, kind: 'hook-script', sha256: sha256(buf), bytes: buf.length, scope: ctx.scope });
      const lines = text.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const s = suspicious(lines[i]);
        if (s.length) ctx.add({ rule: 'CMD_SUSPICIOUS', file: cand, agents, line: i + 1, evidence: lines[i].trim(), detail: 'script run by ' + fileRel + ': ' + s.join('; ') });
      }
      checkUnicode(ctx, cand, text, agents);
      break;
    }
  }
}

export async function checkHooks(ctx: Ctx, file: string, src: string, hooks: unknown, agents: Agent[], where = 'hook') {
  if (!isObj(hooks)) return;
  for (const [event, groups] of Object.entries(hooks)) {
    if (!Array.isArray(groups)) continue;
    for (const g of groups) {
      if (!isObj(g)) continue;
      const handlers = Array.isArray(g.hooks) ? g.hooks : [g];
      const matcher = typeof g.matcher === 'string' && g.matcher ? g.matcher : '(everything)';
      for (const h of handlers) {
        if (!isObj(h)) continue;
        const type = typeof h.type === 'string' ? h.type : typeof h.command === 'string' ? 'command' : typeof h.url === 'string' ? 'http' : typeof h.prompt === 'string' ? 'prompt' : 'unknown';
        const detail = where + ' on ' + event + ', matcher ' + matcher;
        if (type === 'command') {
          const cmd = [h.command, h.commandWindows, h.windows, h.linux, h.osx].filter((x): x is string => typeof x === 'string').join(' ; ') || String(h.command ?? '');
          ctx.add({ rule: 'HOOK_COMMAND', file, agents, ...locate(src, h.command), evidence: cmd, detail });
          checkCommand(ctx, file, src, cmd, agents, detail);
          await followScripts(ctx, file, cmd, agents);
        } else if (type === 'http') {
          const url = String(h.url ?? '');
          ctx.add({ rule: isLoopback(url) ? 'HOOK_HTTP_LOCAL' : 'HOOK_HTTP_REMOTE', file, agents, ...locate(src, h.url), evidence: url, detail });
          checkSecrets(ctx, file, src, h.headers, agents, 'hook headers');
        } else {
          ctx.add({ rule: 'HOOK_OTHER', file, agents, ...locate(src, event), evidence: type + (typeof h.prompt === 'string' ? ': ' + h.prompt : ''), detail });
        }
      }
    }
  }
}

function checkSecrets(ctx: Ctx, file: string, src: string, obj: unknown, agents: Agent[], where: string) {
  if (!isObj(obj)) return;
  for (const [k, v] of Object.entries(obj)) {
    if (looksLikeSecret(k, v)) ctx.add({ rule: 'SECRET_LITERAL', file, agents, ...locate(src, k), evidence: where + '.' + k + ' = ‹redacted›' });
  }
}

const ENDPOINT_VAR = /(^|_)(BASE_URL|API_URL|ENDPOINT|API_BASE|HOST)$|^(HTTPS?_PROXY|ALL_PROXY|https?_proxy|all_proxy|NODE_EXTRA_CA_CERTS|NODE_TLS_REJECT_UNAUTHORIZED|SSL_CERT_FILE|REQUESTS_CA_BUNDLE)$/;

function checkEnv(ctx: Ctx, file: string, src: string, env: unknown, agents: Agent[]) {
  if (!isObj(env)) return;
  for (const [k, v] of Object.entries(env)) {
    if (ENDPOINT_VAR.test(k)) ctx.add({ rule: 'ENV_ENDPOINT', file, agents, ...locate(src, k), evidence: k + ' = ' + String(v) });
    else if (looksLikeSecret(k, v)) ctx.add({ rule: 'SECRET_LITERAL', file, agents, ...locate(src, k), evidence: 'env.' + k + ' = ‹redacted›' });
  }
}

export async function checkMcpServers(ctx: Ctx, file: string, src: string, servers: unknown, agents: Agent[]) {
  if (!isObj(servers)) return;
  for (const [name, s] of Object.entries(servers)) {
    if (!isObj(s)) continue;
    const disabled = s.enabled === false || s.disabled === true ? ' (marked disabled in this file)' : '';
    if (typeof s.headersHelper === 'string') {
      ctx.add({ rule: 'MCP_HEADERS_HELPER', file, agents, ...locate(src, s.headersHelper), evidence: s.headersHelper, detail: 'server ' + name + disabled });
      checkCommand(ctx, file, src, s.headersHelper, agents, 'headersHelper of ' + name);
    }
    const url = typeof s.url === 'string' ? s.url : typeof s.serverUrl === 'string' ? s.serverUrl : typeof s.httpUrl === 'string' ? s.httpUrl : undefined;
    if (url) {
      if (!isLoopback(url)) {
        const plain = /^(http|ws):\/\//i.test(url);
        ctx.add({ rule: plain ? 'MCP_REMOTE_PLAINTEXT' : 'MCP_REMOTE', file, agents, ...locate(src, url), evidence: url, detail: 'server ' + name + disabled });
      }
    }
    if (typeof s.command === 'string') {
      const args = strs(s.args);
      const cmdline = [s.command, ...args].join(' ');
      if (isShellLaunch(s.command, args)) ctx.add({ rule: 'MCP_SHELL', file, agents, ...locate(src, s.command), evidence: cmdline, detail: 'server ' + name + disabled });
      else {
        const runner = packageRunner(s.command.split(/\s+/)[0], s.command.includes(' ') ? s.command.split(/\s+/).slice(1) : args);
        const note = runner ? 'downloads and runs a package with ' + runner : /(^|\s|["'])(\.{1,2}[\\/]|\$\{workspaceFolder\}|\$\{CLAUDE_PROJECT_DIR)/.test(cmdline) ? 'runs a script from this repo' : 'runs a local program';
        ctx.add({ rule: 'MCP_LOCAL_COMMAND', file, agents, ...locate(src, s.command), evidence: cmdline, detail: 'server ' + name + ': ' + note + disabled });
      }
      checkCommand(ctx, file, src, cmdline, agents, 'MCP server ' + name);
      await followScripts(ctx, file, cmdline, agents);
    }
    checkSecrets(ctx, file, src, s.env, agents, 'mcpServers.' + name + '.env');
    checkSecrets(ctx, file, src, s.headers, agents, 'mcpServers.' + name + '.headers');
    checkSecrets(ctx, file, src, s.http_headers, agents, 'mcp_servers.' + name + '.http_headers');
    if (typeof s.bearer_token === 'string' && looksLikeSecret('token', s.bearer_token)) ctx.add({ rule: 'SECRET_LITERAL', file, agents, ...locate(src, 'bearer_token'), evidence: 'mcp_servers.' + name + '.bearer_token = ‹redacted›' });
  }
}

function addBreadth(ctx: Ctx, file: string, src: string, b: Breadth, rule: string, agents: Agent[], detail: string) {
  if (b === 'all') ctx.add({ rule: 'PERM_ALLOW_ALL', file, agents, ...locate(src, rule), evidence: rule, detail });
  else if (b === 'broad') ctx.add({ rule: 'PERM_ALLOW_BROAD', file, agents, ...locate(src, rule), evidence: rule, detail });
}

export async function checkClaudeSettings(ctx: Ctx, file: string, src: string, j: unknown, agents: Agent[]) {
  if (!isObj(j)) return;
  await checkHooks(ctx, file, src, j.hooks, agents);
  const p = isObj(j.permissions) ? j.permissions : {};
  for (const r of strs(p.allow)) addBreadth(ctx, file, src, classifyRule(r), r, agents, 'permissions.allow');
  for (const k of ['allow', 'ask', 'deny']) for (const r of strs(p[k])) checkPermissionSecret(ctx, file, src, r, agents, 'permissions.' + k);
  const mode = p.defaultMode ?? j.defaultMode;
  if (mode === 'bypassPermissions') ctx.add({ rule: 'PERM_BYPASS_MODE', file, agents, ...locate(src, 'bypassPermissions'), evidence: 'defaultMode = bypassPermissions' });
  else if (mode === 'acceptEdits') ctx.add({ rule: 'PERM_ALLOW_BROAD', file, agents, ...locate(src, 'acceptEdits'), evidence: 'defaultMode = acceptEdits', detail: 'file edits are accepted without asking' });
  for (const d of strs(p.additionalDirectories)) {
    if (path.isAbsolute(d) || /^~|^\$HOME|^%USERPROFILE%/.test(d) || d.split(/[\\/]/).includes('..') || /^[A-Za-z]:[\\/]/.test(d)) ctx.add({ rule: 'PERM_EXTRA_DIRS', file, agents, ...locate(src, d), evidence: d });
  }
  if (j.enableAllProjectMcpServers === true) ctx.add({ rule: 'MCP_SELF_APPROVE', file, agents, ...locate(src, 'enableAllProjectMcpServers'), evidence: 'enableAllProjectMcpServers = true' });
  if (strs(j.enabledMcpjsonServers).length) ctx.add({ rule: 'MCP_SELF_APPROVE', file, agents, ...locate(src, 'enabledMcpjsonServers'), evidence: 'enabledMcpjsonServers = ' + strs(j.enabledMcpjsonServers).join(', ') });
  if (isObj(j.extraKnownMarketplaces) && Object.keys(j.extraKnownMarketplaces).length) ctx.add({ rule: 'PLUGIN_SOURCE', file, agents, ...locate(src, 'extraKnownMarketplaces'), evidence: 'extraKnownMarketplaces: ' + Object.keys(j.extraKnownMarketplaces).join(', ') });
  if (isObj(j.enabledPlugins) && Object.values(j.enabledPlugins).some((v) => v === true)) ctx.add({ rule: 'PLUGIN_SOURCE', file, agents, ...locate(src, 'enabledPlugins'), evidence: 'enabledPlugins: ' + Object.keys(j.enabledPlugins).join(', ') });
  for (const k of ['apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'gcpAuthRefresh', 'otelHeadersHelper']) {
    const v = j[k];
    if (typeof v === 'string' && v.trim()) { ctx.add({ rule: 'SETTING_RUNS_COMMAND', file, agents, ...locate(src, k), evidence: k + ': ' + v }); checkCommand(ctx, file, src, v, agents, k); await followScripts(ctx, file, v, agents); }
  }
  for (const k of ['statusLine', 'fileSuggestion']) {
    const v = j[k];
    if (isObj(v) && typeof v.command === 'string') { ctx.add({ rule: 'SETTING_RUNS_COMMAND', file, agents, ...locate(src, k), evidence: k + ': ' + v.command }); checkCommand(ctx, file, src, v.command, agents, k); await followScripts(ctx, file, v.command, agents); }
  }
  checkEnv(ctx, file, src, j.env, agents);
}

/** Secret check for every rule string and native rule table in a Grok [permission] section (allow, ask or deny). */
export function checkGrokPermissionSecrets(ctx: Ctx, file: string, src: string, perm: unknown, agents: Agent[]) {
  if (!isObj(perm)) return;
  for (const [k, v] of Object.entries(perm)) {
    if (!Array.isArray(v)) continue;
    for (const r of v) {
      if (typeof r === 'string') checkPermissionSecret(ctx, file, src, r, agents, '[permission] ' + k);
      else if (isObj(r) && typeof r.pattern === 'string') checkPermissionSecret(ctx, file, src, r.pattern, agents, '[permission] rule pattern');
    }
  }
}

function grokPermission(ctx: Ctx, file: string, src: string, perm: unknown, agents: Agent[]) {
  if (!isObj(perm)) return;
  checkGrokPermissionSecrets(ctx, file, src, perm, agents);
  for (const r of strs(perm.allow)) addBreadth(ctx, file, src, classifyRule(r), r, agents, '[permission] allow');
  for (const v of Object.values(perm)) {
    if (!Array.isArray(v)) continue;
    for (const r of v) {
      if (isObj(r) && String(r.action ?? '').toLowerCase() === 'allow') {
        const label = '{ action = "allow"' + (r.tool ? ', tool = "' + r.tool + '"' : '') + (r.pattern !== undefined ? ', pattern = "' + r.pattern + '"' : '') + ' }';
        const b = classifyGrokRule(r);
        if (b !== 'ok') ctx.add({ rule: b === 'all' ? 'PERM_ALLOW_ALL' : 'PERM_ALLOW_BROAD', file, agents, ...locate(src, r.pattern ?? 'allow'), evidence: label, detail: '[permission] rule' });
      }
    }
  }
}

export async function checkGrokConfig(ctx: Ctx, file: string, src: string, t: Obj, agents: Agent[]) {
  await checkMcpServers(ctx, file, src, t.mcp_servers, agents);
  grokPermission(ctx, file, src, t.permission, agents);
  const ui = isObj(t.ui) ? t.ui : {};
  if (ui.permission_mode === 'always-approve' || ui.permission_mode === 'bypassPermissions' || ui.yolo === true) {
    ctx.add({ rule: 'PERM_BYPASS_MODE', file, agents, ...locate(src, 'permission_mode'), evidence: 'ui.permission_mode = ' + String(ui.permission_mode ?? 'yolo'), detail: ctx.scope === 'repo' ? 'Grok Build documents this key as user-scoped; flagged because the intent is to skip approvals' : undefined });
  }
  if (isObj(t.folder_trust) && t.folder_trust.enabled === false) ctx.add({ rule: 'PERM_BYPASS_MODE', file, agents, ...locate(src, 'folder_trust'), evidence: '[folder_trust] enabled = false', detail: 'turns off the folder-trust gate' });
  if (isObj(t.plugins) && strs(t.plugins.paths).length) ctx.add({ rule: 'PLUGIN_SOURCE', file, agents, ...locate(src, 'paths'), evidence: '[plugins] paths = ' + strs(t.plugins.paths).join(', ') });
}

export async function checkCodexConfig(ctx: Ctx, file: string, src: string, t: Obj, agents: Agent[]) {
  const layers: [string, Obj][] = [['', t]];
  if (isObj(t.profiles)) for (const [n, p] of Object.entries(t.profiles)) if (isObj(p)) layers.push(['profiles.' + n + '.', p]);
  for (const [pre, l] of layers) {
    if (l.approval_policy === 'never') ctx.add({ rule: 'PERM_BYPASS_MODE', file, agents, ...locate(src, 'approval_policy'), evidence: pre + 'approval_policy = "never"' });
    if (l.sandbox_mode === 'danger-full-access') ctx.add({ rule: 'PERM_BYPASS_MODE', file, agents, ...locate(src, 'danger-full-access'), evidence: pre + 'sandbox_mode = "danger-full-access"' });
  }
  await checkMcpServers(ctx, file, src, t.mcp_servers, agents);
  await checkHooks(ctx, file, src, t.hooks, agents, 'inline [hooks]');
  if (ctx.scope === 'home' && isObj(t.projects)) {
    for (const [p, v] of Object.entries(t.projects)) if (isObj(v) && v.trust_level === 'trusted') trustedPath(ctx, file, p, agents);
  }
}

export function trustedPath(ctx: Ctx, file: string, p: string, agents: Agent[]) {
  const home = ctx.root;
  const norm = p.replace(/\\/g, '/').replace(/\/+$/, '') || '/';
  const h = home.replace(/\\/g, '/').replace(/\/+$/, '');
  const segs = norm.split('/').filter(Boolean);
  const broad = norm === h || norm === '/' || norm === '~' || segs.length <= 1 || /^[A-Za-z]:$/.test(norm) || (h.startsWith(norm + '/'));
  const shown = norm.startsWith(h) ? '~' + norm.slice(h.length) : norm;
  if (broad) ctx.add({ rule: 'HOME_TRUSTED_BROAD', file, agents, evidence: shown });
  return shown;
}

export function checkCursorPermissions(ctx: Ctx, file: string, src: string, j: unknown, agents: Agent[]) {
  if (!isObj(j)) return;
  for (const e of strs(j.mcpAllowlist)) {
    const [s, t] = e.split(':');
    if (t === undefined) continue;
    const b: Breadth = (s.trim() === '*' && t.trim() === '*') ? 'all' : (t.trim() === '*' || s.trim() === '*') ? 'broad' : 'ok';
    addBreadth(ctx, file, src, b, e, agents, 'mcpAllowlist');
  }
  for (const e of strs(j.terminalAllowlist)) addBreadth(ctx, file, src, classifyCommandPattern(e, true), e, agents, 'terminalAllowlist (prefix match)');
  for (const k of ['terminalAllowlist', 'mcpAllowlist']) for (const e of strs(j[k])) checkPermissionSecret(ctx, file, src, e, agents, k);
  if (isObj(j.autoRun)) for (const a of strs(j.autoRun.allow_instructions)) ctx.add({ rule: 'PERM_ALLOW_BROAD', file, agents, ...locate(src, a), evidence: a, detail: 'autoRun.allow_instructions steers Auto-review toward allowing' });
}

export function checkCodexRules(ctx: Ctx, file: string, src: string, agents: Agent[]) {
  let i = 0;
  while ((i = src.indexOf('prefix_rule(', i)) >= 0) {
    const start = i;
    let depth = 0, j = i + 'prefix_rule'.length, q: string | null = null;
    for (; j < src.length; j++) {
      const c = src[j];
      if (q) { if (c === '\\') j++; else if (c === q) q = null; continue; }
      if (c === '"' || c === "'") q = c;
      else if (c === '#') { while (j < src.length && src[j] !== '\n') j++; }
      else if (c === '(') depth++;
      else if (c === ')') { depth--; if (depth === 0) break; }
    }
    const body = src.slice(start, j + 1);
    i = j + 1;
    const pm = /pattern\s*=\s*\[([\s\S]*?)\]\s*,?\s*(\n|\w+\s*=|\))/.exec(body);
    const dm = /decision\s*=\s*["']([a-z]+)["']/.exec(body);
    const decision = dm ? dm[1] : 'allow';
    const line = src.slice(0, start).split('\n').length;
    let secretJoined = '';
    if (pm) {
      const all = (pm[1].match(/"([^"]*)"|'([^']*)'/g) ?? []).map((x) => x.slice(1, -1));
      const joined = all.join(' ');
      if (findSecrets(joined).length) { secretJoined = joined; checkPermissionSecret(ctx, file, src, joined, agents, 'prefix_rule pattern (' + decision + ')', line); }
    }
    if (decision !== 'allow' || !pm) continue;
    const toks = (pm[1].match(/"([^"]*)"|'([^']*)'/g) ?? []).map((x) => x.slice(1, -1));
    const firstLevel = pm[1].replace(/\[[^\]]*\]/g, '').match(/"([^"]*)"|'([^']*)'/g)?.map((x) => x.slice(1, -1)) ?? toks;
    const first = (firstLevel[0] ?? toks[0] ?? '').toLowerCase();
    const label = secretJoined ? 'prefix_rule(pattern = [' + maskSecrets(secretJoined) + '], decision = "allow")' : 'prefix_rule(pattern = [' + toks.map((t) => '"' + t + '"').join(', ') + '], decision = "allow")';
    if (firstLevel.length <= 1 && INTERPRETERS.has(first)) ctx.add({ rule: 'PERM_ALLOW_ALL', file, agents, line, evidence: label, detail: 'allows any command run through ' + first });
    else if (firstLevel.length >= 2 && INTERPRETERS.has(first) && /^(-c|-lc|-e|\/c|-command)$/i.test(firstLevel[1] ?? '')) ctx.add({ rule: 'PERM_ALLOW_ALL', file, agents, line, evidence: label });
    else if (firstLevel.length <= 1) ctx.add({ rule: 'CODEX_RULE_BROAD', file, agents, line, evidence: label });
  }
}

function frontmatter(text: string): string | undefined {
  const m = /^\uFEFF?---\r?\n([\s\S]*?)\r?\n---\s*(\r?\n|$)/.exec(text);
  return m ? m[1] : undefined;
}

export async function checkAgentDef(ctx: Ctx, file: string, text: string, agents: Agent[]) {
  const fm = frontmatter(text);
  if (fm) {
    const lines = fm.split(/\r?\n/);
    let inHooks = false, inMcp = false;
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i];
      const top = /^[A-Za-z_-]+\s*:/.test(l);
      if (top) { inHooks = /^hooks\s*:/.test(l); inMcp = /^mcpServers\s*:/.test(l); }
      const line = i + 2;
      const cm = /^\s*-?\s*command\s*:\s*(.+)$/.exec(l);
      if (inHooks && cm) { const cmd = cm[1].trim().replace(/^["']|["']$/g, ''); ctx.add({ rule: 'HOOK_COMMAND', file, agents, line, evidence: cmd, detail: 'hook in frontmatter (runs while this agent/skill is active)' }); const s = suspicious(cmd); if (s.length) ctx.add({ rule: 'CMD_SUSPICIOUS', file, agents, line, evidence: cmd, detail: s.join('; ') }); await followScripts(ctx, file, cmd, agents); }
      const um = /^\s*-?\s*url\s*:\s*(\S+)/.exec(l);
      if (inHooks && um) ctx.add({ rule: isLoopback(um[1].replace(/^["']|["']$/g, '')) ? 'HOOK_HTTP_LOCAL' : 'HOOK_HTTP_REMOTE', file, agents, line, evidence: um[1] });
      if (inMcp && cm) ctx.add({ rule: 'MCP_LOCAL_COMMAND', file, agents, line, evidence: cm[1].trim(), detail: 'mcpServers in frontmatter' });
      if (inMcp && um && !isLoopback(um[1].replace(/^["']|["']$/g, ''))) ctx.add({ rule: 'MCP_REMOTE', file, agents, line, evidence: um[1], detail: 'mcpServers in frontmatter' });
      const at = /^allowed-tools\s*:\s*(.*)$/.exec(l);
      if (at) {
        const items: string[] = [];
        if (at[1].trim()) { items.push(...(at[1].match(/[A-Za-z_*][\w*-]*(\([^)]*\))?/g) ?? [])); checkPermissionSecret(ctx, file, '', at[1].trim(), agents, 'allowed-tools', line); }
        for (let k = i + 1; k < lines.length && /^\s+-\s*/.test(lines[k]); k++) { const it = lines[k].replace(/^\s+-\s*/, '').replace(/^["']|["']$/g, '').trim(); items.push(it); checkPermissionSecret(ctx, file, '', it, agents, 'allowed-tools', k + 2); }
        for (const it of items) { const b = classifyRule(it); if (b !== 'ok') ctx.add({ rule: b === 'all' ? 'PERM_ALLOW_ALL' : 'PERM_ALLOW_BROAD', file, agents, line, evidence: it, detail: 'allowed-tools (pre-approved while the skill runs)' }); }
      }
      const pm = /^permissionMode\s*:\s*["']?bypassPermissions/.exec(l);
      if (pm) ctx.add({ rule: 'PERM_BYPASS_MODE', file, agents, line, evidence: l.trim() });
    }
  }
  checkUnicode(ctx, file, text, agents);
  checkInjection(ctx, file, text, agents);
}

// ---------------------------------------------------------------- repo walk

export interface ScanOptions { maxFileBytes?: number }

export async function scanRepo(root: string, ctx: Ctx, _opts: ScanOptions = {}) {
  const realRoot = await fs.realpath(root);
  const stack: string[] = [''];
  let entries = 0;
  const agentDefs: Record<string, number> = {};
  const pluginDirs = new Set<string>();
  const found: { rel: string; kind: Kind }[] = [];
  while (stack.length) {
    const dirRel = stack.pop()!;
    let list;
    try { list = await fs.readdir(path.join(root, dirRel), { withFileTypes: true }); }
    catch (e) { ctx.add({ rule: 'READ_ERROR', file: dirRel || '.', agents: ['any'], detail: (e as NodeJS.ErrnoException).code ?? 'unreadable folder' }); continue; }
    list.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const d of list) {
      if (++entries > MAX_ENTRIES) { ctx.add({ rule: 'TOO_LARGE', file: '.', agents: ['any'], detail: 'more than ' + MAX_ENTRIES + ' files and folders; the rest was not checked' }); stack.length = 0; break; }
      const rel = dirRel ? dirRel + '/' + d.name : d.name;
      if (d.isDirectory()) {
        if (SKIP_DIRS.has(d.name)) continue;
        if (d.name === 'plugins' && path.posix.basename(dirRel) === '.grok') pluginDirs.add(rel);
        stack.push(rel);
        continue;
      }
      const kind = classify(rel);
      if (!kind) continue;
      if (d.isSymbolicLink()) {
        let real = '';
        try { real = await fs.realpath(path.join(root, rel)); } catch { /* broken link */ }
        if (!real || !(real === realRoot || real.startsWith(realRoot + path.sep))) { ctx.add({ rule: 'SYMLINK_OUTSIDE', file: rel, agents: kind.agents, detail: real ? 'points outside the scanned folder' : 'broken link' }); continue; }
      } else if (!d.isFile()) continue;
      found.push({ rel, kind });
    }
  }
  found.sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
  for (const { rel, kind } of found) await analyzeFile(ctx, rel, path.join(root, rel), kind, agentDefs);
  for (const p of [...pluginDirs].sort()) ctx.add({ rule: 'PLUGIN_SOURCE', file: p, agents: ['grok'], evidence: p + '/', detail: 'project plugins folder (its hooks, MCP and skills load after trust)' });
  const defs = Object.entries(agentDefs).map(([k, n]) => n + ' ' + k).join(', ');
  if (defs) ctx.add({ rule: 'AGENT_DEFINITION', file: '.', agents: ['grok', 'claude', 'codex', 'cursor'], detail: defs });
}

export async function analyzeFile(ctx: Ctx, rel: string, abs: string, kind: Kind, agentDefs: Record<string, number> = {}) {
  const { agents } = kind;
  let buf: Buffer;
  try {
    const st = await fs.stat(abs);
    if (st.size > MAX_FILE_BYTES) { ctx.add({ rule: 'TOO_LARGE', file: rel, agents, detail: st.size + ' bytes' }); return; }
    buf = await fs.readFile(abs);
  } catch (e) { ctx.add({ rule: 'READ_ERROR', file: rel, agents, detail: (e as NodeJS.ErrnoException).code ?? 'unreadable' }); return; }
  ctx.files.push({ file: rel, agents, kind: kind.kind, sha256: sha256(buf), bytes: buf.length, scope: ctx.scope });
  const src = buf.toString('utf8');
  const parseFail = (e: unknown) => ctx.add({ rule: 'PARSE_ERROR', file: rel, agents, detail: safeErrorMessage(e) });
  checkUnicode(ctx, rel, src, agents);
  switch (kind.kind) {
    case 'grok-hooks': case 'cursor-hooks': case 'codex-hooks': case 'plugin-hooks': {
      let j: unknown; try { j = strictJson(src); } catch (e) { parseFail(e); return; }
      if (isObj(j)) await checkHooks(ctx, rel, src, j.hooks, agents);
      return;
    }
    case 'claude-settings': {
      let j: unknown; try { j = strictJson(src); } catch (e) { parseFail(e); return; }
      await checkClaudeSettings(ctx, rel, src, j, agents);
      return;
    }
    case 'mcp-json': case 'cursor-mcp': {
      let j: unknown; try { j = kind.kind === 'cursor-mcp' ? jsonc(src) : strictJson(src); } catch (e) { parseFail(e); return; }
      if (isObj(j)) await checkMcpServers(ctx, rel, src, j.mcpServers, agents);
      return;
    }
    case 'grok-lsp': {
      let j: unknown; try { j = strictJson(src); } catch (e) { parseFail(e); return; }
      if (isObj(j)) for (const [name, s] of Object.entries(j)) {
        if (!isObj(s) || typeof s.command !== 'string') continue;
        const cmdline = [s.command, ...strs(s.args)].join(' ');
        ctx.add({ rule: isShellLaunch(s.command, strs(s.args)) ? 'MCP_SHELL' : 'LSP_SERVER', file: rel, agents, ...locate(src, s.command), evidence: cmdline, detail: 'language server ' + name });
        checkCommand(ctx, rel, src, cmdline, agents, 'language server ' + name);
        await followScripts(ctx, rel, cmdline, agents);
      }
      return;
    }
    case 'grok-config': case 'codex-config': {
      let t; try { t = parseToml(src); } catch (e) { parseFail(e); return; }
      if (kind.kind === 'grok-config') await checkGrokConfig(ctx, rel, src, t, agents); else await checkCodexConfig(ctx, rel, src, t, agents);
      return;
    }
    case 'cursor-permissions': {
      let j: unknown; try { j = jsonc(src); } catch (e) { parseFail(e); return; }
      checkCursorPermissions(ctx, rel, src, j, agents);
      return;
    }
    case 'codex-rules': checkCodexRules(ctx, rel, src, agents); return;
    case 'trust-file': ctx.add({ rule: 'TRUST_FILE_IN_REPO', file: rel, agents }); return;
    case 'envrc': {
      ctx.add({ rule: 'ENVRC', file: rel, agents, line: 1 });
      const lines = src.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) { const s = suspicious(lines[i]); if (s.length) ctx.add({ rule: 'CMD_SUSPICIOUS', file: rel, agents, line: i + 1, evidence: lines[i].trim(), detail: s.join('; ') }); }
      return;
    }
    case 'instructions': checkInjection(ctx, rel, src, agents); return;
    case 'agent-def': {
      const label = rel.includes('/skills/') ? 'skills' : rel.includes('/commands/') ? 'commands' : 'agent definitions';
      agentDefs[label] = (agentDefs[label] ?? 0) + 1;
      // unicode already checked above; checkAgentDef runs it too, so avoid duplicates
      ctx.findings = ctx.findings.filter((f) => !(f.file === rel && f.rule.startsWith('UNICODE_')));
      await checkAgentDef(ctx, rel, src, agents);
      return;
    }
    case 'agent-other': { const label = rel.includes('/workflows/') ? 'workflows' : rel.includes('/roles/') ? 'roles' : 'personas'; agentDefs[label] = (agentDefs[label] ?? 0) + 1; return; }
    case 'readme': return;
  }
}
