import { promises as fs } from 'node:fs';
import path from 'node:path';
import type { Agent } from './types.js';
import { Ctx, sha256, checkCursorPermissions, checkCodexRules, trustedPath, locate, checkPermissionSecret, checkGrokPermissionSecrets } from './scan.js';
import { safeErrorMessage } from './commands.js';
import { parseToml } from './toml.js';
import { strictJson, jsonc } from './jsonc.js';
import { classifyRule, classifyCommandPattern, classifyGrokRule } from './perms.js';

/**
 * Files that can hold logins, keys or tokens. --audit-home refuses to open them,
 * whatever folder they are in. This list is enforced in code and tested.
 */
export const NEVER_OPEN = /^(auth\.json|mcp_credentials\.json|\.credentials\.json|credentials(\.json|\.toml)?|\.claude\.json|.*\.pem|.*\.key|.*\.p12|id_(rsa|ed25519|ecdsa|dsa).*|\.env(\..*)?|.*token.*|.*secret.*|.*cookie.*|keychain.*)$/i;

/** Every file --audit-home opened, for tests and for the report's file list. */
export const readLog: string[] = [];

async function safeRead(abs: string): Promise<Buffer> {
  if (NEVER_OPEN.test(path.basename(abs))) throw new Error('refused to open a credential file');
  readLog.push(abs);
  return fs.readFile(abs);
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);
const strs = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []);

async function load(ctx: Ctx, home: string, rel: string, agents: Agent[]): Promise<string | undefined> {
  const abs = path.join(home, ...rel.split('/'));
  try { const st = await fs.lstat(abs); if (!st.isFile()) return undefined; } catch { return undefined; }
  try {
    const buf = await safeRead(abs);
    ctx.files.push({ file: '~/' + rel, agents, kind: 'home-settings', sha256: sha256(buf), bytes: buf.length, scope: 'home' });
    return buf.toString('utf8');
  } catch (e) {
    ctx.add({ rule: 'READ_ERROR', file: '~/' + rel, agents, detail: (e as NodeJS.ErrnoException).code ?? 'unreadable' });
    return undefined;
  }
}

function parseFail(ctx: Ctx, file: string, agents: Agent[], e: unknown) {
  ctx.add({ rule: 'PARSE_ERROR', file, agents, detail: safeErrorMessage(e) });
}

function breadth(ctx: Ctx, file: string, src: string, b: string, label: string, agents: Agent[], detail: string) {
  if (b === 'all') ctx.add({ rule: 'PERM_ALLOW_ALL', file, agents, ...locate(src, label), evidence: label, detail });
  else if (b === 'broad') ctx.add({ rule: 'PERM_ALLOW_BROAD', file, agents, ...locate(src, label), evidence: label, detail });
}

/** Reads only settings files that store approvals and trust. Never opens login or credential files. */
export async function auditHome(home: string): Promise<Ctx> {
  const ctx = new Ctx(home, 'home');
  const G: Agent[] = ['grok'], C: Agent[] = ['claude'], CU: Agent[] = ['cursor'], X: Agent[] = ['codex'];

  // Grok Build: folder trust
  let src = await load(ctx, home, '.grok/trusted_folders.toml', G);
  if (src !== undefined) {
    try {
      const t = parseToml(src);
      if (isObj(t.folders)) for (const [p, v] of Object.entries(t.folders)) {
        if (!isObj(v) || v.trusted !== true) continue;
        const shown = trustedPath(ctx, '~/.grok/trusted_folders.toml', p, G);
        try { await fs.access(p); } catch { ctx.add({ rule: 'HOME_TRUSTED_MISSING', file: '~/.grok/trusted_folders.toml', agents: G, evidence: shown }); }
      }
    } catch (e) { parseFail(ctx, '~/.grok/trusted_folders.toml', G, e); }
  }

  // Grok Build: user config (only approval-related keys are looked at)
  src = await load(ctx, home, '.grok/config.toml', G);
  if (src !== undefined) {
    try {
      const t = parseToml(src);
      const f = '~/.grok/config.toml';
      if (isObj(t.permission)) {
        checkGrokPermissionSecrets(ctx, f, src, t.permission, G);
        for (const r of strs(t.permission.allow)) breadth(ctx, f, src, classifyRule(r), r, G, '[permission] allow');
        for (const v of Object.values(t.permission)) if (Array.isArray(v)) for (const r of v) if (isObj(r) && String(r.action ?? '').toLowerCase() === 'allow') {
          const label = '{ action = "allow"' + (r.tool ? ', tool = "' + r.tool + '"' : '') + (r.pattern !== undefined ? ', pattern = "' + r.pattern + '"' : '') + ' }';
          breadth(ctx, f, src, classifyGrokRule(r), label, G, '[permission] rule');
        }
      }
      const ui = isObj(t.ui) ? t.ui : {};
      if (ui.permission_mode === 'always-approve' || ui.yolo === true) ctx.add({ rule: 'PERM_BYPASS_MODE', file: f, agents: G, ...locate(src, 'permission_mode'), evidence: 'ui.permission_mode = ' + String(ui.permission_mode ?? 'yolo') });
      if (isObj(t.folder_trust) && t.folder_trust.enabled === false) ctx.add({ rule: 'PERM_BYPASS_MODE', file: f, agents: G, evidence: '[folder_trust] enabled = false', detail: 'every repo is treated as trusted' });
    } catch (e) { parseFail(ctx, '~/.grok/config.toml', G, e); }
  }

  // Grok Build: remembered "always allow" grants, one folder per project under ~/.grok/sessions
  const sess = path.join(home, '.grok', 'sessions');
  let dirs: import('node:fs').Dirent[] = [];
  try { dirs = await fs.readdir(sess, { withFileTypes: true }); } catch { /* none */ }
  dirs.sort((a, b) => (a.name < b.name ? -1 : 1));
  for (const d of dirs) {
    if (!d.isDirectory()) continue;
    let names: string[] = [];
    try { names = (await fs.readdir(path.join(sess, d.name))).filter((n) => /^permission(_[A-Za-z0-9_-]+)?\.toml$/.test(n)).sort(); } catch { continue; }
    let scopeName = d.name;
    try { scopeName = decodeURIComponent(d.name); } catch { /* keep */ }
    const h = home.replace(/\\/g, '/');
    scopeName = scopeName.replace(/\\/g, '/');
    if (scopeName.startsWith(h)) scopeName = '~' + scopeName.slice(h.length);
    for (const n of names) {
      const rel = '.grok/sessions/' + d.name + '/' + n;
      const s = await load(ctx, home, rel, G);
      if (s === undefined) continue;
      const f = '~/.grok/sessions/…/' + n;
      try {
        const t = parseToml(s);
        const detail = 'remembered grants for ' + scopeName;
        if (t.allow_bash_execute === true) ctx.add({ rule: 'PERM_ALLOW_ALL', file: f, agents: G, evidence: 'allow_bash_execute = true', detail });
        for (const g of strs(t.allowed_bash_globs)) breadth(ctx, f, s, classifyCommandPattern(g), g, G, detail + ' (glob)');
        for (const c of strs(t.allowed_bash_commands)) breadth(ctx, f, s, classifyCommandPattern(c, true), c, G, detail + ' (command prefix)');
        for (const [k, list] of [['allowed_bash_commands', t.allowed_bash_commands], ['allowed_bash_globs', t.allowed_bash_globs], ['disallowed_bash_commands', t.disallowed_bash_commands]] as const)
          for (const c of strs(list)) checkPermissionSecret(ctx, f, s, c, G, 'remembered grant ' + k + ' for ' + scopeName);
      } catch (e) { parseFail(ctx, f, G, e); }
    }
  }

  // Claude Code: user settings (permissions only)
  for (const n of ['settings.json', 'settings.local.json']) {
    const s = await load(ctx, home, '.claude/' + n, C);
    if (s === undefined) continue;
    const f = '~/.claude/' + n;
    try {
      const j = strictJson(s);
      if (!isObj(j)) continue;
      const p = isObj(j.permissions) ? j.permissions : {};
      for (const r of strs(p.allow)) breadth(ctx, f, s, classifyRule(r), r, C, 'permissions.allow');
      for (const k of ['allow', 'ask', 'deny']) for (const r of strs(p[k])) checkPermissionSecret(ctx, f, s, r, C, 'permissions.' + k);
      if ((p.defaultMode ?? j.defaultMode) === 'bypassPermissions') ctx.add({ rule: 'PERM_BYPASS_MODE', file: f, agents: C, evidence: 'defaultMode = bypassPermissions' });
    } catch (e) { parseFail(ctx, f, C, e); }
  }

  // Cursor / Agents Window
  src = await load(ctx, home, '.cursor/permissions.json', CU);
  if (src !== undefined) { try { checkCursorPermissions(ctx, '~/.cursor/permissions.json', src, jsonc(src), CU); } catch (e) { parseFail(ctx, '~/.cursor/permissions.json', CU, e); } }

  // Codex
  let rules: string[] = [];
  try { rules = (await fs.readdir(path.join(home, '.codex', 'rules'))).filter((n) => n.endsWith('.rules')).sort(); } catch { /* none */ }
  for (const n of rules) { const s = await load(ctx, home, '.codex/rules/' + n, X); if (s !== undefined) checkCodexRules(ctx, '~/.codex/rules/' + n, s, X); }
  src = await load(ctx, home, '.codex/config.toml', X);
  if (src !== undefined) {
    const f = '~/.codex/config.toml';
    try {
      const t = parseToml(src);
      if (t.approval_policy === 'never') ctx.add({ rule: 'PERM_BYPASS_MODE', file: f, agents: X, evidence: 'approval_policy = "never"' });
      if (t.sandbox_mode === 'danger-full-access') ctx.add({ rule: 'PERM_BYPASS_MODE', file: f, agents: X, evidence: 'sandbox_mode = "danger-full-access"' });
      if (isObj(t.projects)) for (const [p, v] of Object.entries(t.projects)) if (isObj(v) && v.trust_level === 'trusted') trustedPath(ctx, f, p, X);
    } catch (e) { parseFail(ctx, f, X, e); }
  }
  return ctx;
}
