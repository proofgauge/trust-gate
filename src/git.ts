import { spawn } from 'node:child_process';
import { StringDecoder } from 'node:string_decoder';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { classify } from './scan.js';
import { findSecrets, maskSecrets, fingerprint, type Provider, type SecretKind } from './secrets.js';

/**
 * Read-only git helpers. Only these git commands are ever started: rev-parse, ls-files, check-ignore, log.
 * Nothing is checked out, fetched, changed or deleted, and nothing goes online.
 */

const BASE = ['--no-pager', '-c', 'core.quotepath=false', '-c', 'core.fsmonitor=false', '-c', 'core.pager=cat'];
const DROP_ENV = ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_COMMON_DIR', 'GIT_EXTERNAL_DIFF', 'GIT_PREFIX', 'GIT_NAMESPACE'];

function gitEnv(): NodeJS.ProcessEnv {
  const e: NodeJS.ProcessEnv = { ...process.env };
  for (const k of DROP_ENV) delete e[k];
  return { ...e, GIT_OPTIONAL_LOCKS: '0', GIT_TERMINAL_PROMPT: '0', LC_ALL: 'C', GIT_PAGER: 'cat' };
}

export interface GitResult { code: number | null; stdout: string; stderr: string; missing: boolean; timedOut: boolean }

export function runGit(cwd: string, args: string[], timeoutMs = 10000): Promise<GitResult> {
  return new Promise((resolve) => {
    let out = '', err = '', done = false, timedOut = false;
    let child;
    try { child = spawn('git', [...BASE, ...args], { cwd, env: gitEnv(), stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true }); }
    catch { resolve({ code: null, stdout: '', stderr: '', missing: true, timedOut: false }); return; }
    const finish = (r: GitResult) => { if (!done) { done = true; clearTimeout(timer); resolve(r); } };
    const timer = setTimeout(() => { timedOut = true; child.kill(); }, timeoutMs);
    child.stdout.on('data', (d: Buffer) => { if (out.length < 4_000_000) out += d.toString('utf8'); });
    child.stderr.on('data', (d: Buffer) => { if (err.length < 20000) err += d.toString('utf8'); });
    child.on('error', (e: NodeJS.ErrnoException) => finish({ code: null, stdout: out, stderr: err, missing: e.code === 'ENOENT', timedOut }));
    child.on('close', (code) => finish({ code, stdout: out, stderr: err, missing: false, timedOut }));
  });
}

export type GitStatus = 'tracked' | 'ignored' | 'untracked';

/** For each file (relative to root): is it committed, ignored by .gitignore, or neither? undefined = not a git folder or git unavailable. */
export async function gitStatusOf(root: string, files: string[]): Promise<Map<string, GitStatus> | undefined> {
  if (!files.length) return new Map();
  const inside = await runGit(root, ['rev-parse', '--is-inside-work-tree']);
  if (inside.code !== 0 || inside.stdout.trim() !== 'true') return undefined;
  const ls = await runGit(root, ['ls-files', '-z', '--', ...files.map((f) => ':(literal)' + f)]);
  if (ls.code !== 0) return undefined;
  const tracked = new Set(ls.stdout.split('\0').filter(Boolean));
  const res = new Map<string, GitStatus>();
  for (const f of files) {
    if (tracked.has(f)) { res.set(f, 'tracked'); continue; }
    const ig = await runGit(root, ['check-ignore', '-q', '--', f]);
    res.set(f, ig.code === 0 ? 'ignored' : 'untracked');
  }
  return res;
}

// ---------------------------------------------------------------- history

export interface HistoryLimits { limit: number; maxBytes: number; maxMs: number; maxFileBytes: number }
export const DEFAULT_LIMITS: HistoryLimits = { limit: 500, maxBytes: 20 * 1024 * 1024, maxMs: 15000, maxFileBytes: 2 * 1024 * 1024 };
export const MAX_HISTORY_LIMIT = 5000;

export interface HistorySecret { fp: string; file: string; kind: SecretKind; provider: Provider; confidence: 'high' | 'possible'; excerpt: string; commit: string; commitDate: string; seenIn: number }
export type HistoryState = 'ok' | 'no-git' | 'not-repo' | 'unreadable';
export interface HistoryResult { state: HistoryState; reason?: string; shallow: boolean; commits: number; truncated?: 'commits' | 'bytes' | 'time'; largeSkipped: number; secrets: HistorySecret[]; extraSecrets: number }

const PATHSPECS = [
  '.claude/settings.json', '.claude/settings.local.json', '.grok/hooks/*.json', '.grok/plugins/**/hooks/hooks.json', '.cursor/hooks.json', '.codex/hooks.json',
  '.grok/config.toml', '.codex/config.toml', '.mcp.json', '.cursor/mcp.json', '.grok/lsp.json', '.cursor/permissions.json', '.codex/rules/*.rules', '.envrc',
].map((p) => ':(glob)**/' + p);
const HISTORY_KINDS = new Set(['grok-hooks', 'claude-settings', 'cursor-hooks', 'codex-hooks', 'plugin-hooks', 'grok-config', 'codex-config', 'mcp-json', 'cursor-mcp', 'grok-lsp', 'cursor-permissions', 'codex-rules', 'envrc']);
const MAX_DISTINCT = 50;

/** Makes a raw config line comparable: JSON escapes removed; Codex rule tokens joined so ["curl","-u","a:b"] reads like a command. */
export function normalizeConfigLine(line: string, file: string): string {
  let s = line.replace(/\\(["\\\/])/g, '$1');
  if (file.endsWith('.rules')) {
    const m = /pattern\s*=\s*\[(.*?)\]\s*[,)]/.exec(s);
    if (m) s = [...m[1].matchAll(/"([^"]*)"|'([^']*)'/g)].map((x) => x[1] ?? x[2]).join(' ');
    else s = s.replace(/["']\s*,\s*["']/g, ' ');
  }
  return s;
}

/** Keeps a long one-line file readable: only the part around the first hidden secret. Input is already masked. */
function windowAround(masked: string): string {
  if (masked.length <= 140) return masked;
  const i = Math.max(0, masked.indexOf('‹redacted›'));
  const from = Math.max(0, i - 70), to = Math.min(masked.length, i + 70);
  return (from > 0 ? '… ' : '') + masked.slice(from, to) + (to < masked.length ? ' …' : '');
}

export async function sweepHistory(root: string, lim: HistoryLimits): Promise<HistoryResult> {
  const empty = (state: HistoryState, reason: string): HistoryResult => ({ state, reason, shallow: false, commits: 0, largeSkipped: 0, secrets: [], extraSecrets: 0 });
  const inside = await runGit(root, ['rev-parse', '--is-inside-work-tree']);
  if (inside.missing) return empty('no-git', 'git is not installed or could not be started');
  if (inside.code !== 0 || inside.stdout.trim() !== 'true') {
    return /dubious ownership|safe\.directory/i.test(inside.stderr)
      ? empty('unreadable', 'git refuses to read this folder because it belongs to another user (safe.directory)')
      : empty('not-repo', 'this folder is not inside a git repository, so there is no history to check');
  }
  const sh = await runGit(root, ['rev-parse', '--is-shallow-repository']);
  const shallow = sh.code === 0 && sh.stdout.trim() === 'true';

  const args = [...BASE, 'log', '--all', '--no-ext-diff', '--no-textconv', '--no-renames', '--relative', '--no-color', '-p', '--unified=0', '--format=%x01%H%x09%cI', '-n', String(lim.limit + 1), '--', ...PATHSPECS];
  const found = new Map<string, HistorySecret & { lastCommit: string }>();
  const overflow = new Set<string>();
  let commits = 0, truncated: HistoryResult['truncated'], largeSkipped = 0, bytes = 0;
  let commit = '', date = '', file = '', minus = '', inHunk = false, accepted = false, fileBytes = 0, tooBig = false, killedBy: HistoryResult['truncated'];

  const onLine = (line: string) => {
    if (line.charCodeAt(0) === 1) {
      commits++;
      const [h, d] = line.slice(1).split('\t');
      commit = (h ?? '').slice(0, 7); date = d ?? ''; inHunk = false; accepted = false; file = '';
      return;
    }
    if (commits > lim.limit) return;
    if (line.startsWith('diff --git ')) { inHunk = false; accepted = false; file = ''; minus = ''; fileBytes = 0; tooBig = false; return; }
    if (!inHunk) {
      if (line.startsWith('--- ')) { minus = unquote(line.slice(4)); return; }
      if (line.startsWith('+++ ')) {
        const p = unquote(line.slice(4));
        file = p === '/dev/null' ? minus.replace(/^a\//, '') : p.replace(/^b\//, '');
        const k = classify(file);
        accepted = !!k && HISTORY_KINDS.has(k.kind);
        return;
      }
      if (line.startsWith('@@')) inHunk = true;
      return;
    }
    if (line.startsWith('@@')) return;
    if (!accepted || tooBig || line[0] !== '+') return;
    fileBytes += line.length;
    if (fileBytes > lim.maxFileBytes) { tooBig = true; largeSkipped++; return; }
    const norm = normalizeConfigLine(line.slice(1), file);
    const hits = findSecrets(norm);
    if (!hits.length) return;
    const masked = windowAround(maskSecrets(norm, hits).trim());
    for (const h of hits) {
      const fp = fingerprint(norm.slice(h.start, h.end));
      const key = fp + '\0' + file;
      const cur = found.get(key);
      if (cur) {
        if (cur.lastCommit !== commit) { cur.seenIn++; cur.lastCommit = commit; }
        cur.commit = commit; cur.commitDate = date; cur.excerpt = masked; // newest first, so the last one seen is the oldest = where it came in
      } else if (found.size >= MAX_DISTINCT) overflow.add(key);
      else found.set(key, { fp, file, kind: h.kind, provider: h.provider, confidence: h.confidence, excerpt: masked, commit, commitDate: date, seenIn: 1, lastCommit: commit });
    }
  };

  await new Promise<void>((resolve) => {
    let child;
    try { child = spawn('git', args, { cwd: root, env: gitEnv(), stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true }); } catch { resolve(); return; }
    const dec = new StringDecoder('utf8');
    let carry = '';
    const kill = (why: NonNullable<HistoryResult['truncated']>) => { killedBy = why; child.kill(); };
    const timer = setTimeout(() => kill('time'), lim.maxMs);
    child.stdout.on('data', (d: Buffer) => {
      if (killedBy) return;
      bytes += d.length;
      carry += dec.write(d);
      const parts = carry.split('\n');
      carry = parts.pop() ?? '';
      for (const l of parts) onLine(l.endsWith('\r') ? l.slice(0, -1) : l);
      if (bytes > lim.maxBytes) kill('bytes');
    });
    child.stderr.on('data', () => { /* not shown: it can quote file names */ });
    let ended = false;
    const end = () => { if (ended) return; ended = true; clearTimeout(timer); if (!killedBy) { carry += dec.end(); if (carry) onLine(carry); } resolve(); };
    child.on('error', end);
    child.on('close', end);
  });

  if (commits > lim.limit) { truncated = 'commits'; commits = lim.limit; }
  if (killedBy) truncated = killedBy;
  const secrets = [...found.values()].map(({ lastCommit: _l, ...s }) => s).sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0) || (a.excerpt < b.excerpt ? -1 : a.excerpt > b.excerpt ? 1 : 0) || (a.fp < b.fp ? -1 : 1));
  const extra = new Set([...overflow].map((k) => k.split('\0')[0])).size;
  return { state: 'ok', shallow, commits, truncated, largeSkipped, secrets, extraSecrets: extra };
}

function unquote(p: string): string {
  let s = p.replace(/\t.*$/, '');
  if (s.length >= 2 && s.startsWith('"') && s.endsWith('"')) s = s.slice(1, -1);
  return s;
}

/** Fingerprints of the secrets that are in a file right now (so history findings can say "still in the current file"). */
export async function currentFingerprints(root: string, rel: string, maxBytes: number): Promise<Set<string>> {
  const set = new Set<string>();
  try {
    const abs = path.join(root, ...rel.split('/'));
    const st = await fs.lstat(abs);
    if (!st.isFile() || st.size > maxBytes) return set;
    const text = (await fs.readFile(abs, 'utf8'));
    for (const line of text.split(/\r?\n/)) {
      const norm = normalizeConfigLine(line, rel);
      for (const h of findSecrets(norm)) set.add(fingerprint(norm.slice(h.start, h.end)));
    }
  } catch { /* file is gone */ }
  return set;
}
