#!/usr/bin/env node
import { promises as fs, realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Readable, Writable } from 'node:stream';
import type { Lang, Report } from './types.js';
import { scanTarget } from './core.js';
import { toText, toJson, toMarkdown, toHtml, footer, plain } from './report.js';
import { makeDemo, DEMO_KEY_BODY } from './demo.js';
import { VERSION } from './version.js';
import { MAX_HISTORY_LIMIT } from './git.js';

export interface CliIO { stdout: Writable; stderr: Writable; stdin: Readable; isTTY?: boolean }

export const USAGE = [
  'trust-gate ' + VERSION + ': check a folder before you let an AI coding agent work in it.',
  'It only reads files. It never runs hooks, scripts or servers, and never connects to the internet.',
  'The only program it may start is git, with read-only questions (is this file committed? what do past commits contain?).',
  '',
  'Usage:',
  '  trust-gate <folder> [options]     check a folder (a cloned repository)',
  '  trust-gate --interactive  (-i)    guided mode with questions (English / 日本語)',
  '  trust-gate --demo                 see a safe and a risky sample being checked',
  '',
  'Options:',
  '  --report <list>   also save report files: text, json, md, html or all (comma separated)',
  '  --out <folder>    where report files go (default ./trust-gate-report)',
  '  --audit-home      also check your own saved agent approvals (login and key files are never opened)',
  '  --git-history     also look through past commits of agent settings files for saved keys (read-only git)',
  '  --history-limit <n>  with --git-history: read at most n commits (default 500, at most 5000)',
  '  --home <folder>   with --audit-home: use this folder instead of your home folder',
  '  --lang en|ja      language of the console text and HTML/Markdown reports',
  '  --quiet           print only the verdict line',
  '  --now <ISO time>  fixed time stamp for reproducible reports (or set SOURCE_DATE_EPOCH)',
  '  --version, --help',
  '',
  'Exit codes: 0 PASS, 1 FAIL, 2 INCONCLUSIVE, 3 WARN or a usage error.',
].join('\n');

const FORMATS = ['text', 'json', 'md', 'html'] as const;
type Format = (typeof FORMATS)[number];

export interface Options { target?: string; formats: Set<Format>; out: string; lang: Lang; auditHome: boolean; gitHistory: boolean; historyLimit?: number; home?: string; demo: boolean; interactive: boolean; quiet: boolean; now?: Date; help: boolean; version: boolean }

export class UsageError extends Error {}

export function detectLang(env: NodeJS.ProcessEnv = process.env): Lang {
  const v = env.TRUST_GATE_LANG || env.LC_ALL || env.LC_MESSAGES || env.LANG || '';
  return /^ja/i.test(v) ? 'ja' : 'en';
}

export function parseArgs(argv: string[], env: NodeJS.ProcessEnv = process.env): Options {
  const o: Options = { formats: new Set(), out: './trust-gate-report', lang: detectLang(env), auditHome: false, gitHistory: false, demo: false, interactive: false, quiet: false, help: false, version: false };
  const need = (i: number, name: string) => { const v = argv[i + 1]; if (v === undefined || (v.startsWith('--') && v.length > 2)) throw new UsageError(name + ' needs a value'); return v; };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const eq = a.startsWith('--') ? a.indexOf('=') : -1;
    const key = eq > 0 ? a.slice(0, eq) : a;
    const inline = eq > 0 ? a.slice(eq + 1) : undefined;
    const val = (name: string) => { if (inline !== undefined) return inline; const v = need(i, name); i++; return v; };
    switch (key) {
      case '-h': case '--help': o.help = true; break;
      case '-v': case '--version': o.version = true; break;
      case '-i': case '--interactive': o.interactive = true; break;
      case '--demo': o.demo = true; break;
      case '--audit-home': o.auditHome = true; break;
      case '--git-history': o.gitHistory = true; break;
      case '--history-limit': { const raw = val('--history-limit'); const n = Number(raw); if (!/^\d+$/.test(raw.trim()) || !Number.isInteger(n) || n < 1 || n > MAX_HISTORY_LIMIT) throw new UsageError('--history-limit must be a whole number from 1 to ' + MAX_HISTORY_LIMIT); o.historyLimit = n; break; }
      case '--quiet': case '-q': o.quiet = true; break;
      case '--home': o.home = val('--home'); break;
      case '--out': o.out = val('--out'); break;
      case '--lang': { const l = val('--lang').toLowerCase(); if (l !== 'en' && l !== 'ja') throw new UsageError('--lang must be en or ja'); o.lang = l; break; }
      case '--now': { const d = new Date(val('--now')); if (isNaN(d.getTime())) throw new UsageError('--now must be a date like 2026-01-01T00:00:00Z'); o.now = d; break; }
      case '--report': {
        for (const p of val('--report').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)) {
          if (p === 'all') FORMATS.forEach((f) => o.formats.add(f));
          else if ((FORMATS as readonly string[]).includes(p)) o.formats.add(p as Format);
          else throw new UsageError('unknown report format: ' + p + ' (use text, json, md, html or all)');
        }
        break;
      }
      default:
        if (a.startsWith('-') && a !== '-') throw new UsageError('unknown option: ' + a);
        if (o.target !== undefined) throw new UsageError('only one folder can be checked at a time');
        o.target = a;
    }
  }
  return o;
}

const FILE_NAMES: Record<Format, string> = { text: 'report.txt', json: 'report.json', md: 'report.md', html: 'report.html' };

export async function writeReports(r: Report, formats: Set<Format>, outDir: string, lang: Lang): Promise<string[]> {
  if (!formats.size) return [];
  await fs.mkdir(outDir, { recursive: true });
  const written: string[] = [];
  for (const f of FORMATS) {
    if (!formats.has(f)) continue;
    const body = f === 'text' ? toText(r, lang) : f === 'json' ? toJson(r) : f === 'md' ? toMarkdown(r, lang) : toHtml(r, lang);
    const p = path.join(outDir, FILE_NAMES[f]);
    await fs.writeFile(p, body, 'utf8');
    written.push(p);
  }
  return written;
}

async function runDemo(o: Options, io: CliIO): Promise<number> {
  const ja = o.lang === 'ja';
  const say = (s: string) => { if (!(o.quiet && s === '')) io.stdout.write(s + '\n'); };
  const t0 = Date.now();
  const d = await makeDemo();
  try {
    const safe = await scanTarget(d.safe, { label: 'safe-sample', now: o.now });
    const risky = await scanTarget(d.risky, { label: 'risky-sample', now: o.now });
    const ms = Date.now() - t0;
    say(ja ? 'デモ：安全なサンプルと危険なサンプルを、一時フォルダに作って調べました（何も実行していません）。' : 'Demo: a safe and a risky sample were created in a temporary folder and checked (nothing was run).');
    say('');
    say('1) safe-sample  → ' + safe.verdict + '   ' + plain(safe.verdict, o.lang));
    say('2) risky-sample → ' + risky.verdict + '   FAIL ' + risky.counts.FAIL + ' · WARN ' + risky.counts.WARN);
    say('');
    if (!o.quiet) io.stdout.write(toText(risky, o.lang, { footer: false }));
    const ok = safe.verdict === 'PASS' && risky.verdict === 'FAIL'
      && risky.findings.some((f) => f.rule === 'HOOK_COMMAND') && risky.findings.some((f) => f.rule === 'UNICODE_BIDI')
      && risky.findings.some((f) => f.rule === 'PERMISSION_RULE_SECRET') && !JSON.stringify(risky).includes(DEMO_KEY_BODY);
    say('');
    say(ok
      ? (ja ? '結果：期待どおりです。安全なサンプルは PASS、危険なサンプルは危険なフック・見えない文字（bidi）・保存されたキーで FAIL になりました（' + ms + ' ms）。' : 'Result: as expected. The safe sample passed, and the risky sample failed on a risky hook, hidden bidi characters and a key saved in an "always allow" rule (' + ms + ' ms).')
      : (ja ? '結果：期待と違いました。不具合の可能性があります。' : 'Result: NOT as expected. This may be a bug.'));
    const written: string[] = [];
    if (o.formats.size) {
      written.push(...(await writeReports(safe, o.formats, path.join(o.out, 'safe-sample'), o.lang)));
      written.push(...(await writeReports(risky, o.formats, path.join(o.out, 'risky-sample'), o.lang)));
      say((ja ? '保存したファイル：' : 'Saved files:'));
      for (const w of written) say('  ' + w);
    }
    if (!o.quiet) say('\n' + (ja ? 'ヒント：このデモのフォルダはgitリポジトリではありません。自分のプロジェクトでは --git-history を付けると、過去のコミットに残ったキーも調べられます。' : 'Tip: this demo folder is not a git repository. On your own project, add --git-history to also look for saved keys in past commits.'));
    if (!o.quiet) say('\n' + footer(o.lang));
    return ok ? 0 : 1;
  } finally {
    await d.cleanup();
  }
}

export async function run(argv: string[], io: CliIO): Promise<number> {
  let o: Options;
  try { o = parseArgs(argv); }
  catch (e) {
    if (e instanceof UsageError) { io.stderr.write('trust-gate: ' + e.message + '\n\n' + USAGE + '\n'); return 3; }
    throw e;
  }
  if (o.help) { io.stdout.write(USAGE + '\n'); return 0; }
  if (o.version) { io.stdout.write(VERSION + '\n'); return 0; }
  if (o.interactive || (argv.length === 0 && io.isTTY)) {
    const { collect, plainSummary } = await import('./interactive.js');
    const c = await collect({ input: io.stdin, output: io.stdout }, argv.includes('--lang') ? o.lang : undefined);
    if (typeof c === 'number') return c;
    const code = await run(c.args, io);
    io.stdout.write(plainSummary(c, code) + '\n');
    return code;
  }
  if (o.demo) return runDemo(o, io);
  if (o.target === undefined) { io.stderr.write('trust-gate: tell me which folder to check, or run "npm start" for guided mode.\n\n' + USAGE + '\n'); return 3; }
  if (o.home !== undefined && !o.auditHome) { io.stderr.write('trust-gate: --home only works together with --audit-home\n'); return 3; }
  if (o.historyLimit !== undefined && !o.gitHistory) { io.stderr.write('trust-gate: --history-limit only works together with --git-history\n'); return 3; }
  const r = await scanTarget(o.target, { auditHome: o.auditHome, home: o.home, now: o.now, gitHistory: o.gitHistory, historyLimit: o.historyLimit });
  if (o.quiet) io.stdout.write(r.verdict + ' (FAIL ' + r.counts.FAIL + ', WARN ' + r.counts.WARN + ', INCONCLUSIVE ' + r.counts.INCONCLUSIVE + ')\n');
  else io.stdout.write(toText(r, o.lang));
  const written = await writeReports(r, o.formats, o.out, o.lang);
  if (written.length && !o.quiet) io.stdout.write('\n' + (o.lang === 'ja' ? '保存したファイル：' : 'Saved files:') + '\n' + written.map((w) => '  ' + w).join('\n') + '\n');
  return r.exitCode;
}

function isMain(): boolean {
  try { return !!process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url)); } catch { return false; }
}

if (isMain()) {
  run(process.argv.slice(2), { stdout: process.stdout, stderr: process.stderr, stdin: process.stdin, isTTY: !!process.stdin.isTTY })
    .then((code) => { process.exitCode = code; })
    .catch((e) => { process.stderr.write('trust-gate: internal error: ' + String((e as Error)?.message ?? e) + '\n'); process.exitCode = 2; });
}
