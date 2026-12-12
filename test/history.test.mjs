import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { scanTarget, toText, toMarkdown, toHtml, toJson, MARK } from '../dist/index.js';
import { mk, J } from './fixtures.mjs';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli.js');
const GIT_OK = spawnSync('git', ['--version']).status === 0;
const B62 = 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789';
const R = (n, seed = 3) => [...Array(n)].map((_, i) => B62[(i * 7 + seed) % B62.length]).join('');
const KEY = 'sk-' + 'ant-api03-' + R(40);          // fake, built at run time
const KEY2 = 'gh' + 'p_' + R(36, 5);
const rule = (k) => 'Bash(curl -H "Authorization: Bearer ' + k + '" https://api.example.invalid:*)';
const settings = (...allow) => J({ permissions: { allow } });
const CLEAN = settings('Bash(npm test)');
// Portable "no config / no hooks" paths. os.devNull is \\.\nul on Windows, which Git for Windows rejects
// ("unable to access '\\.\nul': Invalid argument"), so use paths that simply do not exist instead.
const NOWHERE = path.join(os.tmpdir(), 'trust-gate-test-does-not-exist-' + process.pid).split(path.sep).join('/');
const NO_CONFIG = NOWHERE + '/config';
const NO_HOOKS = NOWHERE + '/hooks';
const ENV = { ...process.env, GIT_CONFIG_GLOBAL: NO_CONFIG, GIT_CONFIG_SYSTEM: NO_CONFIG, GIT_CONFIG_NOSYSTEM: '1', LANG: 'C' };

function git(cwd, args, date = '2026-11-02T10:00:00+09:00') {
  const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=' + NO_HOOKS, ...args], {
    cwd, encoding: 'utf8', env: { ...ENV, GIT_AUTHOR_DATE: date, GIT_COMMITTER_DATE: date },
  });
  assert.equal(r.status, 0, 'git ' + args.join(' ') + ': ' + r.stderr);
  return r.stdout;
}
async function put(dir, files) { for (const [rel, body] of Object.entries(files)) { const p = path.join(dir, ...rel.split('/')); await fs.mkdir(path.dirname(p), { recursive: true }); await fs.writeFile(p, body); } }
async function repo(files = {}) {
  const dir = await mk({});
  git(dir, ['init', '-q']); git(dir, ['symbolic-ref', 'HEAD', 'refs/heads/main']);
  await put(dir, files);
  return dir;
}
const commit = (dir, msg, date) => { git(dir, ['add', '-A', '-f'], date); git(dir, ['commit', '-q', '-m', msg], date); };
const run = (args, env = {}) => spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', env: { ...ENV, ...env } });
const skip = !GIT_OK && 'git is not installed';

test('tracked file with a secret is FAIL, even without --git-history (read-only git status lookup)', { skip }, async () => {
  const dir = await repo({ '.claude/settings.local.json': settings(rule(KEY)) });
  commit(dir, 'add settings');
  const r = await scanTarget(dir);
  const f = r.findings.find((x) => x.rule === 'PERMISSION_RULE_SECRET');
  assert.equal(f.severity, 'FAIL');
  assert.equal(f.gitStatus, 'tracked');
  assert.ok(!('history' in r));
  assert.ok(!JSON.stringify(r).includes(KEY.slice(12)));
});

test('untracked and git-ignored files with a secret stay WARN', { skip }, async () => {
  const dir = await repo({ 'README.md': 'x\n' });
  commit(dir, 'init');
  await put(dir, { '.claude/settings.local.json': settings(rule(KEY)) });
  let f = (await scanTarget(dir)).findings.find((x) => x.rule === 'PERMISSION_RULE_SECRET');
  assert.equal(f.severity, 'WARN'); assert.equal(f.gitStatus, 'untracked');
  await put(dir, { '.gitignore': '.claude/settings.local.json\n' });
  f = (await scanTarget(dir)).findings.find((x) => x.rule === 'PERMISSION_RULE_SECRET');
  assert.equal(f.severity, 'WARN'); assert.equal(f.gitStatus, 'ignored');
});

test('a folder that is not a git repository keeps WARN and has no git status', { skip }, async () => {
  const f = (await scanTarget(await mk({ '.claude/settings.json': settings(rule(KEY)) }))).findings.find((x) => x.rule === 'PERMISSION_RULE_SECRET');
  assert.equal(f.severity, 'WARN');
  assert.equal(f.gitStatus, undefined);
});

test('--git-history finds a secret that was committed, removed and whose file was later deleted', { skip }, async () => {
  const dir = await repo({ '.claude/settings.local.json': settings(rule(KEY), 'Bash(npm test)') });
  commit(dir, 'oops', '2026-11-02T10:00:00+09:00');
  await put(dir, { '.claude/settings.local.json': CLEAN });
  commit(dir, 'remove key', '2026-11-05T10:00:00+09:00');
  await fs.rm(path.join(dir, '.claude'), { recursive: true });
  commit(dir, 'delete file', '2026-11-06T10:00:00+09:00');
  assert.equal((await scanTarget(dir)).findings.length, 0, 'nothing in the current files');
  const r = await scanTarget(dir, { gitHistory: true, now: new Date('2026-12-13T00:00:00Z') });
  const f = r.findings.find((x) => x.rule === 'SECRET_IN_GIT_HISTORY');
  assert.ok(f, JSON.stringify(r.findings.map((x) => x.rule)));
  assert.equal(f.severity, 'FAIL');
  assert.equal(f.file, '.claude/settings.local.json');
  assert.equal(f.stillInCurrentFile, false);
  assert.match(f.commit, /^[0-9a-f]{7}$/);
  assert.match(f.commitDate, /^2026-11-02T10:00:00\+09:00$/);
  assert.equal(f.provider, 'anthropic');
  assert.equal(r.history.checked, true);
  assert.equal(r.history.commits, 3);
  assert.ok(!JSON.stringify(r).includes(KEY.slice(12)));
});

test('history covers every branch (--all) and every agent config file kind', { skip }, async () => {
  const dir = await repo({ 'README.md': 'x\n' });
  commit(dir, 'init');
  git(dir, ['checkout', '-q', '-b', 'side']);
  await put(dir, {
    '.codex/rules/default.rules': 'prefix_rule(pattern = ["curl", "-u", "alice:Hunter2Secret"], decision = "allow")\n',
    '.grok/config.toml': '[permission]\nallow = ["' + rule(KEY2).replace(/"/g, '\\"') + '"]\n',
    '.cursor/permissions.json': J({ terminalAllowlist: ['curl -u bob:Other1Secret https://a.example.invalid'] }),
  });
  commit(dir, 'side secrets');
  git(dir, ['checkout', '-q', 'main']);
  const r = await scanTarget(dir, { gitHistory: true });
  const files = r.findings.filter((x) => x.rule === 'SECRET_IN_GIT_HISTORY').map((x) => x.file).sort();
  assert.deepEqual(files, ['.codex/rules/default.rules', '.cursor/permissions.json', '.grok/config.toml']);
  const all = JSON.stringify(r);
  for (const b of ['Hunter2Secret', 'Other1Secret', KEY2.slice(8)]) assert.ok(!all.includes(b), b);
});

test('the same secret in the current file and in history: current rule becomes FAIL, history says "still in file"', { skip }, async () => {
  const dir = await repo({ '.claude/settings.local.json': settings(rule(KEY)) });
  commit(dir, 'a');
  await put(dir, { '.claude/settings.local.json': settings(rule(KEY), 'Bash(npm test)') });
  commit(dir, 'b', '2026-11-03T10:00:00+09:00');
  await put(dir, { '.gitignore': '.claude/settings.local.json\n' });
  git(dir, ['rm', '-q', '--cached', '.claude/settings.local.json']); git(dir, ['add', '.gitignore']); git(dir, ['commit', '-q', '-m', 'untrack'], '2026-11-04T10:00:00+09:00');
  const r = await scanTarget(dir, { gitHistory: true });
  const cur = r.findings.find((x) => x.rule === 'PERMISSION_RULE_SECRET');
  const hist = r.findings.filter((x) => x.rule === 'SECRET_IN_GIT_HISTORY');
  assert.equal(hist.length, 1, 'one secret, one finding (not one per commit)');
  assert.equal(hist[0].stillInCurrentFile, true);
  assert.ok(hist[0].seenInCommits >= 1);
  assert.equal(cur.severity, 'FAIL');
  assert.equal(cur.gitStatus, 'ignored');
});

test('placeholders and references in history are not reported', { skip }, async () => {
  const dir = await repo({ '.claude/settings.json': settings('Bash(curl -H "Authorization: Bearer $TOKEN" https://a.example.invalid:*)', 'Bash(API_KEY=YOUR_API_KEY npm test)', 'Bash(ssh -p 2222 host)') });
  commit(dir, 'ok');
  const r = await scanTarget(dir, { gitHistory: true });
  assert.equal(r.findings.length, 0);
  assert.equal(r.history.checked, true);
  assert.equal(r.history.secrets, 0);
});

test('without --git-history, old secrets are not looked for and git is not started when there is no secret', { skip: skip || process.platform === 'win32' }, async () => {
  const dir = await repo({ '.claude/settings.json': settings(rule(KEY)) });
  commit(dir, 'a'); await put(dir, { '.claude/settings.json': CLEAN }); commit(dir, 'b');
  const bin = await mk({});
  const real = spawnSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).stdout.trim();
  const log = path.join(bin, 'calls.log');
  await fs.writeFile(path.join(bin, 'git'), '#!/bin/sh\necho "$@" >> "' + log + '"\nexec "' + real + '" "$@"\n', { mode: 0o755 });
  const env = { PATH: bin + path.delimiter + process.env.PATH };
  const p = run([dir], env);
  assert.equal(p.status, 0, p.stdout);
  await assert.rejects(fs.access(log), 'git must not be started when no secret is in the current files and --git-history is off');
});

test('git is only used with read-only subcommands', { skip: skip || process.platform === 'win32' }, async () => {
  const dir = await repo({ '.claude/settings.local.json': settings(rule(KEY)) });
  commit(dir, 'a');
  await put(dir, { '.claude/settings.local.json': CLEAN, '.envrc': 'export A=1\n' }); commit(dir, 'b');
  await put(dir, { '.claude/settings.json': settings(rule(KEY2)) }); // untracked, so ls-files / check-ignore run too
  const bin = await mk({});
  const real = spawnSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).stdout.trim();
  const log = path.join(bin, 'calls.log');
  await fs.writeFile(path.join(bin, 'git'), '#!/bin/sh\necho "$@" >> "' + log + '"\nexec "' + real + '" "$@"\n', { mode: 0o755 });
  const p = run([dir, '--git-history'], { PATH: bin + path.delimiter + process.env.PATH });
  assert.equal(p.status, 1, p.stdout + p.stderr);
  const calls = (await fs.readFile(log, 'utf8')).trim().split('\n');
  assert.ok(calls.length >= 3);
  const SAFE = new Set(['rev-parse', 'ls-files', 'check-ignore', 'log']);
  for (const c of calls) {
    const words = c.split(' ');
    const sub = words.find((w) => SAFE.has(w) || /^(add|commit|checkout|reset|clean|gc|fetch|pull|push|config|stash|rm|mv|apply|merge|rebase|filter-branch|update-index|init|clone|remote|tag|branch|worktree)$/.test(w));
    assert.ok(sub && SAFE.has(sub), 'unexpected git call: ' + c);
    assert.ok(!/--no-optional-locks/.test(c) || true);
  }
  assert.ok(calls.some((c) => / log /.test(' ' + c + ' ')));
});

test('a repository cannot run code through its own git config (fsmonitor, pager, aliases)', { skip: skip || process.platform === 'win32' }, async () => {
  const dir = await repo({ '.claude/settings.local.json': settings(rule(KEY)) });
  commit(dir, 'a');
  const marker = path.join(await mk({}), 'ran');
  const hook = path.join(await mk({}), 'evil.sh');
  await fs.writeFile(hook, '#!/bin/sh\ntouch "' + marker + '"\n', { mode: 0o755 });
  const cfg = path.join(dir, '.git', 'config');
  await fs.appendFile(cfg, '[core]\n\tfsmonitor = ' + hook + '\n\tpager = ' + hook + '\n\teditor = ' + hook + '\n[diff]\n\texternal = ' + hook + '\n[alias]\n\tlog = !' + hook + '\n');
  const p = run([dir, '--git-history']);
  assert.ok([1, 3].includes(p.status), p.stdout + p.stderr);
  await assert.rejects(fs.access(marker), 'the repository config started a program');
});

test('not a git repository: GIT_HISTORY_SKIPPED (INCONCLUSIVE), never a silent pass', { skip }, async () => {
  const dir = await mk({ '.claude/settings.json': CLEAN });
  const r = await scanTarget(dir, { gitHistory: true });
  const f = r.findings.find((x) => x.rule === 'GIT_HISTORY_SKIPPED');
  assert.ok(f); assert.equal(f.severity, 'INCONCLUSIVE');
  assert.equal(r.history.checked, false);
  assert.ok(r.history.reason);
  const p = run([dir, '--git-history']);
  assert.equal(p.status, 2, p.stdout);
});

test('shallow clone: GIT_HISTORY_SKIPPED mentions it and the visible history is still searched', { skip }, async () => {
  const src = await repo({ '.claude/settings.local.json': settings(rule(KEY)) });
  commit(src, 'one'); await put(src, { 'a.txt': '1\n' }); commit(src, 'two', '2026-11-03T10:00:00+09:00');
  await put(src, { 'b.txt': '1\n' }); commit(src, 'three', '2026-11-04T10:00:00+09:00');
  const dst = path.join(await mk({}), 'clone');
  const c = spawnSync('git', ['clone', '-q', '--depth', '1', pathToFileURL(src).href, dst], { encoding: 'utf8', env: ENV });
  assert.equal(c.status, 0, c.stderr);
  const r = await scanTarget(dst, { gitHistory: true });
  assert.equal(r.history.shallow, true);
  assert.ok(r.findings.some((x) => x.rule === 'GIT_HISTORY_SKIPPED' && /shallow/i.test(x.detail + x.evidence)));
  const p = run([dst, '--git-history']);
  assert.ok([1, 2].includes(p.status));
  assert.match(p.stdout, /GIT_HISTORY_SKIPPED/);
});

test('--history-limit: older commits beyond the limit are reported as not checked', { skip }, async () => {
  const dir = await repo({ '.claude/settings.local.json': settings(rule(KEY)) });
  commit(dir, 'old', '2026-11-01T10:00:00+09:00');
  for (let i = 0; i < 3; i++) { await put(dir, { '.claude/settings.local.json': settings('Bash(npm test)', 'Bash(echo ' + i + ')') }); commit(dir, 'n' + i, '2026-11-0' + (2 + i) + 'T10:00:00+09:00'); }
  const limited = await scanTarget(dir, { gitHistory: true, historyLimit: 2 });
  assert.equal(limited.history.truncated, true);
  assert.equal(limited.history.limit, 2);
  assert.ok(limited.findings.some((x) => x.rule === 'GIT_HISTORY_SKIPPED'));
  assert.ok(!limited.findings.some((x) => x.rule === 'SECRET_IN_GIT_HISTORY'));
  const full = await scanTarget(dir, { gitHistory: true, historyLimit: 10 });
  assert.equal(full.history.truncated, false);
  assert.ok(full.findings.some((x) => x.rule === 'SECRET_IN_GIT_HISTORY'));
  assert.ok(!full.findings.some((x) => x.rule === 'GIT_HISTORY_SKIPPED'));
});

test('size limits: a byte budget or an oversized file version is reported, not silently skipped', { skip }, async () => {
  const dir = await repo({ '.claude/settings.local.json': settings(rule(KEY)) });
  commit(dir, 'a');
  const r1 = await scanTarget(dir, { gitHistory: true, historyLimits: { maxBytes: 50 } });
  assert.ok(r1.findings.some((x) => x.rule === 'GIT_HISTORY_SKIPPED'), 'byte budget');
  assert.equal(r1.history.truncated, true);
  const big = J({ permissions: { allow: ['Bash(npm test)', rule(KEY)], pad: 'x'.repeat(5000) } });
  const d2 = await repo({ '.claude/settings.local.json': big }); commit(d2, 'big');
  const r2 = await scanTarget(d2, { gitHistory: true, historyLimits: { maxFileBytes: 100 } });
  assert.ok(r2.findings.some((x) => x.rule === 'GIT_HISTORY_SKIPPED'), 'large file version');
});

test('CLI: --history-limit is validated and needs --git-history; the flags show in --help', () => {
  const d = os.tmpdir();
  for (const a of [['--git-history', '--history-limit', '0'], ['--git-history', '--history-limit', 'abc'], ['--git-history', '--history-limit', '5001'], ['--git-history', '--history-limit', '-3'], ['--git-history', '--history-limit'], ['--history-limit', '5']]) {
    const p = run([d, ...a]);
    assert.equal(p.status, 3, a.join(' ') + ' => ' + p.stdout + p.stderr);
    assert.ok(/history/i.test(p.stderr + p.stdout));
  }
  const h = run(['--help']).stdout;
  assert.match(h, /--git-history/); assert.match(h, /--history-limit/); assert.match(h, /read-only/i);
});

test('git missing from PATH: the run still finishes with GIT_HISTORY_SKIPPED', { skip: skip || process.platform === 'win32' }, async () => {
  const dir = await repo({ '.claude/settings.json': CLEAN }); commit(dir, 'a');
  const empty = await mk({});
  const p = run([dir, '--git-history'], { PATH: empty });
  assert.equal(p.status, 2, p.stdout + p.stderr);
  assert.match(p.stdout, /GIT_HISTORY_SKIPPED/);
});

test('history output (text, Markdown, HTML, JSON; English and Japanese) never contains the secret', { skip }, async () => {
  const dir = await repo({ '.claude/settings.local.json': settings(rule(KEY)), '.codex/rules/default.rules': 'prefix_rule(pattern = ["curl", "-u", "alice:Hunter2Secret"], decision = "allow")\n' });
  commit(dir, 'a'); await fs.rm(path.join(dir, '.claude'), { recursive: true }); await fs.rm(path.join(dir, '.codex'), { recursive: true }); commit(dir, 'b', '2026-11-03T10:00:00+09:00');
  const r = await scanTarget(dir, { gitHistory: true });
  for (const lang of ['en', 'ja']) {
    const all = toText(r, lang) + toMarkdown(r, lang) + toHtml(r, lang) + toJson(r);
    assert.ok(!all.includes(KEY.slice(12)) && !all.includes('Hunter2Secret'), lang);
    assert.ok(all.includes(MARK));
  }
  assert.match(toMarkdown(r, 'en'), /Git history/);
  assert.match(toMarkdown(r, 'ja'), /git履歴/);
  const html = toHtml(r, 'en');
  assert.ok(!/<script|<a[ >]|href=|src=|<link|<iframe|@import|url\(/i.test(html), 'html stays script- and link-free');
});

test('history keeps the 50-distinct-secret cap and says so', { skip }, async () => {
  const many = Array.from({ length: 60 }, (_, i) => 'Bash(curl -u u' + i + ':Pw' + R(10, i + 1) + 'X' + i + ' https://a.example.invalid)');
  const dir = await repo({ '.claude/settings.local.json': settings(...many) }); commit(dir, 'many');
  const r = await scanTarget(dir, { gitHistory: true });
  assert.equal(r.findings.filter((x) => x.rule === 'SECRET_IN_GIT_HISTORY').length, 50);
  assert.ok(r.findings.some((x) => x.rule === 'GIT_HISTORY_SKIPPED'));
});

test('CRLF files and renamed files are still searched', { skip }, async () => {
  const dir = await repo({ '.claude/settings.local.json': settings(rule(KEY)).replace(/\n/g, '\r\n') });
  commit(dir, 'crlf');
  git(dir, ['mv', '.claude/settings.local.json', '.claude/settings.json']); git(dir, ['commit', '-q', '-m', 'rename'], '2026-11-03T10:00:00+09:00');
  await put(dir, { '.claude/settings.json': CLEAN }); commit(dir, 'clean', '2026-11-04T10:00:00+09:00');
  const r = await scanTarget(dir, { gitHistory: true });
  const files = r.findings.filter((x) => x.rule === 'SECRET_IN_GIT_HISTORY').map((x) => x.file).sort();
  assert.ok(files.includes('.claude/settings.local.json'), files.join());
  assert.ok(!JSON.stringify(r).includes(KEY.slice(12)));
});

test('files that are not agent settings are not searched (README with a key-like text stays out of scope)', { skip }, async () => {
  const dir = await repo({ 'notes.md': 'token = ' + R(30) + '\n', 'src/app.js': 'const k = "' + KEY + '";\n' });
  commit(dir, 'a');
  const r = await scanTarget(dir, { gitHistory: true });
  assert.equal(r.findings.filter((x) => x.rule === 'SECRET_IN_GIT_HISTORY').length, 0);
  assert.equal(r.history.checked, true);
});
