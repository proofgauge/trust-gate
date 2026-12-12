import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { RULE_FIXTURES, BENIGN, mk, J } from './fixtures.mjs';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli.js');
const run = (args, env = {}) => spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', env: { ...process.env, LANG: 'C', LC_ALL: '', LC_MESSAGES: '', TRUST_GATE_LANG: '', ...env } });
const fixture = (rule) => RULE_FIXTURES.find((x) => x[0] === rule)[2];

test('exit 0 = PASS', async () => { const r = run([await mk(BENIGN)]); assert.equal(r.status, 0, r.stdout + r.stderr); assert.match(r.stdout, /Verdict: PASS/); });
test('exit 1 = FAIL', async () => { const r = run([await mk(fixture('HOOK_COMMAND'))]); assert.equal(r.status, 1); assert.match(r.stdout, /Verdict: FAIL/); });
test('exit 2 = INCONCLUSIVE', async () => { const r = run([await mk(fixture('PARSE_ERROR'))]); assert.equal(r.status, 2); });
test('exit 2 for a missing folder', () => { const r = run([path.join(os.tmpdir(), 'tg-missing-' + Date.now())]); assert.equal(r.status, 2); });
test('exit 3 = WARN', async () => { const r = run([await mk(fixture('ENVRC'))]); assert.equal(r.status, 3); assert.match(r.stdout, /Verdict: WARN/); });
test('exit 3 for usage errors', () => {
  for (const a of [['--bogus'], ['a', 'b'], ['--report', 'pdf', '.'], ['--lang', 'fr', '.'], ['--out'], ['.', '--home', '.']]) assert.equal(run(a).status, 3, a.join(' '));
  assert.equal(run([], {}).status, 3); // no folder and no terminal: usage, not a hang
});
test('--help and --version exit 0', () => { assert.equal(run(['--help']).status, 0); assert.match(run(['--version']).stdout, /^\d+\.\d+\.\d+/); });

test('--report all writes text, JSON, Markdown and HTML', async () => {
  const out = path.join(await mk({}), 'rep');
  const r = run([await mk(fixture('UNICODE_BIDI')), '--report', 'all', '--out', out]);
  assert.equal(r.status, 1);
  const names = (await fs.readdir(out)).sort();
  assert.deepEqual(names, ['report.html', 'report.json', 'report.md', 'report.txt']);
  const j = JSON.parse(await fs.readFile(path.join(out, 'report.json'), 'utf8'));
  assert.equal(j.verdict, 'FAIL');
  assert.ok(j.findings[0].explain.en.why && j.findings[0].explain.ja.why);
  assert.ok(j.disclaimer.en && j.disclaimer.ja);
});

test('HTML report is self-contained: CSP, no scripts, no external links or resources', async () => {
  const out = path.join(await mk({}), 'rep');
  run([await mk({ ...fixture('MCP_REMOTE'), 'AGENTS.md': '<script>alert(1)<\/script> <img src=x>\n' }), '--report', 'html', '--out', out]);
  const h = await fs.readFile(path.join(out, 'report.html'), 'utf8');
  assert.match(h, /Content-Security-Policy" content="default-src 'none'/);
  assert.ok(!/<script|<link|<img|<iframe|\ssrc=|\shref=|url\(/i.test(h));
  assert.ok(h.includes('https://mcp.example.invalid/mcp'), 'remote URLs appear only as escaped text');
});

test('reports name the folder only, never its full path', async () => {
  const d = await mk(fixture('ENVRC'));
  const out = path.join(await mk({}), 'rep');
  run([d, '--report', 'all', '--out', out]);
  for (const n of await fs.readdir(out)) assert.ok(!(await fs.readFile(path.join(out, n), 'utf8')).includes(d), n);
});

test('exactly one disclaimer in console output and in each report', async () => {
  const out = path.join(await mk({}), 'rep');
  for (const lang of ['en', 'ja']) {
    const r = run([await mk(fixture('HOOK_COMMAND')), '--report', 'text,md,html', '--out', out, '--lang', lang]);
    const word = lang === 'ja' ? '免責' : 'Disclaimer';
    assert.equal(r.stdout.split(word).length - 1, 1, 'console ' + lang);
    for (const n of ['report.txt', 'report.md', 'report.html']) assert.equal((await fs.readFile(path.join(out, n), 'utf8')).split(word).length - 1, 1, n + ' ' + lang);
  }
  const d = run(['--demo']);
  assert.equal(d.stdout.split('Disclaimer').length - 1, 1, 'demo');
});

test('Japanese output with --lang ja or LANG=ja_JP', async () => {
  const d = await mk(fixture('HOOK_COMMAND'));
  assert.match(run([d, '--lang', 'ja']).stdout, /なぜ大事か/);
  assert.match(run([d], { LANG: 'ja_JP.UTF-8' }).stdout, /なぜ大事か/);
});

test('reports are byte-for-byte reproducible with SOURCE_DATE_EPOCH', async () => {
  const d = await mk({ ...BENIGN, '.mcp.json': J({ mcpServers: { s: { command: 'node', args: ['s.js'] } } }) });
  const a = path.join(await mk({}), 'a'), b = path.join(await mk({}), 'b');
  run([d, '--report', 'all', '--out', a], { SOURCE_DATE_EPOCH: '1767225600' });
  run([d, '--report', 'all', '--out', b], { SOURCE_DATE_EPOCH: '1767225600' });
  for (const n of await fs.readdir(a)) assert.equal(await fs.readFile(path.join(a, n), 'utf8'), await fs.readFile(path.join(b, n), 'utf8'), n);
  assert.match(await fs.readFile(path.join(a, 'report.json'), 'utf8'), /"scannedAt": "2026-01-01T00:00:00.000Z"/);
});

test('--demo catches the risky hook and hidden bidi text within 5 seconds and exits 0', async () => {
  const out = path.join(await mk({}), 'demo');
  const t0 = Date.now();
  const r = run(['--demo', '--report', 'html', '--out', out]);
  assert.ok(Date.now() - t0 < 5000);
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /safe-sample\s+→ PASS/);
  assert.match(r.stdout, /risky-sample → FAIL/);
  assert.match(r.stdout, /HOOK_COMMAND/);
  assert.match(r.stdout, /UNICODE_BIDI/);
  await fs.access(path.join(out, 'risky-sample', 'report.html'));
  await fs.access(path.join(out, 'safe-sample', 'report.html'));
});

test('--quiet prints one verdict line', async () => {
  const r = run([await mk(BENIGN), '--quiet']);
  assert.equal(r.stdout.trim().split('\n').length, 1);
});
