import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { scanTarget, RULES } from '../dist/index.js';
import { RULE_FIXTURES, BENIGN, mk, J, hooks, FAKE_KEY } from './fixtures.mjs';

for (const [rule, sev, files] of RULE_FIXTURES) {
  test(rule + ' (' + sev + ') from ' + Object.keys(files).join(', '), async () => {
    const r = await scanTarget(await mk(files));
    const hit = r.findings.find((f) => f.rule === rule);
    assert.ok(hit, 'expected ' + rule + ', got ' + r.findings.map((f) => f.rule).join(','));
    assert.equal(hit.severity, sev);
    const expected = sev === 'INFO' ? 'PASS' : sev;
    if (!r.findings.some((f) => f.severity === 'FAIL' && sev !== 'FAIL')) assert.equal(r.verdict, expected);
  });
}

test('benign, realistic setup passes (false-positive guard)', async () => {
  const r = await scanTarget(await mk(BENIGN));
  assert.equal(r.verdict, 'PASS', r.findings.map((f) => f.rule + ' ' + f.file).join('\n'));
  assert.ok(r.files.length >= 6);
  assert.ok(!r.files.some((f) => f.file.startsWith('docs/')), 'non-agent files are not read');
});

test('an empty folder passes and lists no files', async () => {
  const r = await scanTarget(await mk({}));
  assert.equal(r.verdict, 'PASS');
  assert.equal(r.files.length, 0);
});

test('a missing folder is INCONCLUSIVE (READ_ERROR), never PASS', async () => {
  const r = await scanTarget(path.join(os.tmpdir(), 'tg-does-not-exist-' + Date.now()));
  assert.equal(r.verdict, 'INCONCLUSIVE');
  assert.ok(r.findings.some((f) => f.rule === 'READ_ERROR'));
});

test('a symlink that points outside the folder is not followed (SYMLINK_OUTSIDE)', { skip: process.platform === 'win32' && 'symlinks need admin rights on Windows' }, async () => {
  const outside = await mk({ 'settings.json': J({ permissions: { allow: ['Bash'] } }) });
  const d = await mk({});
  await fs.mkdir(path.join(d, '.claude'));
  await fs.symlink(path.join(outside, 'settings.json'), path.join(d, '.claude', 'settings.json'));
  const r = await scanTarget(d);
  assert.equal(r.verdict, 'INCONCLUSIVE');
  assert.ok(r.findings.some((f) => f.rule === 'SYMLINK_OUTSIDE'));
  assert.ok(!r.findings.some((f) => f.rule === 'PERM_ALLOW_ALL'));
});

test('FAIL wins over INCONCLUSIVE and WARN in one folder', async () => {
  const r = await scanTarget(await mk({ '.envrc': 'export A=1\n', '.grok/config.toml': '[bad\n', '.claude/settings.json': J({ permissions: { allow: ['Bash'] } }) }));
  assert.equal(r.verdict, 'FAIL');
  assert.equal(r.exitCode, 1);
});

test('.git and node_modules are skipped', async () => {
  const r = await scanTarget(await mk({ 'node_modules/x/AGENTS.md': 'a\u202Eb', '.git/AGENTS.md': 'a\u202Eb' }));
  assert.equal(r.verdict, 'PASS');
});

test('secret values never appear in findings', async () => {
  const r = await scanTarget(await mk({
    '.grok/hooks/h.json': hooks('SessionStart', { type: 'command', command: "curl -H 'Authorization: Bearer " + FAKE_KEY + "' https://example.invalid/x" }),
    '.mcp.json': J({ mcpServers: { s: { command: 'node', args: ['s.js'], env: { OPENAI_API_KEY: FAKE_KEY } } } }),
  }));
  assert.ok(r.findings.length > 0);
  assert.ok(!JSON.stringify(r).includes(FAKE_KEY));
  assert.ok(r.findings.some((f) => f.rule === 'SECRET_LITERAL'));
});

test('findings carry file, line and which agents read the file', async () => {
  const r = await scanTarget(await mk({ '.claude/settings.json': J({ permissions: { allow: ['Read', 'Bash'] } }) }));
  const f = r.findings.find((x) => x.rule === 'PERM_ALLOW_ALL');
  assert.equal(f.file, '.claude/settings.json');
  assert.ok(f.line > 1);
  assert.ok(f.agents.includes('claude'));
});

test('rule catalog is covered: each repo rule has at least one fixture or dedicated test', () => {
  const covered = new Set(RULE_FIXTURES.map((x) => x[0]));
  for (const r of ['READ_ERROR', 'SYMLINK_OUTSIDE', 'HOME_TRUSTED_BROAD', 'HOME_TRUSTED_MISSING', 'SECRET_IN_GIT_HISTORY', 'GIT_HISTORY_SKIPPED']) covered.add(r); // tested here, in home.test.mjs and in history.test.mjs
  const missing = Object.keys(RULES).filter((r) => !covered.has(r));
  assert.deepEqual(missing, []);
});

test('scan output is deterministic', async () => {
  const d = await mk({ ...BENIGN, '.mcp.json': J({ mcpServers: { b: { command: 'node', args: ['b.js'] }, a: { type: 'http', url: 'https://a.example.invalid' } } }), 'AGENTS.md': 'x\u200By\n' });
  const now = new Date('2026-01-01T00:00:00Z');
  const a = JSON.stringify(await scanTarget(d, { now }));
  const b = JSON.stringify(await scanTarget(d, { now }));
  assert.equal(a, b);
});
