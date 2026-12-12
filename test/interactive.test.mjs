import test from 'node:test';
import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { run } from '../dist/cli.js';
import { cleanPath } from '../dist/interactive.js';
import { RULE_FIXTURES, BENIGN, mk } from './fixtures.mjs';

async function wizard(lines, args = ['-i']) {
  const input = new PassThrough();
  const output = new PassThrough();
  let text = '';
  output.on('data', (c) => { text += c; });
  input.end(lines.map((l) => l + '\n').join(''));
  const code = await run(args, { stdin: input, stdout: output, stderr: output, isTTY: false });
  return { code, text };
}

const cwd = process.cwd();
test.beforeEach(async () => { process.chdir(await mk({})); });
test.after(() => process.chdir(cwd));

test('English wizard: check a folder, report files written, plain summary', async () => {
  const d = await mk(BENIGN);
  const { code, text } = await wizard(['1', '1', d, 'n']);
  assert.equal(code, 0, text);
  assert.match(text, /Step 1\/3/);
  assert.match(text, /Step 3\/3/);
  assert.match(text, /In plain words:/);
  assert.match(text, /report\.html/);
  await fs.access(path.join('trust-gate-report', 'report.html'));
  await fs.access(path.join('trust-gate-report', 'report.json'));
});

test('Japanese wizard: FAIL is explained in plain Japanese', async () => {
  const d = await mk(RULE_FIXTURES.find((x) => x[0] === 'HOOK_COMMAND')[2]);
  const { code, text } = await wizard(['2', '', d, '']);
  assert.equal(code, 1);
  assert.match(text, /ステップ2\/3/);
  assert.match(text, /結果をやさしく言うと/);
  assert.match(text, /FAIL（危険）/);
  assert.equal(text.split('免責').length - 1, 1, 'one disclaimer');
});

test('wizard demo option runs the demo and writes the risky report', async () => {
  const { code, text } = await wizard(['1', '2']);
  assert.equal(code, 0, text);
  assert.match(text, /The demo worked/);
  await fs.access(path.join('trust-gate-report', 'risky-sample', 'report.html'));
});

test('drag-and-drop paths with quotes or escaped spaces are accepted', async () => {
  const d = await mk({ 'My Project/AGENTS.md': 'Run tests.\n' });
  const p = path.join(d, 'My Project');
  const { code } = await wizard(['1', '1', '"' + p + '"', 'n']);
  assert.equal(code, 0);
  assert.equal(cleanPath("'" + p + "'"), p);
  assert.equal(cleanPath("& '" + p + "'"), p);
  if (process.platform !== 'win32') assert.equal(cleanPath(p.replace(/ /g, '\\ ')), p);
});

test('a file instead of a folder gets a clear message; three wrong answers end with exit 3', async () => {
  const d = await mk({ 'a.txt': 'x' });
  const { code, text } = await wizard(['1', '1', path.join(d, 'a.txt'), 'nope-1', 'nope-2']);
  assert.equal(code, 3);
  assert.match(text, /This is a file, not a folder/);
  assert.match(text, /Too many wrong answers/);
});

test('no answer at all exits 3 without hanging', async () => {
  assert.equal((await wizard([])).code, 3);
  assert.equal((await wizard(['1'])).code, 3);
});

test('--audit-home answer adds the home check (using a decoy home)', async () => {
  const home = await mk({ '.claude/settings.json': JSON.stringify({ permissions: { allow: ['Bash(*)'] } }) });
  const d = await mk(BENIGN);
  const input = ['1', '1', d, 'y'];
  const old = process.env.HOME, oldUp = process.env.USERPROFILE;
  process.env.HOME = home; process.env.USERPROFILE = home;
  try {
    const { code, text } = await wizard(input);
    assert.equal(code, 3, text);
    assert.match(text, /Your saved settings/);
  } finally { process.env.HOME = old; process.env.USERPROFILE = oldUp; }
});
