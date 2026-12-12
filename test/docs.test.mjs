import test from 'node:test';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { render } from '../scripts/gen-rules.mjs';
import { DISCLAIMER_EN, DISCLAIMER_JA, scanTarget } from '../dist/index.js';

const read = (p) => fs.readFile(new URL('../' + p, import.meta.url), 'utf8');

test('docs/rules.md and docs/rules.ja.md match the rule catalog in the code', async () => {
  assert.equal((await read('docs/rules.md')).replace(/\r\n/g, '\n'), render('en'));
  assert.equal((await read('docs/rules.ja.md')).replace(/\r\n/g, '\n'), render('ja'));
});

test('README files and beginner guides have exactly one disclaimer section, same text as the tool', async () => {
  for (const [p, head, text] of [['README.md', '## Disclaimer', DISCLAIMER_EN], ['docs/beginner-en.md', '## Disclaimer', DISCLAIMER_EN], ['README.ja.md', '## 免責', DISCLAIMER_JA], ['docs/beginner-ja.md', '## 免責', DISCLAIMER_JA]]) {
    const s = await read(p);
    assert.equal(s.split(head).length - 1, 1, p + ' heading');
    assert.equal(s.split(text).length - 1, 1, p + ' text');
  }
});

test('README files carry the Built with Grok Bot / Development scope note and links', async () => {
  for (const p of ['README.md', 'README.ja.md']) {
    const s = await read(p);
    assert.match(s, /Grok Bot/);
    assert.ok(s.includes('https://proofgauge.github.io/') && s.includes('https://x.com/proofgauge'), p);
    assert.ok(s.indexOf('Grok Bot') < 1500, p + ': note near the top');
  }
});

test('this repository passes its own check', async () => {
  const r = await scanTarget(fileURLToPath(new URL('..', import.meta.url)));
  assert.equal(r.verdict, 'PASS', r.findings.map((f) => f.rule + ' ' + f.file).join('\n'));
});
