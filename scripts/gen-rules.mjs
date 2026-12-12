// Writes docs/rules.md and docs/rules.ja.md from the rule catalog in the code,
// so the documentation always matches what the tool reports. Run: npm run build && node scripts/gen-rules.mjs
import { promises as fs } from 'node:fs';
import { RULES } from '../dist/index.js';

const ORDER = ['FAIL', 'WARN', 'INCONCLUSIVE', 'INFO'];
const HEAD = {
  en: { title: '# trust-gate rules', intro: 'Every finding trust-gate can report, with the same plain-language text the tool prints. Generated from the code by scripts/gen-rules.mjs.', cols: '| Severity | Rule | What it means | Why it matters | What to check |' },
  ja: { title: '# trust-gate のルール一覧', intro: 'trust-gate が出す指摘の一覧です。説明文はツールの表示と同じものです（scripts/gen-rules.mjs でコードから生成）。', cols: '| 重さ | ルール | 内容 | なぜ大事か | 確認すること |' },
};
export function render(lang) {
  const h = HEAD[lang];
  const rows = Object.entries(RULES).sort((a, b) => ORDER.indexOf(a[1].severity) - ORDER.indexOf(b[1].severity));
  const esc = (s) => s.replace(/\|/g, '\\|');
  return [h.title, '', h.intro, '', h.cols, '|---|---|---|---|---|', ...rows.map(([id, r]) => '| ' + r.severity + ' | ' + id + ' | ' + esc(r[lang].title) + ' | ' + esc(r[lang].why) + ' | ' + esc(r[lang].check) + ' |'), ''].join('\n');
}
if (process.argv[1] && process.argv[1].endsWith('gen-rules.mjs')) {
  await fs.writeFile(new URL('../docs/rules.md', import.meta.url), render('en'));
  await fs.writeFile(new URL('../docs/rules.ja.md', import.meta.url), render('ja'));
}
