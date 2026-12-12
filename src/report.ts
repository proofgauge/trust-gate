import type { Finding, Lang, Report, Severity, Verdict } from './types.js';
import { RULES, ruleText } from './explain.js';
import { DISCLAIMER_EN, DISCLAIMER_JA } from './disclaimer.js';
import { remediation } from './remediation.js';

const BT = '\x60';

export function verdictOf(findings: Finding[]): Verdict {
  if (findings.some((f) => f.severity === 'FAIL')) return 'FAIL';
  if (findings.some((f) => f.severity === 'INCONCLUSIVE')) return 'INCONCLUSIVE';
  if (findings.some((f) => f.severity === 'WARN')) return 'WARN';
  return 'PASS';
}

export function exitCode(v: Verdict): number { return v === 'PASS' ? 0 : v === 'FAIL' ? 1 : v === 'INCONCLUSIVE' ? 2 : 3; }

export const NOT_CHECKED: { en: string; ja: string }[] = [
  { en: 'Nothing was run: no hook, MCP server, script or agent was started, and no remote server was contacted.', ja: '何も実行していません。フック・MCPサーバー・スクリプト・エージェントは起動せず、外部サーバーにも接続していません。' },
  { en: 'Application source code, package.json scripts, git hooks, .vscode/tasks.json and dev containers are not checked.', ja: 'アプリのソースコード、package.json のスクリプト、gitフック、.vscode/tasks.json、開発コンテナは調べていません。' },
  { en: 'Prompt-injection wording is matched with a fixed English/Japanese phrase list; paraphrases and other languages are missed.', ja: 'プロンプトインジェクションの言い回しは、決まった英語・日本語の語句リストで探しています。言い換えや他の言語は見逃します。' },
  { en: 'Plugins, packages and MCP servers that are downloaded later (for example with npx) are not inspected.', ja: 'あとからダウンロードされるプラグイン・パッケージ・MCPサーバー（npx など）の中身は調べていません。' },
  { en: 'Files ignored by .gitignore are still scanned, even though some agents skip them.', ja: '.gitignore で除外されたファイルも調べます（エージェントによっては読みません）。' },
  { en: 'Agent config formats change; this version follows the official documentation checked on 2026-12-12.', ja: 'エージェントの設定形式は変わります。このバージョンは 2026-12-12 に確認した公式ドキュメントに基づきます。' },
  { en: 'Secrets are found by patterns (known key formats, passwords in common commands, and long random-looking strings next to words like "token"), so an unusual secret can be missed and some harmless text can be flagged. Past commits are checked only with --git-history. The only program trust-gate may start is git, with read-only commands, to see whether a file is committed and to read past commits.', ja: '秘密の値はパターン（既知のキー形式、よくあるコマンド内のパスワード、"token" などの語の近くにある長いランダム風の文字列）で探すため、変わった形式の秘密は見逃し、無害な文字列を誤って指摘することもあります。過去のコミットは --git-history を付けたときだけ調べます。trust-gate が起動する可能性のある外部プログラムは git だけで、ファイルがコミット済みか調べる・過去のコミットを読むための読み取り専用コマンドに限ります。' },
];

const AGENT_NAMES: Record<string, string> = { grok: 'Grok Build', claude: 'Claude Code', cursor: 'Cursor / Agents Window', codex: 'Codex', any: 'all agents' };

const T = {
  en: {
    PASS: 'PASS: no risky agent configuration was found in the files checked. This is not a guarantee that the repository is safe.',
    WARN: 'WARN: nothing clearly dangerous, but some settings deserve a look before you trust this folder.',
    FAIL: 'FAIL: something here can run commands, send data out, remove approval prompts, or hide instructions. Read the findings before you trust this folder.',
    INCONCLUSIVE: 'INCONCLUSIVE: some files could not be checked. This is NOT a pass.',
    found: 'Found', detail: 'Detail', why: 'Why it matters', check: 'What to check', readBy: 'read by',
    notes: 'Notes', none: 'No findings.', files: 'Files checked', notChecked: 'Not checked (limits of this tool)', disclaimer: 'Disclaimer',
    target: 'Target', verdict: 'Verdict', exit: 'exit code', home: 'Your saved settings (--audit-home)', repo: 'This folder',
    fix: 'How to fix', gitTracked: 'committed to git', gitIgnored: 'ignored by .gitignore', gitUntracked: 'not committed yet', gitStatus: 'Git status of this file',
    hist: 'Git history', histOff: 'Past commits were not checked. Run again with --git-history to see whether this secret is still in git history (deleting it from the file now does not remove it from old commits).',
    histRan: (c: number, l: number, n: number) => 'checked ' + c + ' commit(s) that touched agent settings files (limit ' + l + '); ' + n + ' distinct secret(s) found',
    histPartial: 'This check was partial (see the INCONCLUSIVE item), so it does not prove the history is clean.',
    histSkipped: (why: string) => 'not checked: ' + why,
    introduced: 'First seen in commit', inCommits: 'seen in', commitsWord: 'commit(s)', still: 'still in the current file', yes: 'yes', no: 'no',
  },
  ja: {
    PASS: 'PASS（合格）：調べたファイルには、危険そうなエージェント設定は見つかりませんでした。リポジトリが安全だという保証ではありません。',
    WARN: 'WARN（要確認）：明らかに危険なものはありませんが、信頼する前に見ておきたい設定があります。',
    FAIL: 'FAIL（危険）：コマンドの実行、外部へのデータ送信、確認の無効化、見えない指示などが見つかりました。信頼する前に内容を読んでください。',
    INCONCLUSIVE: 'INCONCLUSIVE（判定不能）：調べられなかったファイルがあります。合格ではありません。',
    found: '見つかった内容', detail: '詳細', why: 'なぜ大事か', check: '確認すること', readBy: '読むツール',
    notes: 'メモ', none: '指摘はありません。', files: '調べたファイル', notChecked: '調べていないこと（このツールの限界）', disclaimer: '免責',
    target: '対象', verdict: '判定', exit: '終了コード', home: 'あなたの保存済み設定（--audit-home）', repo: 'このフォルダ',
    fix: '対処', gitTracked: 'gitにコミット済み', gitIgnored: '.gitignore で除外', gitUntracked: '未コミット', gitStatus: 'このファイルのgitでの状態',
    hist: 'git履歴', histOff: '過去のコミットは調べていません。--git-history を付けて再実行すると、この秘密がgit履歴に残っているか分かります（今ファイルから消しても古いコミットからは消えません）。',
    histRan: (c: number, l: number, n: number) => '設定ファイルに触れたコミット ' + c + ' 件を確認（上限 ' + l + ' 件）。見つかった秘密：' + n + ' 件',
    histPartial: 'この確認は一部だけです（INCONCLUSIVE の項目を参照）。履歴が安全だという証明にはなりません。',
    histSkipped: (why: string) => '調べられませんでした：' + why,
    introduced: '最初に入ったコミット', inCommits: '登場', commitsWord: '件のコミット', still: '現在のファイルにも残っている', yes: 'はい', no: 'いいえ',
  },
};

export function plain(v: Verdict, lang: Lang): string { return T[lang][v]; }

const ORDER: Record<Severity, number> = { FAIL: 0, INCONCLUSIVE: 1, WARN: 2, INFO: 3 };
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
export function sortFindings(fs: Finding[]): Finding[] {
  return [...fs].sort((a, b) => (a.scope === b.scope ? 0 : a.scope === 'repo' ? -1 : 1) || ORDER[a.severity] - ORDER[b.severity] || cmp(a.file, b.file) || (a.line ?? 0) - (b.line ?? 0) || (a.column ?? 0) - (b.column ?? 0) || cmp(a.rule, b.rule) || cmp(a.evidence ?? '', b.evidence ?? '') || cmp(a.detail ?? '', b.detail ?? ''));
}

type TT = (typeof T)[Lang];
const fixOf = (f: Finding, lang: Lang): string | undefined => (f.secretKind ? remediation(f.provider, f.secretKind, lang) : undefined);
const gitOf = (f: Finding, t: TT): string | undefined => (f.gitStatus ? (f.gitStatus === 'tracked' ? t.gitTracked : f.gitStatus === 'ignored' ? t.gitIgnored : t.gitUntracked) : undefined);
const histLine = (f: Finding, t: TT): string | undefined => (f.commit ? t.introduced + ' ' + f.commit + (f.commitDate ? ' (' + f.commitDate + ')' : '') + ' · ' + t.inCommits + ' ' + (f.seenInCommits ?? 1) + ' ' + t.commitsWord + ' · ' + t.still + ': ' + (f.stillInCurrentFile ? t.yes : t.no) : undefined);
function histSummary(r: Report, t: TT): string | undefined {
  const h = r.history;
  if (h) return h.checked ? t.histRan(h.commits, h.limit, h.secrets) + (h.truncated || h.shallow ? ' ' + t.histPartial : '') : t.histSkipped(h.reason ?? '');
  return r.findings.some((f) => f.rule === 'PERMISSION_RULE_SECRET') ? t.histOff : undefined;
}

const loc = (f: Finding) => f.file + (f.line ? ':' + f.line + (f.column ? ':' + f.column : '') : '');
const agentsOf = (f: Finding) => f.agents.map((a) => AGENT_NAMES[a] ?? a).join(', ');

export function toText(r: Report, lang: Lang, opts: { footer?: boolean } = {}): string {
  const t = T[lang];
  const out: string[] = [];
  out.push('trust-gate ' + r.version + '  ·  ' + t.target + ': ' + r.target);
  out.push(t.verdict + ': ' + r.verdict + '  (' + t.exit + ' ' + r.exitCode + ')');
  out.push(plain(r.verdict, lang));
  out.push('FAIL ' + r.counts.FAIL + '  ·  WARN ' + r.counts.WARN + '  ·  INCONCLUSIVE ' + r.counts.INCONCLUSIVE + '  ·  INFO ' + r.counts.INFO);
  out.push('');
  const main = r.findings.filter((f) => f.severity !== 'INFO');
  if (!main.length) out.push(t.none, '');
  let lastScope = '';
  for (const f of main) {
    if (r.auditHome && f.scope !== lastScope) { out.push('— ' + (f.scope === 'home' ? t.home : t.repo) + ' —'); lastScope = f.scope; }
    const x = ruleText(f.rule, lang);
    out.push('[' + f.severity + '] ' + x.title + '  (' + f.rule + ')');
    out.push('    ' + loc(f) + '  ·  ' + t.readBy + ': ' + agentsOf(f));
    if (f.evidence) out.push('    ' + t.found + ': ' + f.evidence);
    if (f.detail) out.push('    ' + t.detail + ': ' + f.detail);
    out.push('    ' + t.why + ': ' + x.why);
    out.push('    ' + t.check + ': ' + x.check);
    const fx = fixOf(f, lang); if (fx) out.push('    ' + t.fix + ': ' + fx);
    const gs = gitOf(f, t); if (gs) out.push('    ' + t.gitStatus + ': ' + gs);
    const hl = histLine(f, t); if (hl) out.push('    ' + hl);
    out.push('');
  }
  const hs = histSummary(r, t);
  if (hs) out.push(t.hist + ': ' + hs, '');
  const info = r.findings.filter((f) => f.severity === 'INFO');
  if (info.length) {
    out.push(t.notes + ':');
    for (const f of info) out.push('  - ' + ruleText(f.rule, lang).title + ': ' + loc(f) + (f.detail ? ' (' + f.detail + ')' : f.evidence ? ' (' + f.evidence + ')' : ''));
    out.push('');
  }
  out.push(t.files + ': ' + r.files.length);
  if (opts.footer !== false) out.push('', footer(lang));
  return out.join('\n') + '\n';
}

export function toJson(r: Report): string {
  const explained = r.findings.map((f) => ({ ...f, explain: { en: ruleText(f.rule, 'en'), ja: ruleText(f.rule, 'ja') } }));
  return JSON.stringify({ ...r, findings: explained, notChecked: NOT_CHECKED, disclaimer: { en: DISCLAIMER_EN, ja: DISCLAIMER_JA } }, null, 2) + '\n';
}

const md = (s: unknown) => String(s ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').replace(/</g, '&lt;').split(BT).join("'");
const code = (s: string) => BT + s + BT;

export function toMarkdown(r: Report, lang: Lang): string {
  const t = T[lang];
  const o: string[] = [];
  o.push('# trust-gate report', '');
  o.push('- ' + t.target + ': ' + md(r.target));
  o.push('- ' + t.verdict + ': **' + r.verdict + '** (' + t.exit + ' ' + r.exitCode + ')');
  o.push('- trust-gate ' + r.version + ', ' + r.scannedAt, '');
  o.push(plain(r.verdict, lang), '');
  o.push('| Severity | Rule | Location | ' + t.found + ' |');
  o.push('|---|---|---|---|');
  for (const f of r.findings) o.push('| ' + f.severity + ' | ' + md(ruleText(f.rule, lang).title) + ' (' + code(f.rule) + ') | ' + md(loc(f)) + ' | ' + md(f.evidence ?? f.detail ?? '') + ' |');
  if (!r.findings.length) o.push('| — | ' + t.none + ' | | |');
  o.push('');
  const rules = [...new Set(r.findings.map((f) => f.rule))];
  if (rules.length) {
    o.push('## ' + t.why + ' / ' + t.check, '');
    for (const id of rules) { const x = ruleText(id, lang); o.push('- **' + md(x.title) + '** (' + code(id) + '): ' + md(x.why) + ' ' + md(x.check)); }
    o.push('');
  }
  const fixes = [...new Set(r.findings.map((f) => fixOf(f, lang)).filter((x): x is string => !!x))];
  if (fixes.length) { o.push('## ' + t.fix, ''); for (const x of fixes) o.push('- ' + md(x)); o.push(''); }
  const hsum = histSummary(r, t);
  if (hsum) {
    o.push('## ' + t.hist, '', md(hsum), '');
    for (const f of r.findings.filter((x) => x.commit)) o.push('- ' + code(md(f.file)) + ': ' + md(histLine(f, t) ?? '') + (f.evidence ? ' — ' + md(f.evidence) : ''));
    if (r.findings.some((x) => x.commit)) o.push('');
  }
  o.push('## ' + t.files, '');
  o.push('| File | Kind | ' + t.readBy + ' | SHA-256 |');
  o.push('|---|---|---|---|');
  for (const f of r.files) o.push('| ' + md(f.file) + ' | ' + f.kind + ' | ' + f.agents.map((a) => AGENT_NAMES[a] ?? a).join(', ') + ' | ' + code(f.sha256.slice(0, 16) + '…') + ' |');
  o.push('', '## ' + t.notChecked, '');
  for (const n of NOT_CHECKED) o.push('- ' + n[lang]);
  o.push('', '## ' + t.disclaimer, '');
  o.push(lang === 'ja' ? DISCLAIMER_JA : DISCLAIMER_EN);
  return o.join('\n') + '\n';
}

const esc = (s: unknown) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

export function toHtml(r: Report, lang: Lang): string {
  const t = T[lang];
  const color: Record<string, string> = { PASS: '#1a7f37', WARN: '#9a6700', FAIL: '#cf222e', INCONCLUSIVE: '#57606a', INFO: '#57606a' };
  const cards = r.findings.map((f) => {
    const x = ruleText(f.rule, lang);
    return '<article class="f"><div class="h"><span class="b" style="background:' + color[f.severity] + '">' + f.severity + '</span> <strong>' + esc(x.title) + '</strong> <code>' + esc(f.rule) + '</code></div>' +
      '<div class="m"><code>' + esc(loc(f)) + '</code> · ' + esc(t.readBy) + ': ' + esc(agentsOf(f)) + (f.scope === 'home' ? ' · ' + esc(t.home) : '') + '</div>' +
      (f.evidence ? '<div><span class="k">' + esc(t.found) + ':</span> <code>' + esc(f.evidence) + '</code></div>' : '') +
      (f.detail ? '<div><span class="k">' + esc(t.detail) + ':</span> ' + esc(f.detail) + '</div>' : '') +
      '<div><span class="k">' + esc(t.why) + ':</span> ' + esc(x.why) + '</div>' +
      '<div><span class="k">' + esc(t.check) + ':</span> ' + esc(x.check) + '</div>' +
      (fixOf(f, lang) ? '<div><span class="k">' + esc(t.fix) + ':</span> ' + esc(fixOf(f, lang)) + '</div>' : '') +
      (gitOf(f, t) ? '<div><span class="k">' + esc(t.gitStatus) + ':</span> ' + esc(gitOf(f, t)) + '</div>' : '') +
      (histLine(f, t) ? '<div>' + esc(histLine(f, t)) + '</div>' : '') + '</article>';
  }).join('\n');
  const files = r.files.map((f) => '<tr><td><code>' + esc(f.file) + '</code></td><td>' + esc(f.kind) + '</td><td>' + esc(f.agents.map((a) => AGENT_NAMES[a] ?? a).join(', ')) + '</td><td><code>' + esc(f.sha256) + '</code></td></tr>').join('\n');
  return '<!doctype html>\n<html lang="' + lang + '"><head><meta charset="utf-8">\n' +
    '<meta http-equiv="Content-Security-Policy" content="default-src ' + "'none'; style-src 'unsafe-inline'" + '">\n' +
    '<meta name="viewport" content="width=device-width, initial-scale=1">\n<title>trust-gate report: ' + esc(r.verdict) + '</title>\n' +
    '<style>body{font-family:system-ui,-apple-system,"Segoe UI","Hiragino Sans","Noto Sans JP",sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#1f2328;line-height:1.55}' +
    '.v{font-size:1.6rem;font-weight:700;color:#fff;padding:.6rem 1rem;border-radius:8px;display:inline-block}' +
    '.f{border:1px solid #d0d7de;border-radius:8px;padding:.7rem 1rem;margin:.7rem 0}.b{color:#fff;border-radius:4px;padding:0 .4rem;font-size:.8rem;font-weight:700}' +
    '.m{color:#57606a;font-size:.9rem}.k{font-weight:600}code{background:#f6f8fa;padding:0 .25rem;border-radius:4px;word-break:break-all}table{border-collapse:collapse;width:100%;font-size:.85rem}td,th{border:1px solid #d0d7de;padding:.3rem;text-align:left}</style></head><body>\n' +
    '<h1>trust-gate report</h1>\n<p><span class="v" style="background:' + color[r.verdict] + '">' + esc(r.verdict) + '</span> ' + esc(t.exit) + ' ' + r.exitCode + '</p>\n' +
    '<p>' + esc(plain(r.verdict, lang)) + '</p>\n' +
    '<p>' + esc(t.target) + ': <code>' + esc(r.target) + '</code> · trust-gate ' + esc(r.version) + ' · ' + esc(r.scannedAt) + '<br>FAIL ' + r.counts.FAIL + ' · WARN ' + r.counts.WARN + ' · INCONCLUSIVE ' + r.counts.INCONCLUSIVE + ' · INFO ' + r.counts.INFO + '</p>\n' +
    (cards || '<p>' + esc(t.none) + '</p>') + '\n' +
    (histSummary(r, t) ? '<h2>' + esc(t.hist) + '</h2>\n<p>' + esc(histSummary(r, t)) + '</p>\n' : '') +
    '<h2>' + esc(t.files) + ' (' + r.files.length + ')</h2>\n<table><tr><th>File</th><th>Kind</th><th>' + esc(t.readBy) + '</th><th>SHA-256</th></tr>\n' + files + '</table>\n' +
    '<h2>' + esc(t.notChecked) + '</h2>\n<ul>' + NOT_CHECKED.map((n) => '<li>' + esc(n[lang]) + '</li>').join('') + '</ul>\n' +
    '<h2>' + esc(t.disclaimer) + '</h2>\n<p>' + esc(lang === 'ja' ? DISCLAIMER_JA : DISCLAIMER_EN) + '</p>\n</body></html>\n';
}

export function counts(fs: Finding[]): Record<Severity, number> {
  const c: Record<Severity, number> = { FAIL: 0, WARN: 0, INCONCLUSIVE: 0, INFO: 0 };
  for (const f of fs) c[f.severity]++;
  return c;
}

export { RULES };

/** The limits list and the one disclaimer, printed once at the end of console output. */
export function footer(lang: Lang): string {
  const t = T[lang];
  return [t.notChecked + ':', ...NOT_CHECKED.map((n) => '  - ' + n[lang]), '', t.disclaimer + ': ' + (lang === 'ja' ? DISCLAIMER_JA : DISCLAIMER_EN)].join('\n');
}
