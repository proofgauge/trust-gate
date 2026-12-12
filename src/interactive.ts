import { promises as fs } from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import type { Readable, Writable } from 'node:stream';
import type { Lang } from './types.js';

export interface InteractiveIO { input: Readable; output: Writable }

/** Words shown to the person. Plain language on purpose. */
const T = {
  en: {
    title: 'trust-gate: guided mode',
    intro: [
      'Before you let an AI coding agent (Grok Build, Claude Code, Cursor, Codex) work in a folder,',
      'this checks the folder\'s agent settings for things that could run commands or hide instructions.',
      'It only reads files. Nothing is run and nothing is sent anywhere.',
      'Press Enter to accept the answer shown in [brackets].',
    ],
    q1: 'Step 1/3. What would you like to do?\n  [1] Check a folder\n  [2] Try the demo first (a safe and a risky sample, takes a few seconds)\n  (default: 1)\n  > ',
    q2: 'Step 2/3. Which folder should be checked?\n  Drag the folder into this window, or paste its path, then press Enter.\n  > ',
    q3: 'Step 3/3. Also check the approvals your agents have saved on this computer? [y/N]\n  Only approval settings are read. Login, key and password files are never opened.\n  > ',
    missing: (p: string) => 'Cannot find this folder: ' + p + '\n  Check the path and try again.',
    notDir: (p: string) => 'This is a file, not a folder: ' + p + '\n  Please drag the whole folder.',
    tooMany: 'Too many wrong answers. Nothing was checked.',
    noInput: 'No answer received. Nothing was checked.',
    resultTitle: 'In plain words:',
    PASS: 'PASS: no risky agent settings were found in the files checked. This is not a guarantee of safety.',
    WARN: 'WARN: nothing clearly dangerous, but some settings deserve a look. Each item above says what to check.',
    FAIL: 'FAIL: something can run commands, send data out, switch off approval prompts, or hide instructions. Do not trust this folder until you have read the items above.',
    INCONCLUSIVE: 'INCONCLUSIVE: some files could not be checked. This is NOT a pass.',
    demoOk: 'The demo worked: the safe sample passed and the risky sample was caught.',
    demoBad: 'The demo did not give the expected result. Please report this as a bug.',
    error: 'Nothing was checked because of a setup problem (see the message above).',
    report: 'Open this file in your browser to read the report:',
    exit: 'Exit code',
  },
  ja: {
    title: 'trust-gate ガイドモード',
    intro: [
      'AIコーディングエージェント（Grok Build、Claude Code、Cursor、Codex）にフォルダを任せる前に、',
      'そのフォルダの設定に「勝手にコマンドを動かす」「見えない指示を隠す」ものがないかを調べます。',
      'ファイルを読むだけです。何も実行せず、どこにも送信しません。',
      '[かっこ] の答えでよければ、そのままEnterを押してください。',
    ],
    q1: 'ステップ1/3　何をしますか？\n  [1] フォルダを調べる\n  [2] まずデモを見る（安全な例と危険な例。数秒で終わります）\n  （何も入力しなければ 1）\n  > ',
    q2: 'ステップ2/3　調べるフォルダはどれですか？\n  フォルダをこの画面にドラッグするか、場所（パス）を貼り付けて、Enterを押してください。\n  > ',
    q3: 'ステップ3/3　このパソコンに保存されている、エージェントへの「許可」もあわせて調べますか？ [y/N]\n  読むのは許可の設定だけです。ログイン情報・鍵・パスワードのファイルは開きません。\n  > ',
    missing: (p: string) => 'フォルダが見つかりません：' + p + '\n  場所（パス）を確かめて、もう一度入力してください。',
    notDir: (p: string) => 'これはフォルダではなくファイルです：' + p + '\n  フォルダごとドラッグしてください。',
    tooMany: '入力が合わなかったため、何も調べずに終了します。',
    noInput: '入力がなかったため、何も調べずに終了します。',
    resultTitle: '結果をやさしく言うと：',
    PASS: 'PASS（合格）：調べたファイルには、危険そうな設定は見つかりませんでした。安全の保証ではありません。',
    WARN: 'WARN（要確認）：明らかに危険なものはありませんが、見ておきたい設定があります。上の各項目に確認することが書いてあります。',
    FAIL: 'FAIL（危険）：コマンドの実行、外部への送信、確認の無効化、見えない指示などが見つかりました。上の項目を読むまで、このフォルダを信頼しないでください。',
    INCONCLUSIVE: 'INCONCLUSIVE（判定不能）：調べられなかったファイルがあります。合格ではありません。',
    demoOk: 'デモは成功です。安全な例は合格し、危険な例はきちんと検出されました。',
    demoBad: 'デモが期待どおりになりませんでした。不具合として報告してください。',
    error: '設定に問題があり、何も調べませんでした（上のメッセージを確認してください）。',
    report: 'このファイルをブラウザで開くと、レポートが読めます：',
    exit: '終了コード',
  },
} as const;

/** Removes the quotes and spaces that drag-and-drop or copy-paste adds around a path. */
export function cleanPath(raw: string): string {
  let s = raw.trim();
  for (let i = 0; i < 2; i++) {
    if (s.length >= 2 && ((s[0] === '"' && s[s.length - 1] === '"') || (s[0] === "'" && s[s.length - 1] === "'"))) s = s.slice(1, -1).trim();
  }
  if (s.startsWith('& ')) s = cleanPath(s.slice(2)); // PowerShell drag-and-drop adds "& '...'"
  if (process.platform !== 'win32') s = s.replace(/\\(.)/g, '$1'); // macOS / Linux write /My\ Folder
  return s;
}

class Lines {
  private queue: string[] = [];
  private waiters: ((v: string | null) => void)[] = [];
  private closed = false;
  private rl: readline.Interface;
  constructor(private io: InteractiveIO) {
    this.rl = readline.createInterface({ input: io.input, terminal: false });
    this.rl.on('line', (l) => { const w = this.waiters.shift(); if (w) w(l); else this.queue.push(l); });
    this.rl.on('close', () => { this.closed = true; for (const w of this.waiters.splice(0)) w(null); });
  }
  ask(prompt: string): Promise<string | null> {
    this.io.output.write(prompt);
    const q = this.queue.shift();
    if (q !== undefined) return Promise.resolve(q);
    if (this.closed) return Promise.resolve(null);
    return new Promise((res) => this.waiters.push(res));
  }
  close() { this.rl.close(); }
}

export interface InteractiveResult { lang: Lang; args: string[]; outDir: string; demo: boolean }

export const DEFAULT_OUT = './trust-gate-report';

/** Asks the questions. Returns the command-line arguments to run, or an exit code when no usable answer came. */
export async function collect(io: InteractiveIO, lang: Lang | undefined): Promise<InteractiveResult | number> {
  const lines = new Lines(io);
  const out = (s: string) => io.output.write(s + '\n');
  try {
    if (!lang) {
      const a = await lines.ask('Language / 言語? [1] English  [2] 日本語 (default: 1)\n  > ');
      if (a === null) { out('\n' + T.en.noInput); return 3; }
      lang = /^\s*(2|ja|jp|japanese|日本語)\s*$/i.test(a) ? 'ja' : 'en';
    }
    const t = T[lang];
    out('');
    out(t.title);
    for (const l of t.intro) out('  ' + l);
    out('');

    const m = await lines.ask(t.q1);
    if (m === null) { out('\n' + t.noInput); return 3; }
    if (/^\s*2\s*$|demo|デモ/i.test(m)) return { lang, demo: true, outDir: DEFAULT_OUT, args: ['--demo', '--report', 'html', '--out', DEFAULT_OUT, '--lang', lang] };

    let target = '';
    for (let tries = 0; tries < 3; tries++) {
      const a = await lines.ask(t.q2);
      if (a === null) { out('\n' + t.noInput); return 3; }
      const p = cleanPath(a);
      let st: import('node:fs').Stats | undefined;
      try { st = await fs.stat(path.resolve(p || '\u0000')); } catch { st = undefined; }
      if (p && st?.isDirectory()) { target = p; break; }
      out(p && st ? t.notDir(p) : t.missing(p || '(empty)'));
      if (tries === 2) { out(t.tooMany); return 3; }
    }

    const h = await lines.ask(t.q3);
    const audit = h !== null && /^\s*(y|yes|はい|ok)\s*$/i.test(h);
    const args = [target, '--report', 'all', '--out', DEFAULT_OUT, '--lang', lang];
    if (audit) args.push('--audit-home');
    return { lang, args, outDir: DEFAULT_OUT, demo: false };
  } finally {
    lines.close();
  }
}

export function plainSummary(c: InteractiveResult, code: number): string {
  const t = T[c.lang];
  const L: string[] = ['', '----', t.resultTitle];
  const html = c.demo ? path.join(path.resolve(c.outDir), 'risky-sample', 'report.html') : path.join(path.resolve(c.outDir), 'report.html');
  if (c.demo) L.push('  ' + (code === 0 ? t.demoOk : t.demoBad));
  else L.push('  ' + (code === 0 ? t.PASS : code === 1 ? t.FAIL : code === 2 ? t.INCONCLUSIVE : t.WARN));
  L.push('', t.report, '  ' + html);
  L.push('', t.exit + ': ' + code + ' (0 = PASS, 1 = FAIL, 2 = INCONCLUSIVE, 3 = WARN)');
  return L.join('\n');
}

export { T as interactiveText };
