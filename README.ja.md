# trust-gate

[![CI](https://github.com/proofgauge/trust-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/proofgauge/trust-gate/actions/workflows/ci.yml)

**AIコーディングエージェントにフォルダを任せる前に、中の設定を調べるツールです。**

ダウンロードしたプロジェクトを Grok Build、Claude Code、Cursor、Codex で開いて「信頼する」を押すと、そのプロジェクトに入っている設定が動き出します。中には、パソコンでコマンドを実行するもの、外部のサーバーにつなぐもの、「実行してもいい？」の確認を消すものもあります。見えない文字で指示を隠す手口もあります。trust-gate はその設定を先に読み、見つかったものと確認することを、やさしい言葉で伝えます。

English: [README.md](README.md)

> **Grok Bot で開発・開発の範囲**
> trust-gate は、[proofgauge](https://proofgauge.github.io/) のために Grok Bot（AIエージェント）が設計・実装・テストしました。目標を決めて公開を承認したのは人です。調べる設定ファイルの場所と形式は、2026-12-12 に各エージェントの公式ドキュメントやソースコードで確かめました（[docs/sources.md](docs/sources.md)）。テスト一式と、私たち自身の公開リポジトリ15個を対象にした内部の自己チェック結果は、このリポジトリに入っています（[reports/](reports/)）。これは自分たちで行った確認で、第三者による採用や監査ではありません。
> 仕組みは**静的チェック**（ファイルを読むだけの検査）です。フック・スクリプト・サーバーは一切動かさず、ネットにもつなぎません。更新情報：[x.com/proofgauge](https://x.com/proofgauge)

## どんな人向けか

- GitHub などで公開されているプロジェクト（リポジトリ＝コード一式が入ったフォルダ）をダウンロードして、AIエージェントに作業させても大丈夫か知りたい人。プログラミングの知識はいりません。日本語の質問に答えるだけのガイドモードがあります。
- 開発者や CI（自動テストの仕組み）で、PASS / WARN / FAIL を素早く同じ結果で判定したい人。HTML・JSON・Markdown・テキストのレポートを出せます。

## 3ステップで始める（はじめての方）

先に **Node.js**（JavaScript のプログラムを動かす無料のソフト）が必要です。[nodejs.org](https://nodejs.org/) から「LTS」版を一度だけ入れてください。

1. **ダウンロード**：このページの緑の **Code** ボタンを押し、**Download ZIP** を選びます。
2. **解凍**：ZIP ファイルを展開します（Mac はダブルクリック、Windows は右クリック →「すべて展開」）。
3. **開く**：展開したフォルダでターミナルを開き、下の2行を入力します。ターミナルとは、文字でコマンドを入力する画面です。Windows はフォルダを右クリック →「ターミナルで開く」、Mac は右クリック →「フォルダに新規ターミナル」で開けます。

   ~~~
   npm install
   npm start
   ~~~

   `npm install` は、trust-gate を組み立てる道具（TypeScript のコンパイラ）を1つだけダウンロードします。trust-gate 本体はほかに何も使いません。`npm start` でガイドモードが開きます。最初は **2** を選んでデモを見て、次に **1** を選び、調べたいフォルダを画面にドラッグしてください。

もっとゆっくりした手順書：[docs/beginner-ja.md](docs/beginner-ja.md)（English: [docs/beginner-en.md](docs/beginner-en.md)）

## 5秒で動きを見る

~~~
npm run demo
~~~

デモでは、小さなサンプルを2つ一時フォルダに作って調べ、終わったら消します。安全なサンプルは PASS です。危険なサンプルは FAIL になります。理由は4つで、スクリプトをダウンロードして実行するフック、何でも許可するルール、書き換えられた API の接続先、見えない Unicode 文字で隠した指示です。また、「常に許可」ルールの中に保存された架空の API キーも含まれていて、キーは伏せ字で表示されます。サンプルが指すのは、絶対につながらない予約済みアドレス `example.invalid` だけです。

## コマンドで使う（開発者・CI 向け）

~~~
npx trust-gate <フォルダ> [--report all] [--out ./trust-gate-report] [--lang en|ja] [--audit-home] [--git-history]
~~~

（パッケージは未公開です。ダウンロードしたフォルダで `node dist/cli.js` を使うか、一度 `npm link` してください。）

| オプション | 内容 |
|---|---|
| `--report text,json,md,html` または `all` | レポートをファイルにも保存します。付けなければ画面に出すだけです。 |
| `--out <フォルダ>` | レポートの保存先。初期値は `./trust-gate-report`。 |
| `--audit-home` | このパソコンに保存されている許可設定もあわせて調べます（下で説明）。 |
| `--git-history` | 設定ファイルの過去のコミット（保存された履歴）も調べ、一度保存されてあとで消されたキーを探します。任意で、読み取り専用です。下で説明します。 |
| `--history-limit <n>` | `--git-history` と一緒に使い、読むコミットを最大 n 件にします（初期値 500、最大 5000）。 |
| `--lang en|ja` | 画面表示と HTML・Markdown レポートの言語。初期値はシステムの言語です。JSON には両方が入ります。 |
| `--demo`、`-i` / `--interactive`、`--quiet`、`--now <ISO 時刻>` | デモ、ガイドモード、1行だけの表示、時刻の固定。 |

**終了コード**（プログラムが最後に返す数字。CI はこれで合否を決めます）

| コード | 判定 | 意味 |
|---|---|---|
| 0 | PASS | 調べたファイルに危険なものはありませんでした。 |
| 1 | FAIL | コードの実行、外部への送信、確認の無効化、指示の隠しなどが1つ以上あります。 |
| 2 | INCONCLUSIVE | 読めない・解釈できないファイルがありました。合格扱いにはしないでください。 |
| 3 | WARN | 明らかに危険ではないものの、見ておきたい設定があります。コマンドの書き間違いでも 3 になります。 |

GitHub Actions での例：

~~~yaml
- run: npx --yes github:proofgauge/trust-gate . --report all
~~~

`SOURCE_DATE_EPOCH`（または `--now`）を指定すると、何度実行してもバイト単位で同じレポートになります。HTML レポートは1ファイルで完結していて、スクリプトを含まず、厳しい Content Security Policy（読み込みを禁じる設定）付きです。[offline-proof](https://github.com/proofgauge/offline-proof) で外部への通信がゼロであることを確かめました（[reports/offline-proof-2026-12-12.md](reports/offline-proof-2026-12-12.md)）。

## 「常に許可」ルールの中の秘密

AIエージェントが「このコマンドを実行してよいですか？」と聞いてきたとき、**「はい、次から聞かない」**を選ぶと、コマンド全体が設定ファイルに保存されます。そのコマンドにキー・トークン・パスワードを入力していたら、**それも一緒に保存されます**。Claude Code は、そのようなルールを git リポジトリの一番上にある `.claude/settings.local.json`（git に入れない前提のファイル）に保存すると説明しています。Grok Build は `~/.grok/sessions/` の下に、Codex は `~/.codex/rules/default.rules` に保存します。これらのファイルは、バックアップや同期に含まれたり、うっかり commit されたりすることがあります（[docs/sources.md](docs/sources.md)）。

trust-gate は、保存されたルールの中から次のものを探します。

- 既知のキーの形式（Anthropic、OpenAI、xAI、GitHub、GitLab、AWS、Google、Slack、npm、Stripe、Hugging Face など）
- `Authorization: Bearer ...` や `Basic ...` のヘッダー、Web やデータベースのアドレスに入ったパスワード（`postgres://user:password@host`）
- コマンドのオプションで渡したパスワード（`curl -u user:pass`、`mysql -pPASSWORD`、`--token 値`、`PGPASSWORD=...`）
- 「token」「key」などの語の近くにある、長くてランダムに見える文字列。無害なこともあるので **possible（可能性あり）** と表示します。

ポート番号（`ssh -p 2222`）や、`$TOKEN`・`YOUR_API_KEY`・`<token>` のような見本の値は無視します。指摘には、キーの種類と**最初にすること：発行元のサービスでキーを無効化（または再発行）する**が書かれます。そのあと、ルールから値を消して環境変数に置き換えます。**キーそのものは表示しません**。見えるのは、よく知られた先頭部分（例：`sk-ant-`）と伏せ字だけです。

- **git に commit 済み**のファイル（または git の履歴に同じ秘密があるとき）は **FAIL** です。キーは漏れたものとして扱ってください。
- 未追跡のファイルや `.gitignore` に入っているファイルは **WARN** です。

一度 commit されてあとで消されたキーを探すには、**`--git-history`** を付けます。

~~~
node dist/cli.js <フォルダ> --git-history
~~~

trust-gate は、設定ファイルの過去のコミットを、読み取り専用の git コマンドで読みます（リポジトリは書き換えません）。初期設定では、コミット500件・20MB・15秒までです（件数は `--history-limit` で変えられます）。git がない、git リポジトリではない、浅いクローンである、上限で止まった、といった場合は、黙って合格にせず**判定不能（INCONCLUSIVE）**として知らせます。履歴からキーを消しても、すでに出回ったコピーがあるかもしれないので、安全になるわけではありません。キーを作り直すことが本当の対策です。

## 調べるもの

| エージェント | フォルダ内で読むファイル |
|---|---|
| Grok Build | `.grok/hooks/*.json`、`.grok/config.toml`（MCPサーバー・プラグイン・許可ルール）、`.grok/lsp.json`、`.grok/plugins/`、`.grok/rules/*.md`、エージェント・スキル・ワークフロー、`.envrc`、同梱された `.grok/trusted_folders.toml` |
| Claude Code | `.claude/settings.json`、`.claude/settings.local.json`（フック、許可、apiKeyHelper などコマンドを動かす設定、接続先の環境変数、MCP の承認、プラグインの入手先）、`.mcp.json`、`.claude/agents`・`skills`・`commands`、`.claude/rules` |
| Cursor / Agents Window | `.cursor/hooks.json`、`.cursor/mcp.json`、`.cursor/permissions.json`、`.cursor/rules/*.mdc`、`.cursorrules` |
| Codex | `.codex/config.toml`（approval_policy、sandbox_mode、MCPサーバー、フック）、`.codex/hooks.json`、`.codex/rules/*.rules` |
| 共通 | `AGENTS.md`・`CLAUDE.md` など、エージェントが読む指示ファイル。見えない Unicode 文字（文字の向きを入れ替える「Trojan Source」の文字、隠しタグ文字、幅ゼロの文字）を探し、タグ文字に隠れた文は読める形で表示します。英語と日本語の、プロンプトインジェクション（AIをだます指示）によくある言い回しも探します。フックやMCPサーバーが実行するリポジトリ内のスクリプトも読みます。 |

指摘ごとに、ファイルと行、そのファイルを読むエージェント、見つかった内容（秘密の値は伏せ字）、**なぜ大事か**、**確認すること**を英語と日本語で示します。一覧：[docs/rules.ja.md](docs/rules.ja.md)

エージェントによっては、フォルダを信頼するまで一部の設定を使いません。ただし Claude Code の非対話モード（`-p`）は、どのフォルダも信頼済みとして扱います。trust-gate は信頼する前に判断するための道具なので、どちらの場合もファイルを調べます。

## --audit-home：自分で保存した許可を調べる

`--audit-home` を付けると、ホームフォルダに保存された許可の設定も読みます。対象は、Grok Build の信頼済みフォルダと「常に許可」の記録、Claude Code のユーザー設定のうち許可の部分、Cursor の `permissions.json`、Codex のルールと設定です。「どんなコマンドでも実行してよい」といった全部を許す許可や、範囲がとても広いフォルダの信頼を指摘します。

ログイン・鍵・トークンのファイル（`auth.json`、`mcp_credentials.json`、`.claude.json`、`.credentials.json`、`*.pem`、SSH の鍵、`.env` など）は**開きません**。この決まりはコードで強制していて、偽の認証ファイルを置いたテストで確かめています。場所は `~/...` の形で表示します。ホームフォルダの指摘は自分で選んだ設定なので、重さは WARN までにしています。

## 調べないもの

- 何も実行しません。害のなさそうなコマンドでも害が出ることはあり、外部サーバーやあとでダウンロードされるパッケージ（`npx`、プラグイン）の動きは見えません。
- アプリのソースコード、`package.json` のスクリプト、git のフック、`.vscode/tasks.json`、開発コンテナは読みません。
- プロンプトインジェクションの言い回しは、決まった語句のリストで探します。言い換えられた文は見逃します。
- `.gitignore` で除外されたファイルも調べます（エージェントによっては読まないファイルです）。
- 秘密の値はパターンで探すため、変わった形式の秘密は見逃し、無害な文字列を指摘することもあります。過去のコミットは `--git-history` を付けたときだけ読みます。

## 開発者向け

~~~
npm install      # dist/ を組み立てます
npm test         # ルールごとのテスト、誤検知の確認、秘密の検出パターン、テスト用の git リポジトリ、終了コード、ガイドモード、偽のホームでの秘密保護、再現性
~~~

実行時の依存パッケージはゼロです（小さな TOML・JSONC の読み取り処理を同梱）。Node.js 20 以上で、Linux・Windows・macOS でテストしています。trust-gate が起動する外部プログラムは `git` だけで、読み取り専用のコマンド（`rev-parse`、`ls-files`、`check-ignore`、`log`）に限り、秘密が見つかったときか `--git-history` を付けたときだけ使います。危険なテスト用の設定とデモのサンプルは実行時に作るので、このリポジトリ自体に生きた危険な設定は入っておらず、自分のチェックにも合格します。

## 免責

trust-gate は現状のまま（as is）無保証で提供します。ファイルを読むだけの静的チェックのため、リポジトリの安全を保証するものではありません。PASS は、その回に調べたファイルとルールの範囲だけの結果です。AIエージェントの設定形式やルールは変わるため、本ツールが前提にしている形式も変わることがあります。本ツールの利用による損害、データの消失、APIキーなど秘密情報の漏えい、それらに起因する請求について、作者は一切責任を負いません。

## ライセンス

MIT。[LICENSE](LICENSE) を見てください。
