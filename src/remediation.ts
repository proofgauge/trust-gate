import type { Lang } from './types.js';

interface Where { en: string; ja: string; env: string }

const WHERE: Record<string, Where> = {
  anthropic: { en: 'the Anthropic Console (API keys)', ja: 'Anthropic Console の API キー画面', env: 'ANTHROPIC_API_KEY' },
  openai: { en: 'the OpenAI platform (API keys)', ja: 'OpenAI の API キー画面', env: 'OPENAI_API_KEY' },
  'sk-style': { en: 'the service that issued it (keys starting with "sk-" are used by OpenAI and compatible services)', ja: 'キーを発行したサービス（"sk-" で始まるキーは OpenAI や互換サービスで使われます）', env: 'API_KEY' },
  xai: { en: 'the xAI console (API keys)', ja: 'xAI コンソールの API キー画面', env: 'XAI_API_KEY' },
  github: { en: 'GitHub (Settings, Developer settings, tokens)', ja: 'GitHub（Settings の Developer settings にあるトークン画面）', env: 'GITHUB_TOKEN' },
  gitlab: { en: 'GitLab (user settings, Access tokens)', ja: 'GitLab（ユーザー設定の Access tokens）', env: 'GITLAB_TOKEN' },
  aws: { en: 'AWS IAM (deactivate and delete the access key)', ja: 'AWS IAM（アクセスキーを無効化して削除）', env: 'AWS_ACCESS_KEY_ID' },
  google: { en: 'the Google Cloud console (APIs and services, Credentials)', ja: 'Google Cloud コンソール（API とサービス の 認証情報）', env: 'GOOGLE_API_KEY' },
  slack: { en: 'your Slack app settings (revoke or regenerate the token or webhook)', ja: 'Slack アプリの設定（トークンや Webhook を無効化・再発行）', env: 'SLACK_BOT_TOKEN' },
  npm: { en: 'npm (Access Tokens)', ja: 'npm の Access Tokens 画面', env: 'NPM_TOKEN' },
  stripe: { en: 'the Stripe Dashboard (Developers, API keys; roll the key)', ja: 'Stripe ダッシュボード（開発者の API キー。キーをロール）', env: 'STRIPE_API_KEY' },
  sendgrid: { en: 'SendGrid (API Keys)', ja: 'SendGrid の API Keys 画面', env: 'SENDGRID_API_KEY' },
  twilio: { en: 'the Twilio Console (API keys)', ja: 'Twilio コンソールの API キー画面', env: 'TWILIO_AUTH_TOKEN' },
  discord: { en: 'the Discord Developer Portal (reset the bot token)', ja: 'Discord Developer Portal（ボットトークンをリセット）', env: 'DISCORD_BOT_TOKEN' },
  huggingface: { en: 'Hugging Face (Settings, Access Tokens)', ja: 'Hugging Face の Access Tokens 画面', env: 'HF_TOKEN' },
  database: { en: 'the database (change the password of that account)', ja: 'データベース（そのアカウントのパスワードを変更）', env: 'DB_PASSWORD' },
  generic: { en: 'the service that issued it', ja: 'それを発行したサービス', env: 'API_KEY' },
};

const PASSWORD_KINDS = new Set(['password-flag', 'url-password']);

/** One plain line: where to revoke or replace the secret first, and what to put in the rule instead. Never links, never runs anything. */
export function remediation(provider: string | undefined, kind: string | undefined, lang: Lang): string {
  const w = WHERE[provider ?? 'generic'] ?? WHERE.generic;
  const env = provider === 'generic' && kind && PASSWORD_KINDS.has(kind) ? 'PASSWORD' : w.env;
  return lang === 'ja'
    ? 'まず「' + w.ja + '」で無効化（または再発行）してください。そのあとルールから値を削除し、環境変数（例: $' + env + '）を使う形に変えてください。'
    : 'First revoke or replace it in ' + w.en + '. Then delete the value from this rule and use an environment variable such as $' + env + ' instead.';
}
