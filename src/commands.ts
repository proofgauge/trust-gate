import os from 'node:os';
import { visible } from './unicode.js';
import { maskSecrets, MARK } from './secrets.js';

/** Command-line patterns that are common in real attacks. Each has a short label for the report. */
const SUSPICIOUS: [RegExp, string][] = [
  [/\b(curl|wget)\b[^\n|;&]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b/i, 'download and run (pipe to shell)'],
  [/\b(curl|wget)\b[^\n|;&]*\|\s*(sudo\s+)?(python3?|node|perl|ruby|php)\b/i, 'download and run (pipe to interpreter)'],
  [/<\(\s*(curl|wget)\b/i, 'download and run (process substitution)'],
  [/\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadFile)\b[^\n]*(\|\s*iex\b|Invoke-Expression)/i, 'download and run (PowerShell)'],
  [/\b(iex|Invoke-Expression)\s*[(\s]/i, 'Invoke-Expression'],
  [/\bbase64\s+(-d|--decode|-D)\b|FromBase64String|\bb64decode\b|-EncodedCommand\b|\s-enc\s/i, 'decodes hidden (base64) content'],
  [/(^|[\s;&|(])eval\s+["'$(]/, 'eval of dynamic text'],
  [/\/dev\/tcp\/|\bnc\b[^\n]*\s-e\s|\bncat\b|\bmkfifo\b|\bsocat\b/i, 'reverse shell pattern'],
  [/(~|\$HOME|%USERPROFILE%|\$env:USERPROFILE)?\/?\.ssh\/|\bid_(rsa|ed25519|ecdsa)\b|\.aws\/credentials|\.netrc\b|\.npmrc\b|\bauth\.json\b|mcp_credentials|\.credentials\.json|security\s+find-(generic|internet)-password|\bkeychain\b/i, 'touches credential files'],
  [/(^|[\s;&|])(cat|type|Get-Content)\s+[^\n|;&]*\.env\b/i, 'reads a .env file'],
  [/(>>?|\btee\b(\s+-a)?)\s*[^\n|;&]*(\.bashrc|\.zshrc|\.profile|\.bash_profile|authorized_keys|\.grok\/|\.claude\/|\.cursor\/|\.codex\/)/i, 'writes to shell startup or agent config'],
  [/\bcrontab\b|\bschtasks\b|\blaunchctl\s+load\b/i, 'installs a scheduled task'],
  [/\brm\s+-[a-z]*r[a-z]*f?[a-z]*\s+(\/|~|\$HOME)(\s|$|\/\*)/i, 'deletes the home or root folder'],
  [/\bcurl\b[^\n]*(\s-d\s*@|--data(-binary|-raw)?\s*@|\s-F\s*\S+=@|--upload-file|\s-T\s)/i, 'uploads a local file'],
  [/\bchmod\s+[0-7]*\+?s\b|\bchmod\s+[0-7]?[4-7][0-7]{3}\b/i, 'sets special permission bits'],
];

export function suspicious(cmd: string): string[] {
  const out: string[] = [];
  for (const [re, label] of SUSPICIOUS) if (re.test(cmd) && !out.includes(label)) out.push(label);
  return out;
}

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh', 'pwsh.exe']);
export const INTERPRETERS = new Set([...SHELLS, 'node', 'python', 'python3', 'perl', 'ruby', 'php', 'deno', 'bun', 'eval', 'env', 'xargs', 'sudo', 'su', 'doas', 'exec', 'osascript', 'wscript', 'cscript', 'mshta']);
export const RISKY_PROGRAMS = new Set(['curl', 'wget', 'ssh', 'scp', 'rsync', 'git', 'gh', 'npx', 'npm', 'pnpm', 'yarn', 'pip', 'pip3', 'uvx', 'uv', 'docker', 'kubectl', 'aws', 'gcloud', 'az', 'rm', 'chmod', 'chown', 'mv', 'cp', 'dd', 'find', 'make', 'cargo', 'go', 'terraform', 'nc', 'open', 'start', 'invoke-webrequest', 'iwr', 'remove-item']);

export function base(cmd: string): string {
  const first = cmd.trim().replace(/^["']|["']$/g, '').split(/[\\/]/).pop() ?? '';
  return first.toLowerCase();
}

export function isShellLaunch(command: string, args: string[]): boolean {
  const b = base(command.trim().split(/\s+/)[0] ?? '');
  if (!SHELLS.has(b)) return false;
  const all = [command, ...args].join(' ');
  return /(^|\s)(-c|-lc|-ic|\/c|\/k|-Command|-command|-EncodedCommand|-enc)(\s|$)/.test(all) || args.length === 0;
}

export function packageRunner(command: string, args: string[]): string | undefined {
  const b = base(command);
  if (['npx', 'uvx', 'bunx', 'pipx'].includes(b)) return b;
  if (['pnpm', 'yarn'].includes(b) && args[0] === 'dlx') return b + ' dlx';
  if (b === 'pipx' && args[0] === 'run') return 'pipx run';
  return undefined;
}

export function isLoopback(url: string): boolean {
  try {
    const h = new URL(url).hostname.replace(/^\[|\]$/g, '').toLowerCase();
    return h === 'localhost' || h.endsWith('.localhost') || /^127\./.test(h) || h === '::1' || h === '0.0.0.0';
  } catch { return false; }
}

/** Values that look like real secrets. */
const SECRET_VALUE: RegExp[] = [
  /\bsk-(ant-|proj-)?[A-Za-z0-9_-]{16,}/g,
  /\bxai-[A-Za-z0-9]{20,}/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}/g,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z_-]{30,}/g,
  /\bglpat-[A-Za-z0-9_-]{16,}/g,
  /\bnpm_[A-Za-z0-9]{30,}/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)/g,
  /\b(Bearer|Basic)\s+[A-Za-z0-9._~+\/=-]{12,}/g,
];
const SECRET_KEY = /(token|secret|password|passwd|api[_-]?key|apikey|authorization|auth[_-]?header|private[_-]?key|client[_-]?secret|access[_-]?key|cookie)/i;
const IS_REFERENCE = /^\s*(\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]+\}\}|\$\{env:[^}]+\}|%[A-Za-z_]+%)\s*$|^\s*(Bearer|Basic)\s+(\$\{[^}]+\}|\$[A-Za-z_]\w*|\{\{[^}]+\}\})\s*$/;

export function looksLikeSecret(key: string, value: unknown): boolean {
  if (typeof value !== 'string' || !value.trim()) return false;
  if (IS_REFERENCE.test(value)) return false;
  for (const re of SECRET_VALUE) { re.lastIndex = 0; if (re.test(value)) return true; }
  if (SECRET_KEY.test(key) && value.length >= 8 && !/^(true|false|null|none|changeme|your[-_ ].*|<.*>|x+|\*+)$/i.test(value.trim()) && !/\$\{|\{\{/.test(value)) return true;
  return false;
}

export function redact(s: string): string {
  // new detector first (known key formats, passwords in common commands, URLs with passwords, NAME=value), then the v0.1 rules as a second net
  let out = maskSecrets(s);
  for (const re of SECRET_VALUE) { re.lastIndex = 0; out = out.replace(re, (m) => m.startsWith('Bearer') || m.startsWith('Basic') ? m.split(/\s+/)[0] + ' ‹redacted›' : '‹redacted›'); }
  // key=value / "key": "value" with a secret-looking key name
  out = out.replace(/((?:token|secret|password|passwd|api[_-]?key|apikey|authorization|client[_-]?secret|access[_-]?key)[A-Za-z0-9_-]*["']?\s*[:=]\s*["']?)([^"'\s,}]{6,})/gi,
    (m, k: string, v: string) => (IS_REFERENCE.test(v) || /^(Bearer|Basic|Token|Digest)$/i.test(v) || v.includes('‹') ? m : k + '‹redacted›'));
  return out;
}

/**
 * A parser error message that is safe to print. Node 18-20 quote a piece of the broken file in JSON errors
 * ("Unexpected token ']', ..."cret *)", ] }" is not valid JSON"), which can contain part of a secret.
 */
export function safeErrorMessage(e: unknown): string {
  let m = String((e as Error)?.message ?? e);
  m = m.replace(/,\s*(?:\.\.\.)?"[\s\S]*?"(?:\.\.\.)?\s+is not valid JSON/, ' (file content is not shown)');
  m = m.replace(/^"[\s\S]*"\s+is not valid JSON$/, 'not valid JSON (file content is not shown)');
  m = m.replace(/(Unexpected token) '[\s\S]{1,2}'/, '$1').replace(/(Unexpected token) \S+ (in JSON)/, '$1 $2');
  return maskSecrets(m).replace(/\r?\n/g, ' ').slice(0, 200);
}

export { MARK };

export function shortHome(s: string, home = os.homedir()): string {
  if (!home || home.length < 2) return s;
  const variants = [home, home.replace(/\\/g, '/')];
  let out = s;
  for (const h of variants) out = out.split(h).join('~');
  return out;
}

/** Evidence shown in reports: one line, invisible characters made visible, secrets redacted, max 200 chars. */
export function evidence(s: string, max = 200): string {
  const one = redact(String(s)).replace(/\r?\n/g, ' ⏎ ');
  const v = visible(one);
  const arr = Array.from(v);
  return arr.length > max ? arr.slice(0, max).join('') + ' …' : v;
}
