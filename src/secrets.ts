import crypto from 'node:crypto';

/**
 * Secret detector used for "always allow" rules, git history and the final redaction pass.
 * It works on one piece of text (a permission rule, a command, a config line) and returns the exact
 * spans that look like secret VALUES. Callers mask those spans; the values themselves are never printed.
 */

export const MARK = '‹redacted›';
const MAX_TEXT = 20000;

export type Provider = 'anthropic' | 'openai' | 'sk-style' | 'xai' | 'github' | 'gitlab' | 'aws' | 'google' | 'slack' | 'npm' | 'stripe' | 'sendgrid' | 'twilio' | 'discord' | 'huggingface' | 'database' | 'generic';
export type SecretKind = 'provider-key' | 'jwt' | 'private-key' | 'bearer' | 'basic' | 'header' | 'url-password' | 'url-query' | 'env-var' | 'cli-flag' | 'password-flag' | 'quoted-value' | 'possible';
export interface SecretHit { start: number; end: number; kind: SecretKind; provider: Provider; confidence: 'high' | 'possible'; prefix: string }

const PRIORITY: Record<SecretKind, number> = { 'private-key': 10, 'provider-key': 9, jwt: 9, bearer: 8, basic: 8, header: 7, 'url-password': 7, 'password-flag': 6, 'cli-flag': 5, 'env-var': 5, 'url-query': 5, 'quoted-value': 4, possible: 1 };

/** Short plain-English label per kind (used in the finding detail). */
export const KIND_LABEL: Record<SecretKind, string> = {
  'provider-key': 'known API key format', jwt: 'JWT token', 'private-key': 'private key', bearer: 'Bearer token', basic: 'Basic-auth value', header: 'secret in an HTTP header',
  'url-password': 'password inside a web or database address', 'url-query': 'secret in a web address', 'env-var': 'secret typed as NAME=value', 'cli-flag': 'secret given as a command option',
  'password-flag': 'password given as a command option', 'quoted-value': 'secret value next to its name', possible: 'long random-looking string near a secret-like word',
};

// ---------------------------------------------------------------- placeholders

const PLACE_WORDS = new Set(['changeme', 'placeholder', 'example', 'dummy', 'fake', 'sample', 'redacted', 'todo', 'none', 'null', 'nil', 'undefined', 'password', 'passwd', 'pass', 'secret', 'token', 'apikey', 'key', 'value', 'test', 'testing', 'foo', 'bar', 'user', 'username', 'true', 'false', 'yes', 'no', 'on', 'off', 'prompt', 'stdin', 'env', 'ask', 'auto', 'default', 'string', 'xxx', 'abc', 'abcdef', 'qwerty', 'hunter']);

function distinct(s: string): number { return new Set(s).size; }

/** True for references ($VAR, \${VAR}, %VAR%, {{VAR}}), template words (YOUR_API_KEY, <token>) and obviously fake values. */
export function isPlaceholder(raw: string): boolean {
  const v = raw.trim().replace(/^["'\u0060]+|["'\u0060,;]+$/g, '');
  if (!v) return true;
  if (/^\$|\$\{|\$\(|\u0060|^%[^%]+%$|\{\{|\}\}|^<[^>]*>$|^\{[^}]*\}$|^\[[^\]]*\]$|^@\w+@$|^\\\$/.test(v)) return true;
  if (/^[*•.…_-]+$/.test(v) || /\*{3,}|\.{3}|…|x{6,}|X{6,}/.test(v)) return true;
  const norm = v.toLowerCase().replace(/[-_ .]/g, '');
  if (PLACE_WORDS.has(norm)) return true;
  if (/^(your|my)[-_ .]/i.test(v) || /^(replace|insert|put|enter|paste|type|add)[-_ .]/i.test(v) || /[-_.]here$/i.test(v) || /^(your|my)(api|secret|token|key|pass)/i.test(v)) return true;
  if (/example|placeholder|changeme|redacted|notasecret|yourkey|yourtoken|yourpassword|insertkey/i.test(norm)) return true;
  if (/replace(me|this|with)|(your|my)(api)?(key|token|secret|password)|(fake|dummy|sample|test|demo)(api)?(key|token|secret|password)|notreal|insertyour/i.test(norm)) return true;
  if (/^\d+$/.test(v) && (distinct(v) <= 2 || /^(0123456789|123456789|12345678|1234567|123456|12345|1234)$/.test(v))) return true;
  if (v.length >= 4 && distinct(v) <= 2) return true;
  return false;
}

function bodyLooksFake(body: string): boolean { return isPlaceholder(body) || distinct(body) <= 3; }

// ---------------------------------------------------------------- names

const NEVER_IN_NAME = new Set(['stdin', 'with']);
const BAD_TAIL = new Set(['file', 'path', 'url', 'uri', 'dir', 'name', 'id', 'header', 'headers', 'env', 'var', 'expiry', 'expires', 'ttl', 'count', 'length', 'limit', 'max', 'min', 'type', 'mode', 'endpoint', 'host', 'port', 'user', 'username', 'enabled', 'disabled', 'required', 'policy', 'helper', 'command', 'cmd', 'prefix', 'suffix', 'format', 'provider', 'source', 'scope', 'scopes', 'version', 'timeout', 'script', 'cache', 'dirs', 'paths', 'files', 'label', 'field']);
const QUAL = new Set(['api', 'access', 'private', 'secret', 'signing', 'encryption', 'master', 'auth', 'session', 'client', 'account', 'license', 'app', 'bot', 'service']);
const SECRET_END = ['password', 'passwd', 'passphrase', 'secret', 'token', 'apikey', 'accesskey', 'secretkey', 'privatekey', 'credential', 'credentials', 'bearer'];

/** Does this variable / option / JSON key name suggest the value is a secret? */
export function isSecretName(name: string): boolean {
  const toks = name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  if (!toks.length) return false;
  if (toks.some((t) => NEVER_IN_NAME.has(t))) return false;
  if (BAD_TAIL.has(toks[toks.length - 1])) return false;
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i];
    if (SECRET_END.some((s) => t === s || (t.length > s.length && t.endsWith(s)))) return true;
    if (t === 'pwd' && toks.length > 1) return true;
    if (t === 'key' && i > 0 && QUAL.has(toks[i - 1])) return true;
  }
  return false;
}

const NAME_PROVIDER: [RegExp, Provider][] = [[/anthropic|claude/i, 'anthropic'], [/openai/i, 'openai'], [/xai|grok/i, 'xai'], [/github|(^|_)gh_/i, 'github'], [/gitlab/i, 'gitlab'], [/aws/i, 'aws'], [/google|gemini/i, 'google'], [/slack/i, 'slack'], [/(^|_)npm/i, 'npm'], [/stripe/i, 'stripe'], [/sendgrid/i, 'sendgrid'], [/twilio/i, 'twilio'], [/discord/i, 'discord'], [/(^|_)hf_|huggingface/i, 'huggingface'], [/pgpass|postgres|mysql|mongo|redis|(^|_)db_|database|mariadb/i, 'database']];
function providerFromName(name: string): Provider { for (const [re, p] of NAME_PROVIDER) if (re.test(name)) return p; return 'generic'; }

const DB_SCHEMES = /^(postgres(ql)?|mysql|mariadb|mongodb(\+srv)?|redis(s)?|amqp(s)?|sqlserver|mssql|oracle|cockroachdb|clickhouse|couchdb|neo4j(\+s)?|bolt)$/i;

// ---------------------------------------------------------------- providers

interface ProviderRule { re: RegExp; provider: Provider; pre: RegExp; group?: number; kind?: SecretKind; check?: (m: string) => boolean }
const NONE = /^$/;
const PROVIDERS: ProviderRule[] = [
  { re: /\bsk-ant-[A-Za-z0-9_-]{16,}/dg, provider: 'anthropic', pre: /^sk-ant-/ },
  { re: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{16,}/dg, provider: 'openai', pre: /^sk-(?:proj|svcacct|admin)-/ },
  { re: /\bsk-(?!ant-|proj-|svcacct-|admin-)[A-Za-z0-9_-]{16,}/dg, provider: 'sk-style', pre: /^sk-/, check: (m) => /\d/.test(m) || (/[a-z]/.test(m) && /[A-Z]/.test(m)) },
  { re: /\bxai-[A-Za-z0-9]{20,}/dg, provider: 'xai', pre: /^xai-/ },
  { re: /\bgh[pousr]_[A-Za-z0-9]{20,}/dg, provider: 'github', pre: /^gh[pousr]_/ },
  { re: /\bgithub_pat_[A-Za-z0-9_]{20,}/dg, provider: 'github', pre: /^github_pat_/ },
  { re: /\bglpat-[A-Za-z0-9_-]{16,}/dg, provider: 'gitlab', pre: /^glpat-/ },
  { re: /\bxox[abprs]-[A-Za-z0-9-]{10,}/dg, provider: 'slack', pre: /^xox[abprs]-/ },
  { re: /hooks\.slack\.com\/services\/(T[A-Z0-9]{6,}\/B[A-Z0-9]{6,}\/[A-Za-z0-9]{16,})/dg, provider: 'slack', pre: NONE, group: 1 },
  { re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/dg, provider: 'aws', pre: /^(?:AKIA|ASIA)/ },
  { re: /\bAIza[0-9A-Za-z_-]{30,}/dg, provider: 'google', pre: /^AIza/ },
  { re: /\bnpm_[A-Za-z0-9]{30,}/dg, provider: 'npm', pre: /^npm_/ },
  { re: /\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}/dg, provider: 'stripe', pre: /^[sr]k_(?:live|test)_/ },
  { re: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/dg, provider: 'sendgrid', pre: /^SG\./ },
  { re: /\bSK[0-9a-f]{32}\b/dg, provider: 'twilio', pre: /^SK/ },
  { re: /\bhf_[A-Za-z0-9]{30,}/dg, provider: 'huggingface', pre: /^hf_/ },
  { re: /\b[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38}\b/dg, provider: 'discord', pre: NONE, check: (m) => /\d/.test(m) },
  { re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}/dg, provider: 'generic', pre: NONE, kind: 'jwt' },
  { re: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/dg, provider: 'generic', pre: NONE, kind: 'private-key' },
];

// ---------------------------------------------------------------- helpers

/** Reads a value starting at pos: a quoted string, or a run of characters up to a space, quote, ; & | ( ) < >. */
function readValue(t: string, pos: number): { s: number; e: number } | null {
  if (pos >= t.length) return null;
  const c = t[pos];
  if (c === '"' || c === "'") {
    const e = t.indexOf(c, pos + 1);
    if (e > pos && e - pos <= 600) return { s: pos + 1, e };
    pos++;
  }
  let e = pos;
  while (e < t.length && e - pos < 600 && !/[\s"'\u0060;&|<>()]/.test(t[e])) e++;
  return e > pos ? { s: pos, e } : null;
}

/** Drops a trailing wildcard such as ":*", "*", a comma or a backslash from a value span. */
function trim(t: string, s: number, e: number): [number, number] {
  while (e > s && /[*,\\]/.test(t[e - 1])) e--;
  if (e > s && t[e - 1] === ':') e--;
  return [s, e];
}

function isPathLike(v: string): boolean { return /^(\.{0,2}\/|~\/|[A-Za-z]:[\\/])/.test(v) || /^[a-z][a-z0-9+.-]*:\/\//i.test(v); }

function entropy(s: string): number {
  const m = new Map<string, number>();
  for (const c of s) m.set(c, (m.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of m.values()) { const p = n / s.length; h -= p * Math.log2(p); }
  return h;
}

const SECRET_WORD = /(token|secret|passw|api[-_ ]?key|apikey|bearer|credential|private[-_ ]?key|\bkey\b|authoriz)/i;

const MYSQL_LIKE = new Set(['mysql', 'mariadb', 'mysqldump', 'mysqladmin', 'mysqlcheck', 'mysqlimport', 'mysqlshow', 'mycli']);
const P_NEXT = new Set(['sshpass', 'mongosh', 'mongo', 'mongodump', 'mongorestore', 'cqlsh']);
const WRAPPERS = new Set(['sudo', 'env', 'time', 'nohup', 'command', 'exec', 'nice', 'doas', 'builtin']);

// ---------------------------------------------------------------- main

export function findSecrets(text: string, opts: { possible?: boolean } = {}): SecretHit[] {
  const t = text.length > MAX_TEXT ? text.slice(0, MAX_TEXT) : text;
  const raw: SecretHit[] = [];
  const add = (start: number, end: number, kind: SecretKind, provider: Provider, confidence: 'high' | 'possible' = 'high', prefix = '') => {
    if (end > start) raw.push({ start, end, kind, provider, confidence, prefix });
  };
  const addValue = (s: number, e: number, kind: SecretKind, provider: Provider, min: number) => {
    [s, e] = trim(t, s, e);
    const v = t.slice(s, e);
    if (e - s < min || isPlaceholder(v) || isPathLike(v)) return;
    add(s, e, kind, provider);
  };

  // 1. known provider formats
  for (const p of PROVIDERS) {
    p.re.lastIndex = 0;
    for (const m of t.matchAll(p.re)) {
      const full = m[0];
      if (p.check && !p.check(full)) continue;
      const span = p.group ? m.indices?.[p.group] : m.indices?.[0];
      if (!span) continue;
      const matchText = t.slice(span[0], span[1]);
      const prefix = p.group ? '' : (p.pre.exec(matchText)?.[0] ?? '');
      if (p.kind !== 'private-key' && p.kind !== 'jwt' && bodyLooksFake(matchText.slice(prefix.length))) continue;
      if (/example|placeholder/i.test(matchText)) continue;
      add(span[0], span[1], p.kind ?? 'provider-key', p.provider, 'high', prefix);
    }
  }

  // 2. authorization headers
  for (const m of t.matchAll(/\b(?:proxy-)?authorization\s*[:=]\s*(?:\\?["'])?(Bearer|Basic|Token|Digest)\s+([A-Za-z0-9._~+\/=-]{8,})/dgi)) {
    const [s, e] = m.indices![2];
    const scheme = m[1].toLowerCase();
    const v = t.slice(s, e);
    if (isPlaceholder(v)) continue;
    if (scheme === 'basic') { const d = decodeB64(v); if (d !== null && !d.includes(':')) continue; if (d !== null && isPlaceholder(d.slice(d.indexOf(':') + 1))) continue; }
    add(s, e, scheme === 'basic' ? 'basic' : 'bearer', 'generic');
  }
  for (const m of t.matchAll(/\b(Bearer|Basic)\s+([A-Za-z0-9._~+\/=-]{12,})/dg)) {
    const [s, e] = m.indices![2];
    const v = t.slice(s, e);
    if (isPlaceholder(v)) continue;
    if (m[1] === 'Basic') { const d = decodeB64(v); if (d === null || !d.includes(':') || isPlaceholder(d.slice(d.indexOf(':') + 1))) continue; add(s, e, 'basic', 'generic'); }
    else if (/\d/.test(v) || v.length >= 24) add(s, e, 'bearer', 'generic');
  }
  for (const m of t.matchAll(/\b(?:proxy-)?authorization\s*[:=]\s*(?:\\?["'])?([A-Za-z0-9._~+\/=-]{20,})/dgi)) {
    const [s, e] = m.indices![1];
    const v = t.slice(s, e);
    if (!isPlaceholder(v) && /\d/.test(v)) add(s, e, 'header', 'generic');
  }
  for (const m of t.matchAll(/\b(x-api-key|x-auth-token|x-access-token|x-secret(?:-key)?|api-key|apikey|private-token|x-gitlab-token|x-github-token|x-token|x-api-token|x-amz-security-token|ocp-apim-subscription-key)\s*[:=]\s*(?:\\?["'])?([A-Za-z0-9._~+\/=:-]{8,})/dgi)) {
    const [s, e] = m.indices![2];
    addValue(s, e, 'header', providerFromName(m[1]), 8);
  }

  // 3. credentials inside URLs
  for (const m of t.matchAll(/\b([a-z][a-z0-9+.-]{1,20}):\/\/([^\s:@\/"'?#\\]{0,64}):([^\s@\/"'\\]{1,200})@/dgi)) {
    const [s, e] = m.indices![3];
    const v = t.slice(s, e);
    if (isPlaceholder(v) || /^\$|%[0-9A-Fa-f]{2}[A-Za-z_]*%/.test(v)) continue;
    add(s, e, 'url-password', DB_SCHEMES.test(m[1]) ? 'database' : 'generic');
  }
  for (const m of t.matchAll(/[?&]([A-Za-z0-9_.-]{2,40})=([^\s&"'#\\]{8,})/dg)) {
    const name = m[1].toLowerCase();
    if (!(isSecretName(name) || ['key', 'sig', 'signature', 'apikey', 'api_key', 'auth', 'access_token'].includes(name))) continue;
    const [s, e] = m.indices![2];
    addValue(s, e, 'url-query', providerFromName(name), 8);
  }

  // 4. NAME=value (environment assignments and similar)
  for (const m of t.matchAll(/(?<![A-Za-z0-9_.\-])([A-Za-z_][A-Za-z0-9_.-]{1,60})=/dg)) {
    if (!isSecretName(m[1])) continue;
    const v = readValue(t, m.indices![0][1]);
    if (v) addValue(v.s, v.e, 'env-var', providerFromName(m[1]), 6);
  }

  // 5. --token VALUE, --password=VALUE
  for (const m of t.matchAll(/(?<![A-Za-z0-9_-])--([A-Za-z][A-Za-z0-9_-]{1,40})(=|\s+)/dg)) {
    if (!isSecretName(m[1])) continue;
    const v = readValue(t, m.indices![0][1]);
    if (!v) continue;
    if (m[2] !== '=' && t[v.s] === '-') continue;
    addValue(v.s, v.e, 'cli-flag', providerFromName(m[1]), 6);
  }

  // 6. short options that mean "password" only for certain programs
  for (const seg of t.matchAll(/[^;&|\n]+/g)) programFlags(t, seg[0], seg.index!, addValue);
  for (const m of t.matchAll(/\s-pass(?:in|out)?\s+pass:([^\s"'\u0060;&|<>()]+)/dg)) { const [s, e] = m.indices![1]; addValue(s, e, 'password-flag', 'generic', 4); }

  // 7. "name": "value" and name = "value" (config files, history lines)
  for (const m of t.matchAll(/(["']?)([A-Za-z_][A-Za-z0-9_.-]{1,60})\1\s*[:=]\s*(["'])([^"'\s\\]{8,200})\3/dg)) {
    if (!isSecretName(m[2])) continue;
    const [s, e] = m.indices![4];
    addValue(s, e, 'quoted-value', providerFromName(m[2]), 8);
  }

  // 8. lower-confidence: a long random-looking string right after a secret-like word
  if (opts.possible !== false) {
    for (const m of t.matchAll(/(?<![A-Za-z0-9_+=\/.\\-])[A-Za-z0-9_+=-]{20,}(?![A-Za-z0-9_+=\/.-])/dg)) {
      const [s, e] = m.indices![0];
      const v = m[0];
      if (raw.some((h) => s < h.end && e > h.start)) continue;
      if (isPlaceholder(v) || /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v)) continue;
      const near = t.slice(Math.max(0, s - 48), s);
      if (!SECRET_WORD.test(near)) continue;
      const hex = /^[0-9a-f]{32,}$/i.test(v) && /\d/.test(v) && /[a-f]/i.test(v);
      const mixed = /[a-z]/.test(v) && /[A-Z]/.test(v) && /\d/.test(v);
      if (!(hex ? entropy(v) >= 3.0 : mixed && entropy(v) >= 3.9)) continue;
      add(s, e, 'possible', 'generic', 'possible');
    }
  }
  return merge(raw);
}

function decodeB64(v: string): string | null {
  try { if (!/^[A-Za-z0-9+\/]+={0,2}$/.test(v) || v.length % 4 === 1) return null; return Buffer.from(v, 'base64').toString('utf8'); } catch { return null; }
}

type AddValue = (s: number, e: number, kind: SecretKind, provider: Provider, min: number) => void;

function programFlags(t: string, seg: string, base: number, addValue: AddValue) {
  const toks = [...seg.matchAll(/\S+/g)].map((m) => ({ s: base + m.index!, text: m[0] }));
  let i = 0;
  if (toks[0]) {
    // a raw config line may start with  "Bash(curl ...  or  ["curl ...  or  prefix_rule(  : peel those off so the program name is seen
    const orig = toks[0].text;
    const stripped = orig.replace(/^[\[\s"',]+/, '').replace(/^[A-Za-z_]+\(["']?/, '');
    toks[0] = { ...toks[0], text: stripped, s: toks[0].s + (orig.length - stripped.length) };
  }
  while (i < toks.length) {
    const w = toks[i].text;
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w) || WRAPPERS.has(w.toLowerCase())) { i++; continue; }
    if (w === 'timeout') { i += 2; continue; }
    break;
  }
  if (i >= toks.length) return;
  const prog = (toks[i].text.replace(/^["']|["']$/g, '').split(/[\\/]/).pop() ?? '').toLowerCase().replace(/\.exe$/, '');
  const rest = toks.slice(i + 1);
  const valueAfter = (k: number) => (rest[k + 1] ? readValue(t, rest[k + 1].s) : null);
  const userPass = (v: { s: number; e: number } | null) => {
    if (!v) return;
    const [s, e] = trim(t, v.s, v.e);
    const colon = t.indexOf(':', s);
    if (colon < 0 || colon >= e - 1) return;
    addValue(colon + 1, e, 'password-flag', 'generic', 4);
  };
  for (let k = 0; k < rest.length; k++) {
    const w = rest[k].text;
    if (prog === 'curl') {
      if (w === '-u' || w === '--user' || w === '--proxy-user' || w === '-U') userPass(valueAfter(k));
      else if (/^-u[^-\s]/.test(w)) userPass(readValue(t, rest[k].s + 2));
      else { const m = /^--(?:proxy-)?user=/.exec(w); if (m) userPass(readValue(t, rest[k].s + m[0].length)); }
    } else if (MYSQL_LIKE.has(prog)) {
      if (/^-p[^-\s]/.test(w)) { const v = readValue(t, rest[k].s + 2); if (v) addValue(v.s, v.e, 'password-flag', 'database', 4); }
    } else if (P_NEXT.has(prog) || (prog === 'docker' || prog === 'podman' || prog === 'nerdctl') && rest.some((r) => r.text === 'login')) {
      if (w === '-p') { const v = valueAfter(k); if (v) addValue(v.s, v.e, 'password-flag', 'generic', 4); }
      else if (prog === 'sshpass' && /^-p[^-\s]/.test(w)) { const v = readValue(t, rest[k].s + 2); if (v) addValue(v.s, v.e, 'password-flag', 'generic', 4); }
    } else if (prog === 'redis-cli') {
      if (w === '-a' || w === '--pass') { const v = valueAfter(k); if (v) addValue(v.s, v.e, 'password-flag', 'database', 4); }
    } else if (prog === 'sqlcmd') {
      if (w === '-P') { const v = valueAfter(k); if (v) addValue(v.s, v.e, 'password-flag', 'database', 4); }
    }
  }
}

function merge(raw: SecretHit[]): SecretHit[] {
  const sorted = [...raw].sort((a, b) => a.start - b.start || b.end - a.end);
  const out: SecretHit[] = [];
  for (const h of sorted) {
    const last = out[out.length - 1];
    if (last && h.start < last.end) {
      const top = PRIORITY[h.kind] > PRIORITY[last.kind] ? h : last;
      const merged: SecretHit = {
        start: last.start, end: Math.max(last.end, h.end), kind: top.kind,
        provider: last.provider !== 'generic' ? last.provider : h.provider,
        confidence: last.confidence === 'high' || h.confidence === 'high' ? 'high' : 'possible',
        prefix: '',
      };
      for (const c of [last, h]) if (c.start === merged.start && c.prefix) merged.prefix = c.prefix;
      out[out.length - 1] = merged;
    } else out.push({ ...h });
  }
  return out;
}

/** Replaces every detected secret value with ‹redacted› (a known provider prefix such as "sk-ant-" or "ghp_" is kept so you know which key to rotate). */
export function maskSecrets(text: string, hits?: SecretHit[]): string {
  const t = text.length > MAX_TEXT ? text.slice(0, MAX_TEXT) + ' …' : text;
  const hs = hits ?? findSecrets(t);
  if (!hs.length) return t;
  let out = '';
  let pos = 0;
  for (const h of hs) {
    if (h.start < pos) continue;
    out += t.slice(pos, h.start) + h.prefix + MARK;
    pos = h.end;
  }
  return out + t.slice(pos);
}

/** One-way fingerprint of a secret value, for grouping the same secret across commits. Never printed or saved. */
export function fingerprint(value: string): string { return crypto.createHash('sha256').update(value).digest('hex'); }

export function fingerprintsOf(text: string, hits: SecretHit[]): string[] { return hits.map((h) => fingerprint(text.slice(h.start, h.end))); }

/** Internal: which secrets (by fingerprint) each finding contains. A WeakMap, so it can never be serialised into a report. */
export const FINDING_FINGERPRINTS = new WeakMap<object, string[]>();
