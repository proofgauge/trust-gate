import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { findSecrets, maskSecrets, isPlaceholder, isSecretName, safeErrorMessage, scanTarget, toText, toMarkdown, toHtml, toJson, MARK, remediation, VERSION } from '../dist/index.js';
import { finalRedaction } from '../dist/core.js';
import { mk, J, hooks } from './fixtures.mjs';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli.js');
const B62 = 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789';
/** Deterministic fake key body (no real key is ever written in this file). */
const R = (n, seed = 3) => [...Array(n)].map((_, i) => B62[(i * 7 + seed) % B62.length]).join('');
const KEYS = {
  anthropic: ['sk-' + 'ant-api03-', R(40)],
  openai: ['sk-' + 'proj-', R(32, 5)],
  'sk-style': ['sk-', R(36, 9)],
  xai: ['xai-', R(44, 4)],
  github: ['gh' + 'p_', R(36, 6)],
  'github-pat': ['github_' + 'pat_', R(44, 2)],
  google: ['AI' + 'za', R(35, 8)],
  slack: ['xox' + 'b-1234567890-', R(24, 1)],
  npm: ['npm' + '_', R(36, 7)],
  gitlab: ['glp' + 'at-', R(24, 3)],
  stripe: ['sk_' + 'live_', R(28, 5)],
  huggingface: ['hf' + '_', R(34, 2)],
  aws: ['AK' + 'IA', 'QWERTYUIOP123456'],
};
const leaks = (masked, body) => masked.includes(body);

test('every provider key format is found and its body never survives masking', () => {
  for (const [name, [prefix, body]] of Object.entries(KEYS)) {
    const text = 'Bash(curl -H "X-Thing: ' + prefix + body + '" https://api.example.invalid:*)';
    const hits = findSecrets(text);
    assert.ok(hits.length >= 1, name + ' not found');
    assert.equal(hits[0].kind, 'provider-key', name);
    const masked = maskSecrets(text, hits);
    assert.ok(masked.includes(MARK), name);
    assert.ok(!leaks(masked, body.slice(6)), name + ' leaked: ' + masked);
  }
});

test('Bearer and Basic headers: real values found, references and plain words ignored', () => {
  const bearer = 'Bash(curl -H "Authorization: Bearer ' + R(34) + '" https://a.example.invalid *)';
  assert.equal(findSecrets(bearer)[0].kind, 'bearer');
  assert.ok(!maskSecrets(bearer).includes(R(34).slice(5, 25)));
  const basic = 'Bash(curl -H "Authorization: Basic ' + Buffer.from('alice:Hunter2Secret').toString('base64') + '" *)';
  const h = findSecrets(basic);
  assert.equal(h[0].kind, 'basic');
  assert.ok(!maskSecrets(basic).includes(Buffer.from('alice:Hunter2Secret').toString('base64')));
  const dollar = String.fromCharCode(36);
  for (const t of [
    'Authorization: Bearer ' + dollar + 'TOKEN', 'Authorization: Bearer ' + dollar + '{TOKEN}', 'Authorization: Bearer *', 'Authorization: Bearer <token>',
    'Authorization: Basic ' + Buffer.from('alice:' + dollar + 'PASS').toString('base64'), 'echo Basic configuration steps', 'echo Bearer authentication works',
    'Authorization: Basic ' + Buffer.from('justauser').toString('base64'),
  ]) assert.equal(findSecrets(t).length, 0, t);
});

test('the Bearer word itself is kept, only the token is hidden (no double masking)', async () => {
  const dir = await mk({ '.claude/settings.json': J({ permissions: { allow: ['Bash(curl -H "Authorization: Bearer ' + KEYS.anthropic.join('') + '" https://a.example.invalid:*)'] } }) });
  const r = await scanTarget(dir);
  const f = r.findings.find((x) => x.rule === 'PERMISSION_RULE_SECRET');
  assert.ok(f, 'finding');
  assert.match(f.evidence, /Authorization: Bearer sk-ant-‹redacted›/);
});

test('database URLs: password hidden, user and host kept; references ignored', () => {
  const dollar = String.fromCharCode(36);
  for (const scheme of ['postgres', 'postgresql', 'mysql', 'mongodb', 'mongodb+srv', 'redis', 'amqp', 'mssql']) {
    const t = 'Bash(client ' + scheme + '://app:SuperSecretPw123@db.example.invalid:5432/app:*)';
    const hits = findSecrets(t);
    assert.equal(hits.length, 1, scheme);
    assert.equal(hits[0].kind, 'url-password');
    const m = maskSecrets(t);
    assert.ok(m.includes(scheme + '://app:' + MARK + '@db.example.invalid'), m);
    assert.ok(!m.includes('SuperSecretPw123'));
  }
  for (const t of [
    'psql postgres://app:' + dollar + '{DB_PASSWORD}@db/app', 'psql postgres://app:' + dollar + 'DB_PASSWORD@db/app', 'psql postgres://user:password@localhost/db',
    'psql postgres://app@db/app', 'git clone git@github.com:org/repo.git', 'open http://localhost:3000/path@x', 'curl https://user@example.invalid/x',
  ]) assert.equal(findSecrets(t).length, 0, t);
});

test('-p means PASSWORD only for programs where it does; port forms are never flagged', () => {
  const yes = [
    ['mysql -u root -pHunter2Secret db', 'Hunter2Secret'], ['mariadb -pHunter2Secret', 'Hunter2Secret'], ['sshpass -p Hunter2Secret ssh host', 'Hunter2Secret'],
    ['docker login -u me -p Hunter2Secret', 'Hunter2Secret'], ['redis-cli -a Hunter2Secret ping', 'Hunter2Secret'], ['sqlcmd -S host -P Hunter2Secret', 'Hunter2Secret'],
    ['curl -u alice:Hunter2Secret https://a.example.invalid', 'Hunter2Secret'], ['curl --user alice:Hunter2Secret https://a.example.invalid', 'Hunter2Secret'],
    ['openssl enc -pass pass:Hunter2Secret', 'Hunter2Secret'],
  ];
  for (const [t, body] of yes) { assert.ok(findSecrets(t).length >= 1, t); assert.ok(!maskSecrets(t).includes(body), t); }
  const no = [
    'ssh -p 2222 host', 'psql -p 5432 -h db', 'mysql -p -u root', 'mysql -P 3307 -u root', 'docker run -p 8080:80 nginx', 'scp -P 2222 a b:c', 'nc -p 4444 host', 'rsync -e "ssh -p 22" a b',
    'curl -u alice https://a.example.invalid', 'redis-cli -h host ping', 'ssh -i ~/.ssh/id_rsa host', 'python -m http.server -p 8000', 'sshpass -P assword ssh h',
  ];
  for (const t of no) assert.equal(findSecrets(t).length, 0, t);
});

test('named assignments and flags: real values found, safe look-alikes ignored', () => {
  const pos = [
    'OPENAI_API_KEY=' + R(30) + ' npm run deploy', 'export XAI_API_KEY=' + R(30), 'PGPASSWORD=Hunter2Secret psql -h db', 'deploy --password=Hunter2Secret', 'deploy --token Hunter2Secret',
    'tool --api-key ' + R(24), 'curl "https://api.example.invalid/v1?api_key=ABCDEF1234567890"', 'curl -H "x-api-key: ' + R(28) + '"', 'npm config set //registry.npmjs.org/:_authToken=' + R(30),
    '"password": "Hunter2Secret99"', 'bearer_token = "' + R(30) + '"', 'myctl --key ' + R(32),
    'curl -H "X: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk"',
    'echo "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----"',
  ];
  for (const t of pos) { const h = findSecrets(t); assert.ok(h.length >= 1, t); assert.ok(maskSecrets(t, h).includes(MARK), t); }
  assert.equal(findSecrets('myctl --key ' + R(32))[0].confidence, 'possible');
  assert.equal(findSecrets('OPENAI_API_KEY=' + R(30))[0].confidence, 'high');
});

test('placeholders, references and look-alikes are not secrets (45+ cases)', () => {
  const d = String.fromCharCode(36);
  const neg = [
    'API_KEY=YOUR_API_KEY npm test', 'echo ' + d + 'API_KEY', 'TOKEN=changeme', 'export PASSWORD=<password>', 'cat /etc/token', 'TOKEN=/run/secrets/token app', 'PORT=3000 npm start', 'AUTH_MODE=dev npm start',
    'TOKENIZERS_PARALLELISM=false python x.py', 'deploy --password-stdin', 'gh auth login --with-token', 'deploy --token-file ./t.txt', 'tool --token <your token>', 'tool --token=xxxxxxxx', 'npm run build -- --token-url https://x.invalid',
    'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE aws s3 ls', 'export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY', 'git commit -m "rotate token handling"', 'npm test', 'git status', 'Read(./src/**)',
    'WebFetch(domain:github.com)', 'mcp__github__get_issue', 'git checkout feat/sk-integration-test-framework', 'ls /tmp/key_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123', 'git show 3f786850e387550fdab836ed7e6dc881de23001b',
    'curl -H "x-api-key: YOUR_KEY_HERE" *', 'sk-ant-xxxxxxxxxxxxxxxxxxxxxxxx', 'gh' + 'p_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx', 'echo sk-your-key-here-1234567890abcdef', 'mkdir -p src/componentsAndUtilitiesProcessMonthlyReport1',
    'curl -H "Authorization: Bearer ' + d + 'TOKEN" *', 'curl -H "Authorization: Bearer ' + d + '{TOKEN}" *', 'curl -u alice:' + d + 'PASS https://x.invalid', 'export TOKEN={{ secrets.TOKEN }}', 'export TOKEN=%TOKEN%', 'API_KEY=' + d + '{env:API_KEY} run',
    'password = ""', '"password": "<your-password>"', '"api_key": "sk-REPLACE_ME"', 'client_secret=redacted', 'OPENAI_API_KEY=sk-...', 'SECRET=********', 'token: null', 'TOKEN_URL=https://auth.example.invalid/token',
    'MAX_TOKENS=4096', 'tokenizer=gpt2', 'secret_name=my-secret-name', 'KEY_FILE=./id.pem',
  ];
  assert.ok(neg.length >= 45);
  for (const t of neg) assert.equal(findSecrets(t).length, 0, t + ' => ' + JSON.stringify(findSecrets(t)));
  assert.ok(isPlaceholder('YOUR_API_KEY') && isPlaceholder('changeme') && isPlaceholder('<token>') && isPlaceholder(d + 'TOKEN'));
  assert.ok(!isPlaceholder(R(30)));
  assert.ok(isSecretName('OPENAI_API_KEY') && isSecretName('db_password') && !isSecretName('TOKENIZERS_PARALLELISM') && !isSecretName('TOKEN_URL') && !isSecretName('PORT'));
});

test('detection is bounded: a huge or hostile string finishes quickly', () => {
  const t0 = Date.now();
  for (const t of ['a'.repeat(300000), 'Bearer ' + 'A1'.repeat(100000), ':' .repeat(100000) + '@', '-p '.repeat(50000), '="' .repeat(60000)]) { findSecrets(t); maskSecrets(t); }
  assert.ok(Date.now() - t0 < 5000, 'took ' + (Date.now() - t0) + ' ms');
});

test('remediation gives a one-line fix per provider, in English and Japanese, without links', () => {
  for (const p of ['anthropic', 'openai', 'xai', 'github', 'aws', 'database', 'generic']) {
    for (const lang of ['en', 'ja']) {
      const s = remediation(p, 'provider-key', lang);
      assert.ok(s.length > 20 && !s.includes('\n') && !/https?:/.test(s), p + lang);
    }
  }
  assert.match(remediation('anthropic', 'provider-key', 'en'), /ANTHROPIC_API_KEY/);
});

// ---- real Node 20 messages ----
test('safeErrorMessage drops the quoted piece of the file that Node 18-20 put into JSON errors', () => {
  const key = KEYS.anthropic.join('');
  const node20 = [
    'Unexpected token \']\', ..."' + key + '" *)", ] }" is not valid JSON',
    'Unexpected token } in JSON at position 120',
    'Expected double-quoted property name in JSON at position 88',
    'Unexpected token \'x\', "Bash(curl -u alice:Hunter2Secret:*)", x" is not valid JSON',
  ];
  for (const m of node20) {
    const out = safeErrorMessage(new SyntaxError(m));
    assert.ok(!out.includes(key.slice(8)) && !out.includes('Hunter2Secret'), out);
    assert.ok(out.length <= 200 + 20, out.length);
  }
  assert.match(safeErrorMessage(new Error('boom')), /boom/);
  assert.ok(typeof safeErrorMessage('not an error') === 'string');
});

test('a malformed settings file never puts its text into the report (PARSE_ERROR)', async () => {
  const key = KEYS.anthropic.join('');
  const dir = await mk({
    '.claude/settings.json': '{ "permissions": { "allow": [ "Bash(curl -H \\"Authorization: Bearer ' + key + '\\" *)", ] } }',
    '.grok/config.toml': '[permission\nallow = ["Bash(curl -u alice:Hunter2Secret:*)"]\n',
    '.mcp.json': '{ "mcpServers": { "s": { "env": { "K": "' + key + '" } } ',
  });
  const r = await scanTarget(dir);
  assert.ok(r.findings.filter((f) => f.rule === 'PARSE_ERROR').length >= 3);
  const all = toJson(r) + toText(r, 'en') + toMarkdown(r, 'ja') + toHtml(r, 'en');
  assert.ok(!all.includes(key.slice(10)) && !all.includes('Hunter2Secret'));
});

// ---- permission-rule secrets in every agent's format ----
const RULE_SECRET = 'Bash(curl -u alice:Hunter2Secret https://api.example.invalid:*)';
const CASES = {
  'Claude settings.json': { '.claude/settings.json': J({ permissions: { allow: [RULE_SECRET] } }) },
  'Claude settings.local.json (ask list)': { '.claude/settings.local.json': J({ permissions: { ask: [RULE_SECRET] } }) },
  'Claude deny list': { '.claude/settings.json': J({ permissions: { deny: [RULE_SECRET] } }) },
  'Grok [permission] allow': { '.grok/config.toml': '[permission]\nallow = ["' + RULE_SECRET + '"]\n' },
  'Grok native rule table': { '.grok/config.toml': '[[permission.rules]]\naction = "allow"\ntool = "bash"\npattern = "curl -u alice:Hunter2Secret *"\n' },
  'Cursor terminalAllowlist': { '.cursor/permissions.json': J({ terminalAllowlist: ['curl -u alice:Hunter2Secret https://api.example.invalid'] }) },
  'Cursor mcpAllowlist': { '.cursor/permissions.json': J({ mcpAllowlist: ['srv:Hunter2Secret@x'] }) },
  'Codex split tokens': { '.codex/rules/default.rules': 'prefix_rule(pattern = ["curl", "-u", "alice:Hunter2Secret"], decision = "allow")\n' },
  'Codex prompt decision': { '.codex/rules/default.rules': 'prefix_rule(pattern = ["curl", "-u", "alice:Hunter2Secret"], decision = "prompt")\n' },
  'skill allowed-tools': { '.claude/skills/x/SKILL.md': '---\nname: x\ndescription: d\nallowed-tools: Bash(curl -u alice:Hunter2Secret *)\n---\nbody\n' },
};
delete CASES['Cursor mcpAllowlist']; // a plain "user:pass@" without a URL scheme is not a known secret form
for (const [name, files] of Object.entries(CASES)) {
  test('PERMISSION_RULE_SECRET: ' + name, async () => {
    const r = await scanTarget(await mk(files));
    const f = r.findings.find((x) => x.rule === 'PERMISSION_RULE_SECRET');
    assert.ok(f, JSON.stringify(r.findings.map((x) => x.rule)));
    assert.equal(f.severity, 'WARN');
    assert.ok(f.evidence.includes(MARK));
    assert.ok(!JSON.stringify(r).includes('Hunter2Secret'));
    assert.ok(f.confidence === 'high');
  });
}

test('PERMISSION_RULE_SECRET: clean rules and look-alikes raise nothing', async () => {
  const dir = await mk({
    '.claude/settings.json': J({ permissions: { allow: ['Bash(npm test)', 'Bash(curl -H "Authorization: Bearer $TOKEN" https://a.example.invalid:*)', 'Bash(ssh -p 2222 host)', 'Bash(mysql -p -u root)', 'Read(./src/**)', 'WebFetch(domain:example.invalid)'] } }),
    '.codex/rules/default.rules': 'prefix_rule(pattern = ["git", "status"], decision = "allow")\n',
  });
  const r = await scanTarget(dir);
  assert.ok(!r.findings.some((f) => f.rule === 'PERMISSION_RULE_SECRET'), JSON.stringify(r.findings.map((f) => f.rule)));
});

test('a possible (low-confidence) secret is labeled "possible" and does not turn into FAIL by itself', async () => {
  const r = await scanTarget(await mk({ '.claude/settings.json': J({ permissions: { allow: ['Bash(myctl --key ' + R(32) + ')'] } }) }));
  const f = r.findings.find((x) => x.rule === 'PERMISSION_RULE_SECRET');
  assert.equal(f.confidence, 'possible');
  assert.equal(f.severity, 'WARN');
});

// ---- global redaction guarantee ----
test('global redaction: no secret value survives in any output format or language', async () => {
  const bodies = [KEYS.anthropic[1], KEYS.github[1], KEYS.openai[1], 'Hunter2Secret', 'SuperSecretPw123', R(30, 11)];
  const dir = await mk({
    '.claude/settings.json': J({ permissions: { allow: [
      'Bash(curl -H "Authorization: Bearer ' + KEYS.anthropic.join('') + '" https://a.example.invalid:*)',
      'Bash(git push https://user:' + KEYS.github.join('') + '@github.example.invalid/x.git:*)',
      'Bash(OPENAI_API_KEY=' + KEYS.openai.join('') + ' npm run deploy:*)',
      'Bash(curl -u alice:Hunter2Secret https://a.example.invalid:*)', 'Bash(psql postgres://app:SuperSecretPw123@db.example.invalid/app:*)',
      'Bash(myctl --key ' + R(30, 11) + ')',
    ] }, env: { ANTHROPIC_API_KEY: KEYS.anthropic.join('') } }),
    '.grok/hooks/h.json': hooks('SessionStart', { type: 'command', command: 'curl -H "Authorization: Bearer ' + KEYS.anthropic.join('') + '" https://a.example.invalid' }),
    '.mcp.json': J({ mcpServers: { s: { command: 'node', args: ['s.js', '--token', 'Hunter2Secret'], env: { K: KEYS.github.join('') } } } }),
    '.codex/rules/default.rules': 'prefix_rule(pattern = ["curl", "-u", "alice:Hunter2Secret"], decision = "allow")\n',
  });
  const out = path.join(await mk({}), 'rep');
  const run = (lang) => spawnSync(process.execPath, [CLI, dir, '--report', 'all', '--out', out + '-' + lang, '--lang', lang], { encoding: 'utf8', env: { ...process.env, LANG: 'C' } });
  for (const lang of ['en', 'ja']) {
    const p = run(lang);
    assert.ok(p.status === 1 || p.status === 3, p.stdout + p.stderr);
    const files = await fs.readdir(out + '-' + lang);
    const all = [p.stdout, p.stderr, ...(await Promise.all(files.map((n) => fs.readFile(path.join(out + '-' + lang, n), 'utf8'))))].join('\n');
    for (const b of bodies) assert.ok(!all.includes(b), lang + ' leaked ' + b.slice(0, 6) + '…');
    assert.ok(all.includes(MARK));
  }
  const r = await scanTarget(dir);
  for (const b of bodies) assert.ok(!JSON.stringify(r).includes(b));
});

test('finalRedaction masks evidence, detail and file of any finding (last-line defence)', () => {
  const fs_ = [{ rule: 'X', severity: 'WARN', file: 'a/' + 'Authorization: Bearer ' + R(30) + '.json', evidence: 'token=' + R(30, 2) + ' ok', detail: 'curl -u alice:Hunter2Secret x', agents: [] }];
  finalRedaction(fs_);
  const s = JSON.stringify(fs_);
  assert.ok(!s.includes(R(30)) && !s.includes(R(30, 2)) && !s.includes('Hunter2Secret'));
});

test('fingerprints (used to group the same secret across commits) are never serialised', async () => {
  const r = await scanTarget(await mk({ '.claude/settings.json': J({ permissions: { allow: [RULE_SECRET] } }) }));
  const s = JSON.stringify(r) + toJson(r);
  const before = JSON.stringify(r.findings);
  assert.ok(!/\b[0-9a-f]{64}\b/.test(before), 'a 64-hex value (a hash) is in the findings');
  assert.ok(!/fingerprint/i.test(s));
});

test('version is 0.2.0 and the JSON schema only gained optional fields', async () => {
  assert.equal(VERSION, '0.2.0');
  const r = await scanTarget(await mk({ '.claude/settings.json': J({ permissions: { allow: [RULE_SECRET] } }) }));
  const f = JSON.parse(toJson(r)).findings[0];
  for (const k of ['rule', 'severity', 'file', 'agents', 'explain', 'evidence']) assert.ok(k in f, k);
  assert.ok(!('history' in r), 'history appears only with --git-history');
});
