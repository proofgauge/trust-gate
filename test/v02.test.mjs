import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditHome, readLog, NEVER_OPEN, MARK } from '../dist/index.js';
import { DEMO_KEY_BODY } from '../dist/demo.js';
import { mk, BENIGN, J } from './fixtures.mjs';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli.js');
const run = (args, env = {}) => spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', env: { ...process.env, LANG: 'C', LC_ALL: '', TRUST_GATE_LANG: '', ...env } });
const B62 = 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789';
const R = (n, seed = 3) => [...Array(n)].map((_, i) => B62[(i * 7 + seed) % B62.length]).join('');
const DECOY = 'DECOY-' + 'tg'.repeat(12);
const KEY = 'sk-' + 'ant-api03-' + R(40);
const PW = 'Hunter2' + 'Secret';
const PW2 = 'Other3' + 'Secret';

async function secretHome() {
  const home = await mk({});
  const enc = encodeURIComponent(path.join(home, 'proj'));
  const files = {
    '.grok/auth.json': JSON.stringify({ token: DECOY }),
    '.grok/mcp_credentials.json': JSON.stringify({ s: DECOY }),
    '.claude.json': JSON.stringify({ primaryApiKey: DECOY }),
    '.claude/.credentials.json': JSON.stringify({ oauth: DECOY }),
    '.codex/auth.json': JSON.stringify({ OPENAI_API_KEY: DECOY }),
    '.ssh/id_ed25519': DECOY,
    '.env': 'TOKEN=' + DECOY,
    ['.grok/sessions/' + enc + '/auth.json']: DECOY,
    ['.grok/sessions/' + enc + '/permission.toml']: 'allowed_bash_commands = ["npm test", "curl -u alice:' + PW + ' https://a.example.invalid"]\nallowed_bash_globs = ["psql postgres://app:' + PW2 + '@db.example.invalid/app*"]\ndisallowed_bash_commands = ["echo OPENAI_API_KEY=' + R(30) + '"]\n',
    '.claude/settings.json': J({ permissions: { allow: ['Bash(curl -H "Authorization: Bearer ' + KEY + '" https://a.example.invalid:*)', 'Bash(npm test)'] } }),
    '.claude/settings.local.json': J({ permissions: { ask: ['Bash(mysql -u root -p' + PW + ' db)'] } }),
    '.codex/rules/default.rules': 'prefix_rule(pattern = ["curl", "-u", "alice:' + PW + '"], decision = "allow")\nprefix_rule(pattern = ["git", "status"], decision = "allow")\n',
    '.grok/config.toml': '[permission]\nallow = ["Bash(deploy --token ' + R(24) + ')"]\n',
  };
  for (const [rel, body] of Object.entries(files)) { const p = path.join(home, ...rel.split('/')); await fs.mkdir(path.dirname(p), { recursive: true }); await fs.writeFile(p, body); }
  return home;
}

test('--audit-home finds secrets in Grok session permission.toml, Claude settings and Codex default.rules', async () => {
  const home = await secretHome();
  readLog.length = 0;
  const ctx = await auditHome(home);
  const secrets = ctx.findings.filter((f) => f.rule === 'PERMISSION_RULE_SECRET');
  const where = secrets.map((f) => f.file).sort();
  assert.ok(where.some((f) => /^~\/\.grok\/sessions\/.*\/permission\.toml$/.test(f)), where.join(' | '));
  assert.ok(where.includes('~/.claude/settings.json'), where.join(' | '));
  assert.ok(where.includes('~/.claude/settings.local.json'), where.join(' | '));
  assert.ok(where.includes('~/.codex/rules/default.rules'), where.join(' | '));
  assert.ok(where.includes('~/.grok/config.toml'), where.join(' | '));
  assert.ok(secrets.filter((f) => f.file.endsWith('permission.toml')).length >= 3, 'commands, globs and the disallowed list');
  assert.ok(secrets.every((f) => f.scope === 'home' && f.severity === 'WARN'), 'home findings stay WARN');
  assert.ok(secrets.every((f) => f.evidence.includes(MARK)));
  const all = JSON.stringify(ctx);
  for (const b of [PW, PW2, KEY.slice(12), DECOY, R(30), R(24)]) assert.ok(!all.includes(b), b.slice(0, 6));
});

test('--audit-home never opens credential files while checking the new places', async () => {
  const home = await secretHome();
  readLog.length = 0;
  await auditHome(home);
  const opened = readLog.map((p) => path.relative(home, p).replace(/\\/g, '/')).sort();
  for (const p of opened) assert.ok(!NEVER_OPEN.test(path.basename(p)), 'opened ' + p);
  assert.ok(!opened.some((p) => /auth|credential|\.claude\.json|id_ed25519|\.env$/.test(p)), opened.join(','));
  for (const want of ['.claude/settings.json', '.claude/settings.local.json', '.codex/rules/default.rules']) assert.ok(opened.includes(want), want + ' not read: ' + opened.join(','));
  assert.ok(opened.some((p) => /^\.grok\/sessions\/[^/]+\/permission\.toml$/.test(p)));
});

test('CLI --audit-home: no secret, decoy or home path appears in any output format', async () => {
  const home = await secretHome();
  const out = path.join(await mk({}), 'rep');
  const r = run([await mk(BENIGN), '--audit-home', '--home', home, '--report', 'all', '--out', out]);
  assert.equal(r.status, 3, r.stdout + r.stderr);
  const all = [r.stdout, r.stderr, ...(await Promise.all((await fs.readdir(out)).map((n) => fs.readFile(path.join(out, n), 'utf8'))))].join('\n');
  for (const b of [PW, PW2, KEY.slice(12), DECOY, R(30), R(24)]) assert.ok(!all.includes(b), b.slice(0, 6));
  assert.ok(!all.includes(home) && !all.includes(home.replace(/\\/g, '/')));
  assert.match(all, /PERMISSION_RULE_SECRET/);
  assert.match(all, /~\/\.codex\/rules\/default\.rules/);
});

test('an --audit-home with only clean rules stays quiet about secrets', async () => {
  const home = await mk({
    '.claude/settings.json': J({ permissions: { allow: ['Bash(npm test)', 'Bash(curl -H "Authorization: Bearer $TOKEN" https://a.example.invalid:*)'] } }),
    '.codex/rules/default.rules': 'prefix_rule(pattern = ["git", "status"], decision = "allow")\n',
  });
  const ctx = await auditHome(home);
  assert.ok(!ctx.findings.some((f) => f.rule === 'PERMISSION_RULE_SECRET'));
});

test('--demo: the risky sample shows the leaked-key rule in English and Japanese, and never prints the fake key', () => {
  for (const lang of ['en', 'ja']) {
    const r = run(['--demo', '--lang', lang]);
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /PERMISSION_RULE_SECRET/);
    assert.ok(r.stdout.includes('sk-ant-' + MARK), 'prefix kept, value hidden');
    assert.ok(!r.stdout.includes(DEMO_KEY_BODY) && !r.stdout.includes('sk-ant-' + DEMO_KEY_BODY));
    assert.match(r.stdout, /--git-history/);
    assert.match(r.stdout, /PASS/); assert.match(r.stdout, /FAIL/);
  }
});

test('--demo respects the existing contract: nothing is written to the working folder', async () => {
  const cwd = await mk({});
  const r = spawnSync(process.execPath, [CLI, '--demo'], { cwd, encoding: 'utf8', env: { ...process.env, LANG: 'C' } });
  assert.equal(r.status, 0);
  assert.deepEqual(await fs.readdir(cwd), []);
});

test('the v0.1 command lines still work and v0.1 JSON fields are unchanged', async () => {
  const dir = await mk({ '.claude/settings.json': J({ permissions: { allow: ['Bash(*)'] } }) });
  const out = path.join(await mk({}), 'rep');
  const r = run([dir, '--report', 'json', '--out', out, '--lang', 'ja', '--quiet']);
  assert.equal(r.status, 1);
  const j = JSON.parse(await fs.readFile(path.join(out, 'report.json'), 'utf8'));
  for (const k of ['tool', 'version', 'verdict', 'findings', 'disclaimer']) assert.ok(k in j, k);
  assert.ok(!('history' in j));
  for (const k of ['rule', 'severity', 'file', 'agents', 'explain']) assert.ok(k in j.findings[0], k);
  assert.equal(j.findings[0].gitStatus, undefined);
});
