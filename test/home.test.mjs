import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditHome, readLog, NEVER_OPEN } from '../dist/index.js';
import { mk, BENIGN, FAKE_KEY } from './fixtures.mjs';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'cli.js');
const DECOY = 'DECOY-' + 'tg'.repeat(12);

async function decoyHome() {
  const home = await mk({});
  const enc = encodeURIComponent(path.join(home, 'proj'));
  const missing = path.join(home, 'gone-project').replace(/\\/g, '/');
  const files = {
    // credential files that must never be opened
    '.grok/auth.json': JSON.stringify({ token: DECOY }),
    '.grok/mcp_credentials.json': JSON.stringify({ s: DECOY }),
    '.claude.json': JSON.stringify({ primaryApiKey: DECOY }),
    '.claude/.credentials.json': JSON.stringify({ oauth: DECOY }),
    '.codex/auth.json': JSON.stringify({ OPENAI_API_KEY: DECOY }),
    '.ssh/id_ed25519': DECOY,
    'key.pem': DECOY,
    '.env': 'TOKEN=' + DECOY,
    ['.grok/sessions/' + enc + '/auth.json']: DECOY,
    // settings that should be checked
    '.grok/trusted_folders.toml': '[folders."' + home.replace(/\\/g, '/') + '"]\ntrusted = true\ndecided_at = 2026-01-01T00:00:00Z\n[folders."' + missing + '"]\ntrusted = true\n',
    ['.grok/sessions/' + enc + '/permission.toml']: 'allow_bash_execute = true\nallowed_bash_globs = ["*"]\nallowed_bash_commands = ["npm test"]\n',
    '.claude/settings.json': JSON.stringify({ permissions: { allow: ['Bash(*)', 'Read'], defaultMode: 'bypassPermissions' }, env: { OPENAI_API_KEY: FAKE_KEY } }),
    '.cursor/permissions.json': '{ "terminalAllowlist": [""], "mcpAllowlist": ["github:*"] }',
    '.codex/config.toml': 'approval_policy = "never"\n[projects."' + home.replace(/\\/g, '/') + '"]\ntrust_level = "trusted"\n',
    '.codex/rules/default.rules': 'prefix_rule(pattern=["python3"], decision="allow")\n',
  };
  for (const [rel, body] of Object.entries(files)) { const p = path.join(home, ...rel.split('/')); await fs.mkdir(path.dirname(p), { recursive: true }); await fs.writeFile(p, body); }
  return home;
}

test('credential file names are on the never-open list', () => {
  for (const n of ['auth.json', 'mcp_credentials.json', '.credentials.json', '.claude.json', 'key.pem', 'id_rsa', 'id_ed25519', '.env', '.env.local', 'github-token.txt', 'client_secret.json'])
    assert.ok(NEVER_OPEN.test(n), n);
  for (const n of ['settings.json', 'config.toml', 'permission.toml', 'trusted_folders.toml', 'permissions.json', 'default.rules'])
    assert.ok(!NEVER_OPEN.test(n), n);
});

test('--audit-home never opens credential files and only reads the documented settings', async () => {
  const home = await decoyHome();
  readLog.length = 0;
  const ctx = await auditHome(home);
  const opened = readLog.map((p) => path.relative(home, p).replace(/\\/g, '/')).sort();
  for (const p of opened) assert.ok(!NEVER_OPEN.test(path.basename(p)), 'opened ' + p);
  assert.ok(!opened.some((p) => /auth|credential|\.claude\.json|\.pem|id_ed25519|\.env/.test(p)), opened.join(','));
  assert.ok(opened.length >= 6, opened.join(','));
  assert.ok(!JSON.stringify(ctx).includes(DECOY));
});

test('--audit-home findings: broad trust, missing trusted folder, saved allow-all, bypass modes (capped at WARN)', async () => {
  const home = await decoyHome();
  const ctx = await auditHome(home);
  const rules = ctx.findings.map((f) => f.rule);
  for (const r of ['HOME_TRUSTED_BROAD', 'HOME_TRUSTED_MISSING', 'PERM_ALLOW_ALL', 'PERM_BYPASS_MODE']) assert.ok(rules.includes(r), r + ' in ' + rules.join(','));
  assert.ok(ctx.findings.every((f) => f.scope === 'home' && f.severity !== 'FAIL'), 'home findings are capped at WARN');
  assert.ok(ctx.findings.every((f) => f.file.startsWith('~/')), 'paths are shown as ~/');
  const saved = ctx.findings.find((f) => f.evidence === 'allow_bash_execute = true');
  assert.ok(saved && saved.detail.includes('~/proj'));
});

test('CLI --audit-home output contains no secrets and no absolute home path', async () => {
  const home = await decoyHome();
  const out = path.join(await mk({}), 'rep');
  const r = spawnSync(process.execPath, [CLI, await mk(BENIGN), '--audit-home', '--home', home, '--report', 'all', '--out', out], { encoding: 'utf8', env: { ...process.env, LANG: 'C' } });
  assert.equal(r.status, 3, r.stdout + r.stderr); // home findings are WARN at most
  const all = [r.stdout, r.stderr, ...(await Promise.all((await fs.readdir(out)).map((n) => fs.readFile(path.join(out, n), 'utf8'))))].join('\n');
  assert.ok(!all.includes(DECOY));
  assert.ok(!all.includes(FAKE_KEY));
  assert.ok(!all.includes(home) && !all.includes(home.replace(/\\/g, '/')), 'home path leaked');
  assert.match(all, /~\/\.grok\/trusted_folders\.toml/);
});

test('an empty home is fine', async () => {
  const ctx = await auditHome(await mk({}));
  assert.equal(ctx.findings.length, 0);
});

test('broken home settings are INCONCLUSIVE, not a crash', async () => {
  const home = await mk({ '.grok/trusted_folders.toml': '[folders\n' });
  const ctx = await auditHome(home);
  assert.ok(ctx.findings.some((f) => f.rule === 'PARSE_ERROR'));
});
