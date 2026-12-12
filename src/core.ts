import { promises as fs } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import type { Finding, HistorySummary, Report } from './types.js';
import { Ctx, scanRepo, classify } from './scan.js';
import { auditHome } from './home.js';
import { verdictOf, exitCode, sortFindings, counts, NOT_CHECKED } from './report.js';
import { VERSION } from './version.js';
import { shortHome } from './commands.js';
import { maskSecrets, FINDING_FINGERPRINTS } from './secrets.js';
import { gitStatusOf, sweepHistory, currentFingerprints, DEFAULT_LIMITS, type HistoryLimits } from './git.js';

export interface ScanTargetOptions {
  auditHome?: boolean; home?: string; label?: string; now?: Date;
  /** Also read past commits of agent settings files with read-only git commands (CLI: --git-history). */
  gitHistory?: boolean;
  /** Most commits to read (CLI: --history-limit, default 500, at most 5000). */
  historyLimit?: number;
  /** For tests: lower the byte, time or per-file limits. */
  historyLimits?: Partial<HistoryLimits>;
}

function stamp(o?: Date): string {
  if (o) return o.toISOString();
  const e = process.env.SOURCE_DATE_EPOCH;
  if (e && /^\d+$/.test(e)) return new Date(Number(e) * 1000).toISOString();
  return new Date().toISOString();
}

/**
 * Last line of defence: no matter which rule produced a finding, every text field is masked once more
 * before it can reach any report, so a secret that slipped past one rule's own masking is still hidden.
 */
export function finalRedaction(findings: Finding[]): void {
  for (const f of findings) {
    if (f.evidence) f.evidence = maskSecrets(f.evidence);
    if (f.detail) f.detail = maskSecrets(f.detail);
    f.file = maskSecrets(f.file);
  }
}

/** Raises or annotates PERMISSION_RULE_SECRET findings using read-only git questions: is the file committed, ignored, or neither? */
async function applyGitStatus(ctx: Ctx, root: string) {
  const mine = ctx.findings.filter((f) => f.rule === 'PERMISSION_RULE_SECRET');
  if (!mine.length) return;
  const status = await gitStatusOf(root, [...new Set(mine.map((f) => f.file))]);
  if (!status) return;
  for (const f of mine) {
    const s = status.get(f.file);
    if (!s) continue;
    f.gitStatus = s;
    if (s === 'tracked' && f.confidence !== 'possible') f.severity = 'FAIL';
  }
}

async function applyHistory(ctx: Ctx, root: string, opts: ScanTargetOptions): Promise<HistorySummary> {
  const lim: HistoryLimits = { ...DEFAULT_LIMITS, ...opts.historyLimits, limit: opts.historyLimit ?? opts.historyLimits?.limit ?? DEFAULT_LIMITS.limit };
  const h = await sweepHistory(root, lim);
  const skipped = (detail: string) => ctx.add({ rule: 'GIT_HISTORY_SKIPPED', file: '.', agents: ['any'], detail });
  if (h.state !== 'ok') {
    skipped(h.reason ?? 'git history could not be read');
    return { checked: false, reason: h.reason, commits: 0, limit: lim.limit, truncated: false, shallow: false, secrets: 0 };
  }
  if (h.shallow) skipped('this is a shallow clone: older commits are missing, so only the commits that are present were checked');
  if (h.truncated === 'commits') skipped('stopped after ' + lim.limit + ' commits (raise --history-limit, at most 5000); older commits were not checked');
  if (h.truncated === 'bytes') skipped('stopped after reading ' + Math.round(lim.maxBytes / (1024 * 1024)) + ' MB of history; the rest was not checked');
  if (h.truncated === 'time') skipped('stopped after ' + Math.round(lim.maxMs / 1000) + ' seconds; the rest was not checked');
  if (h.largeSkipped) skipped(h.largeSkipped + ' very large old version(s) of settings files (over ' + Math.round(lim.maxFileBytes / (1024 * 1024)) + ' MB) were skipped');
  if (h.extraSecrets) skipped('more than 50 distinct secrets were found; ' + h.extraSecrets + ' more are not listed');

  const present = new Map<string, Set<string>>();
  for (const s of h.secrets) if (!present.has(s.file)) present.set(s.file, await currentFingerprints(root, s.file, lim.maxFileBytes));
  const inHistory = new Set(h.secrets.map((s) => s.file + '\0' + s.fp));
  for (const s of h.secrets) {
    const still = present.get(s.file)?.has(s.fp) ?? false;
    ctx.add({
      rule: 'SECRET_IN_GIT_HISTORY', file: s.file, agents: classify(s.file)?.agents ?? ['any'], evidence: s.excerpt,
      detail: (s.confidence === 'possible' ? 'Possible secret (lower confidence). ' : '') + 'found in a past commit of this file',
      severity: s.confidence === 'possible' ? 'WARN' : 'FAIL',
      extra: { provider: s.provider, secretKind: s.kind, confidence: s.confidence, commit: s.commit, commitDate: s.commitDate, seenInCommits: s.seenIn, stillInCurrentFile: still },
    });
  }
  // a secret that is in the current file AND in history is FAIL even when the file itself is ignored or not committed
  for (const f of ctx.findings) {
    if (f.rule !== 'PERMISSION_RULE_SECRET' || f.confidence === 'possible') continue;
    const fps = FINDING_FINGERPRINTS.get(f) ?? [];
    if (fps.some((fp) => inHistory.has(f.file + '\0' + fp))) { f.severity = 'FAIL'; f.detail = (f.detail ? f.detail + ' · ' : '') + 'the same secret is also in git history'; }
  }
  return { checked: true, commits: h.commits, limit: lim.limit, truncated: !!h.truncated, shallow: h.shallow, secrets: h.secrets.length + h.extraSecrets };
}

/** Scans a folder (and optionally your saved settings) and returns the full report. Reads files only. */
export async function scanTarget(dir: string, opts: ScanTargetOptions = {}): Promise<Report> {
  const abs = path.resolve(dir);
  const ctx = new Ctx(abs, 'repo');
  let ok = false;
  try { const st = await fs.stat(abs); ok = st.isDirectory(); if (!ok) ctx.add({ rule: 'READ_ERROR', file: '.', agents: ['any'], detail: 'not a folder' }); }
  catch (e) { ctx.add({ rule: 'READ_ERROR', file: '.', agents: ['any'], detail: (e as NodeJS.ErrnoException).code === 'ENOENT' ? 'folder not found' : 'folder cannot be opened' }); }
  if (ok) await scanRepo(abs, ctx);
  let history: HistorySummary | undefined;
  if (ok) {
    await applyGitStatus(ctx, abs);
    if (opts.gitHistory) history = await applyHistory(ctx, abs, opts);
  }
  const findings = [...ctx.findings];
  const files = [...ctx.files];
  const home = opts.home ?? os.homedir();
  if (opts.auditHome) {
    const h = await auditHome(home);
    findings.push(...h.findings);
    files.push(...h.files);
  }
  // final privacy pass: no absolute home path may survive into a report, and every field is masked once more
  for (const f of findings) { if (f.evidence) f.evidence = shortHome(f.evidence, home); if (f.detail) f.detail = shortHome(f.detail, home); }
  finalRedaction(findings);
  const sorted = sortFindings(findings);
  const verdict = verdictOf(sorted);
  files.sort((a, b) => (a.scope === b.scope ? 0 : a.scope === 'repo' ? -1 : 1) || (a.file < b.file ? -1 : a.file > b.file ? 1 : 0));
  const report: Report = {
    tool: 'trust-gate', version: VERSION, verdict, exitCode: exitCode(verdict),
    target: opts.label ?? (path.basename(abs) || abs), scannedAt: stamp(opts.now), auditHome: !!opts.auditHome,
    counts: counts(sorted), files, findings: sorted, notChecked: NOT_CHECKED,
  };
  if (history) report.history = history;
  return report;
}
