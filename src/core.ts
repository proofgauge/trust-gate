import { promises as fs } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import type { Report } from './types.js';
import { Ctx, scanRepo } from './scan.js';
import { auditHome } from './home.js';
import { verdictOf, exitCode, sortFindings, counts, NOT_CHECKED } from './report.js';
import { VERSION } from './version.js';
import { shortHome } from './commands.js';

export interface ScanTargetOptions { auditHome?: boolean; home?: string; label?: string; now?: Date }

function stamp(o?: Date): string {
  if (o) return o.toISOString();
  const e = process.env.SOURCE_DATE_EPOCH;
  if (e && /^\d+$/.test(e)) return new Date(Number(e) * 1000).toISOString();
  return new Date().toISOString();
}

/** Scans a folder (and optionally your saved settings) and returns the full report. Reads files only. */
export async function scanTarget(dir: string, opts: ScanTargetOptions = {}): Promise<Report> {
  const abs = path.resolve(dir);
  const ctx = new Ctx(abs, 'repo');
  let ok = false;
  try { const st = await fs.stat(abs); ok = st.isDirectory(); if (!ok) ctx.add({ rule: 'READ_ERROR', file: '.', agents: ['any'], detail: 'not a folder' }); }
  catch (e) { ctx.add({ rule: 'READ_ERROR', file: '.', agents: ['any'], detail: (e as NodeJS.ErrnoException).code === 'ENOENT' ? 'folder not found' : 'folder cannot be opened' }); }
  if (ok) await scanRepo(abs, ctx);
  const findings = [...ctx.findings];
  const files = [...ctx.files];
  const home = opts.home ?? os.homedir();
  if (opts.auditHome) {
    const h = await auditHome(home);
    findings.push(...h.findings);
    files.push(...h.files);
  }
  // final privacy pass: no absolute home path may survive into a report
  for (const f of findings) { if (f.evidence) f.evidence = shortHome(f.evidence, home); if (f.detail) f.detail = shortHome(f.detail, home); }
  const sorted = sortFindings(findings);
  const verdict = verdictOf(sorted);
  files.sort((a, b) => (a.scope === b.scope ? 0 : a.scope === 'repo' ? -1 : 1) || (a.file < b.file ? -1 : a.file > b.file ? 1 : 0));
  return {
    tool: 'trust-gate', version: VERSION, verdict, exitCode: exitCode(verdict),
    target: opts.label ?? (path.basename(abs) || abs), scannedAt: stamp(opts.now), auditHome: !!opts.auditHome,
    counts: counts(sorted), files, findings: sorted, notChecked: NOT_CHECKED,
  };
}
