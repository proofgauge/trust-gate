export type Severity = 'FAIL' | 'WARN' | 'INCONCLUSIVE' | 'INFO';
export type Verdict = 'PASS' | 'WARN' | 'FAIL' | 'INCONCLUSIVE';
export type Agent = 'grok' | 'claude' | 'cursor' | 'codex' | 'any';
export type Lang = 'en' | 'ja';

export interface Finding {
  rule: string;
  severity: Severity;
  /** Which agents read this file. */
  agents: Agent[];
  /** 'repo' for the scanned folder, 'home' for --audit-home. */
  scope: 'repo' | 'home';
  /** Path relative to the scanned folder, or ~/... for home files. Always uses /. */
  file: string;
  line?: number;
  column?: number;
  /** Short, escaped, redacted excerpt. Never contains raw invisible characters or secret values. */
  evidence?: string;
  /** Extra detail, e.g. which event or server. */
  detail?: string;
}

export interface ScannedFile { file: string; agents: Agent[]; kind: string; sha256: string; bytes: number; scope: 'repo' | 'home' }

export interface Report {
  tool: 'trust-gate';
  version: string;
  verdict: Verdict;
  exitCode: number;
  target: string;
  scannedAt: string;
  auditHome: boolean;
  counts: Record<Severity, number>;
  files: ScannedFile[];
  findings: Finding[];
  notChecked: { en: string; ja: string }[];
}
