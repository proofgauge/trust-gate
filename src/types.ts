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
  /** Secret findings only: which provider the key looks like (never the key itself). */
  provider?: string;
  /** Secret findings only: how the secret was written (known key format, Bearer header, DB password, ...). */
  secretKind?: string;
  /** Secret findings only: "possible" means a lower-confidence guess (a random-looking string near a secret-like word). */
  confidence?: 'high' | 'possible';
  /** Secret findings in a git folder: is the file committed, ignored by .gitignore, or neither? */
  gitStatus?: 'tracked' | 'ignored' | 'untracked';
  /** History findings: short hash and date (with its own UTC offset) of the oldest commit that contains the secret. */
  commit?: string;
  commitDate?: string;
  /** History findings: in how many commits the same secret appears, and whether the current file still has it. */
  seenInCommits?: number;
  stillInCurrentFile?: boolean;
}

export interface ScannedFile { file: string; agents: Agent[]; kind: string; sha256: string; bytes: number; scope: 'repo' | 'home' }

export interface HistorySummary {
  /** true when git history could be read. */
  checked: boolean;
  /** Why it could not be read (only when checked is false). */
  reason?: string;
  commits: number;
  limit: number;
  truncated: boolean;
  shallow: boolean;
  /** Distinct secrets found in past commits (in files of this folder). */
  secrets: number;
}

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
  /** Present only when --git-history was used. */
  history?: HistorySummary;
}
