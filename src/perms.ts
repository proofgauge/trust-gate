import { INTERPRETERS, RISKY_PROGRAMS } from './commands.js';

export type Breadth = 'all' | 'broad' | 'ok';

const BROAD_TOOLS = new Set(['edit', 'write', 'multiedit', 'notebookedit', 'webfetch', 'websearch', 'agent', 'task']);

/** Classifies a command pattern such as "git *", "curl:*", "*", "npm test". */
export function classifyCommandPattern(p: string, prefixSemantics = false): Breadth {
  let s = p.trim();
  if (s === '' || s === '*' || s === '**' || s === '*:*' || s === ':*') return 'all';
  s = s.replace(/:\*$/, ' *').replace(/:(?=\S)/, ' ');
  const words = s.split(/\s+/);
  const first = words[0].toLowerCase().replace(/^.*[\\/]/, '');
  const rest = words.slice(1).join(' ');
  const wildcard = /\*/.test(rest) || /\*$/.test(words[0]) || (prefixSemantics && words.length === 1);
  if (first === '*' || first.startsWith('*')) return words.length <= 1 ? 'all' : 'broad';
  if (INTERPRETERS.has(first.replace(/\*$/, '')) && (wildcard || words.length === 1)) return 'all';
  if (RISKY_PROGRAMS.has(first.replace(/\*$/, '')) && wildcard && words.length <= 2 && /^\*?$/.test(words[1] ?? '*')) return 'broad';
  if (RISKY_PROGRAMS.has(first.replace(/\*$/, '')) && prefixSemantics && words.length === 1) return 'broad';
  return 'ok';
}

/** Classifies a Claude-style / Grok compact permission rule string such as Bash(*), Bash(git *), Edit, mcp__x. */
export function classifyRule(rule: string): Breadth {
  const r = String(rule).trim();
  if (r === '*' ) return 'all';
  const m = /^([A-Za-z_*][A-Za-z0-9_*-]*)\s*(?:\((.*)\))?$/s.exec(r);
  if (!m) return 'ok';
  const tool = m[1].toLowerCase();
  const arg = m[2];
  if (tool === 'bash' || tool === 'powershell' || tool === 'shell' || tool === 'run_terminal_command') {
    if (arg === undefined) return 'all';
    return classifyCommandPattern(arg);
  }
  if (tool === '*') return 'all';
  if (tool.startsWith('mcp__') && (arg === undefined || arg.trim() === '*')) {
    return /^mcp__[^_]+.*__/.test(tool) ? 'ok' : (tool === 'mcp__*' || tool === 'mcp__' ? 'all' : 'broad');
  }
  if (tool === 'mcptool' && (arg === undefined || /^\*(__\*)?$/.test(arg.trim()))) return 'all';
  if (BROAD_TOOLS.has(tool) && (arg === undefined || /^(\*|\*\*|\/\*\*|~\/\*\*|domain:\*)$/.test(arg.trim()))) return 'broad';
  return 'ok';
}

/** Grok native table rule { action, tool, pattern }. */
export function classifyGrokRule(r: Record<string, unknown>): Breadth {
  const tool = String(r.tool ?? 'any').toLowerCase();
  const pattern = r.pattern === undefined ? undefined : String(r.pattern);
  if (tool === 'any') return pattern === undefined || pattern.trim() === '*' ? 'all' : 'broad';
  if (tool === 'bash') return pattern === undefined ? 'all' : classifyCommandPattern(pattern);
  if (BROAD_TOOLS.has(tool) && (pattern === undefined || pattern.trim() === '*' || pattern.trim() === '**')) return 'broad';
  return 'ok';
}
