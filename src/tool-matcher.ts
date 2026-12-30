export type ShellKind = 'auto' | 'posix' | 'powershell';

export interface CommandCheckTarget {
  kind: 'command';
  command: string;
  shell: ShellKind;
  label: string; // 'Bash' or 'run_script sh()'
}

export interface ToolCheckTarget {
  kind: 'tool';
  tool: string;
  args: Record<string, unknown>;
}

export type GuardTarget = CommandCheckTarget | ToolCheckTarget;

// Shell tool names (case-insensitive) -> upstream shell mode.
const SHELL_TOOLS = new Map<string, ShellKind>([
  ['bash', 'auto'],
  ['powershell', 'powershell'],
  ['pwsh', 'powershell'],
  ['sh', 'posix'],
  ['zsh', 'posix'],
  ['cmd', 'auto'],
]);

const COMMAND_ARG_NAMES = ['command', 'script', 'cmd'];

export interface ExtractResult {
  targets: GuardTarget[];
  unparsedSh: number;
}

export function resolveCwd(args: any, context: any): { cwd: string; cwdSource: 'args' | 'context' | 'fallback' } {
  if (typeof args?.cwd === 'string' && args.cwd.trim()) return { cwd: args.cwd, cwdSource: 'args' };
  const ctxCwd = context?.cwd || context?.workspacePath;
  if (typeof ctxCwd === 'string' && ctxCwd.trim()) return { cwd: ctxCwd, cwdSource: 'context' };
  return { cwd: process.cwd(), cwdSource: 'fallback' };
}

export function extractGuardTargets(input: any): ExtractResult {
  if (!input || typeof input.tool !== 'string') return { targets: [], unparsedSh: 0 };
  const tool = input.tool;
  const lower = tool.toLowerCase();
  const args = input.args && typeof input.args === 'object' ? input.args : {};

  if (lower === 'run_script' || lower === 'run_code') {
    const code = typeof args.code === 'string' ? args.code : (typeof args.script === 'string' ? args.script : '');
    const { commands, unparsed } = extractShCommands(code);
    return {
      targets: commands.map((command) => ({ kind: 'command', command, shell: 'auto', label: 'run_script sh()' })),
      unparsedSh: unparsed,
    };
  }

  const shellKind = SHELL_TOOLS.get(lower);
  if (shellKind) {
    const commands: string[] = [];
    for (const key of COMMAND_ARG_NAMES) {
      const v = (args as Record<string, unknown>)[key];
      if (typeof v === 'string' && v.trim()) commands.push(v);
      else if (Array.isArray(v)) {
        for (const item of v) if (typeof item === 'string' && item.trim()) commands.push(item);
      }
    }
    return {
      targets: commands.map((command) => ({ kind: 'command', command, shell: shellKind, label: tool })),
      unparsedSh: 0,
    };
  }

  // Non-shell tools: pass to upstream classification E() (plus explicit path-route fallback in policy-resolver).
  return {
    targets: [{ kind: 'tool', tool, args }],
    unparsedSh: 0,
  };
}

const EXEC_CALL_NAMES = new Set(['sh', 'execSync', 'exec', 'spawnSync']);

// Best-effort static scanner for sh(...), execSync(...), exec(...), spawnSync(...) calls in JS/TS source.
// Extracts string literals (single, double, or backtick without ${}) and static `+` concatenations of literals.
// Variables, template ${} substitutions, function calls or any other non-literal part increment `unparsed`
// (fail-open for those fragments, recorded under ruleId run_script.unparsed-sh).
const CP_RECEIVERS = new Set(['cp', 'child_process', 'childProcess']);

// Mask comments and string bodies with spaces (preserving length) so regex scans do not match code-like text inside them.
function maskNonCode(code: string): string {
  const chars = code.split('');
  let i = 0;
  while (i < code.length) {
    if (code[i] === '/' && code[i + 1] === '/') {
      let j = code.indexOf('\n', i + 2);
      if (j === -1) j = code.length;
      for (let k = i; k < j; k++) chars[k] = ' ';
      i = j;
      continue;
    }
    if (code[i] === '/' && code[i + 1] === '*') {
      let j = code.indexOf('*/', i + 2);
      j = j === -1 ? code.length : j + 2;
      for (let k = i; k < j; k++) chars[k] = ' ';
      i = j;
      continue;
    }
    if (code[i] === '"' || code[i] === "'" || code[i] === '`') {
      const j = skipString(code, i);
      for (let k = i; k < j; k++) chars[k] = ' ';
      i = j;
      continue;
    }
    i++;
  }
  return chars.join('');
}

// Only .exec/.execSync/.spawnSync on a known child_process receiver (or require(...).exec...) counts as indirect.
function isChildProcessMethod(code: string, nameStart: number): boolean {
  let j = nameStart - 1;
  while (j >= 0 && /\s/.test(code[j])) j--;
  if (code[j] !== '.') return false;
  j--;
  while (j >= 0 && /\s/.test(code[j])) j--;
  let end = j + 1;
  while (j >= 0 && /[A-Za-z0-9_$]/.test(code[j])) j--;
  if (CP_RECEIVERS.has(code.slice(j + 1, end))) return true;
  if (code[j] === ')') {
    const before = code.slice(Math.max(0, nameStart - 60), nameStart);
    return /require\s*\(\s*['"]child_process['"]\s*\)\s*\.$/.test(before);
  }
  return false;
}

export function extractShCommands(code: string): { commands: string[]; unparsed: number } {
  const commands: string[] = [];
  let unparsed = 0;
  const aliases = new Set<string>();
  const masked = maskNonCode(code);
  for (const m of masked.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:globalThis\.)?sh\b/g)) aliases.add(m[1]);
  let i = 0;
  const n = code.length;

  while (i < n) {
    if (code[i] === '/' && code[i + 1] === '/') {
      const nl = code.indexOf('\n', i + 2);
      i = nl === -1 ? n : nl;
      continue;
    }
    if (code[i] === '/' && code[i + 1] === '*') {
      const end = code.indexOf('*/', i + 2);
      i = end === -1 ? n : end + 2;
      continue;
    }
    if (code[i] === '"' || code[i] === "'" || code[i] === '`') {
      i = skipString(code, i);
      continue;
    }

    if (/[A-Za-z_$]/.test(code[i])) {
      let end = i + 1;
      while (end < n && /[A-Za-z0-9_$]/.test(code[end])) end++;
      const word = code.slice(i, end);
      // Skip `function name(` declarations/expressions so the function name is not treated as a call.
      if (word === 'function') {
        let f = end;
        while (f < n && /[\s*]/.test(code[f])) f++;
        while (f < n && /[A-Za-z0-9_$]/.test(code[f])) f++;
        i = f;
        continue;
      }
      const prev = i > 0 ? code[i - 1] : '';
      let p = end;
      while (p < n && /\s/.test(code[p])) p++;
      const isDotSh = word === 'sh' && prev === '.';
      const isCpMethod = (word === 'exec' || word === 'execSync' || word === 'spawnSync') && isChildProcessMethod(code, i);
      const isIndirect = isDotSh || isCpMethod || (aliases.has(word) && prev !== '.');
      const isBareExec = EXEC_CALL_NAMES.has(word) && prev !== '.';
      if ((isBareExec || (word === 'alma' && prev !== '.') || isIndirect) && /[A-Za-z0-9_$]/.test(prev) === false && code[p] === '(') {
        if (isIndirect) unparsed++;
        p++;
        while (p < n && /\s/.test(code[p])) p++;
        const expr = readStaticStringExpr(code, p);
        if (expr !== null) {
          let k = expr.end;
          while (k < n && /\s/.test(code[k])) k++;
          if (code[k] === ')' || (code[k] === ',' && (() => { let m = k + 1; while (m < n && /\s/.test(code[m])) m++; return code[m] === '{'; })())) {
            if (!isIndirect) commands.push(word === 'alma' ? `alma ${expr.value}` : expr.value);
            i = expr.end;
            continue;
          }
          if (!isIndirect) unparsed++;
          i = expr.end;
          continue;
        }
        if (!isIndirect) unparsed++;
        if (code[p] === '"' || code[p] === "'" || code[p] === '`') {
          i = skipStringLoose(code, p);
        } else {
          i = p + 1;
        }
        continue;
      }
      i = end;
      continue;
    }
    i++;
  }
  return { commands, unparsed };
}

function readStaticStringExpr(code: string, start: number): { value: string; end: number } | null {
  const first = readLiteral(code, start);
  if (!first) return null;
  let value = first.value;
  let pos = first.end;
  const n = code.length;
  while (true) {
    let k = pos;
    while (k < n && /\s/.test(code[k])) k++;
    if (code[k] !== '+') return { value, end: pos };
    k++;
    while (k < n && /\s/.test(code[k])) k++;
    const next = readLiteral(code, k);
    if (!next) return null; // trailing `+` non-literal -> whole call is unparsed
    value += next.value;
    pos = next.end;
  }
}

function skipString(code: string, start: number): number {
  const q = code[start];
  let j = start + 1;
  while (j < code.length) {
    if (code[j] === '\\') { j += 2; continue; }
    if (q === '`' && code[j] === '$' && code[j + 1] === '{') return skipStringLoose(code, start);
    if (code[j] === q) return j + 1;
    j++;
  }
  return code.length;
}

function skipStringLoose(code: string, start: number): number {
  const q = code[start];
  let j = start + 1;
  while (j < code.length) {
    if (code[j] === '\\') { j += 2; continue; }
    if (code[j] === q) return j + 1;
    j++;
  }
  return code.length;
}

function readLiteral(code: string, start: number): { value: string; end: number } | null {
  const q = code[start];
  if (q !== '"' && q !== "'" && q !== '`') return null;
  let j = start + 1;
  let out = '';
  while (j < code.length) {
    const ch = code[j];
    if (ch === '\\') {
      const next = code[j + 1];
      if (next === undefined) return null;
      if (next === '\n') { j += 2; continue; } // line continuation
      if (next === 'x' && /^[0-9a-fA-F]{2}$/.test(code.slice(j + 2, j + 4))) {
        out += String.fromCharCode(parseInt(code.slice(j + 2, j + 4), 16));
        j += 4;
        continue;
      }
      if (next === 'u' && /^[0-9a-fA-F]{4}$/.test(code.slice(j + 2, j + 6))) {
        out += String.fromCharCode(parseInt(code.slice(j + 2, j + 6), 16));
        j += 6;
        continue;
      }
      const map: Record<string, string> = { n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', v: '\v', '0': '\0' };
      out += map[next] ?? next;
      j += 2;
      continue;
    }
    if (q === '`' && ch === '$' && code[j + 1] === '{') return null;
    if (ch === q) return { value: out, end: j + 1 };
    out += ch;
    j++;
  }
  return null;
}
