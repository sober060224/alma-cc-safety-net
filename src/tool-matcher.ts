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

// Shell tool names -> upstream shell mode. Alma's Bash on Windows may run PowerShell
// or bash depending on host settings, so upstream "auto" handles detection for Bash.
const SHELL_TOOLS = new Map<string, ShellKind>([
  ['bash', 'auto'],
  ['powershell', 'powershell'],
  ['pwsh', 'powershell'],
]);

// Alma file tools not in upstream's hardcoded set get a best-effort path route.
// EditHashline uses file_path just like Edit; upstream E() returns "unknown" for it.
const EXTRA_PATH_TOOLS = new Set(['EditHashline']);

export interface ExtractResult {
  targets: GuardTarget[];
  unparsedSh: number;
  skipped: boolean; // true when nothing needs engine evaluation
}

export function resolveCwd(args: any, context: any): { cwd: string; cwdSource: 'args' | 'context' | 'fallback' } {
  if (typeof args?.cwd === 'string' && args.cwd.trim()) return { cwd: args.cwd, cwdSource: 'args' };
  // tool.willExecute context is { threadId, messageId, source, ... } with no workspace/cwd
  // in current Alma builds; accept workspacePath/cwd if a future Alma version adds it.
  const ctxCwd = context?.workspacePath || context?.cwd;
  if (typeof ctxCwd === 'string' && ctxCwd.trim()) return { cwd: ctxCwd, cwdSource: 'context' };
  // Fallback: Alma server process cwd, which is not necessarily the thread workspace root.
  return { cwd: process.cwd(), cwdSource: 'fallback' };
}

export function extractGuardTargets(input: any): ExtractResult {
  if (!input || typeof input.tool !== 'string') return { targets: [], unparsedSh: 0, skipped: true };
  const tool = input.tool;
  const args = input.args && typeof input.args === 'object' ? input.args : {};

  if (tool === 'run_script') {
    // run_script executes JS/TS in a PTC sandbox whose shell helper is sh(cmd) (confirmed in
    // server.mjs preamble: globalThis.sh = sh). Extract literal sh("...") commands.
    const code = typeof args.code === 'string' ? args.code : '';
    const { commands, unparsed } = extractShCommands(code);
    return {
      targets: commands.map((command) => ({ kind: 'command', command, shell: 'auto', label: 'run_script sh()' })),
      unparsedSh: unparsed,
      skipped: commands.length === 0 && unparsed === 0,
    };
  }

  const shellKind = SHELL_TOOLS.get(tool.toLowerCase());
  if (shellKind) {
    const command = typeof args.command === 'string' ? args.command : '';
    if (!command.trim()) return { targets: [], unparsedSh: 0, skipped: true };
    return {
      targets: [{ kind: 'command', command, shell: shellKind, label: tool }],
      unparsedSh: 0,
      skipped: false,
    };
  }

  // Non-shell tools: upstream routes every tool through classification E(toolName).
  return {
    targets: [{ kind: 'tool', tool, args }],
    unparsedSh: 0,
    skipped: false,
  };
}

// Classify non-shell tools via upstream E() when available, with EditHashline mapped to path.
export function classifyNonShellTool(tool: string, upstreamE?: (name: string) => string): string {
  if (EXTRA_PATH_TOOLS.has(tool)) return 'path';
  return upstreamE ? upstreamE(tool) : 'unknown';
}

// Best-effort scanner for sh("..."), sh('...'), sh(`...`) calls in JS/TS source.
// String literals only: concatenation, variables, or ${} template expressions are counted
// as unparsed (fail-open for those fragments).
export function extractShCommands(code: string): { commands: string[]; unparsed: number } {
  const commands: string[] = [];
  let unparsed = 0;
  let i = 0;
  const n = code.length;

  const skipString = (start: number): number => {
    const quote = code[start];
    let j = start + 1;
    while (j < n) {
      if (code[j] === '\\') { j += 2; continue; }
      if (quote === '`' && code[j] === '$' && code[j + 1] === '{') return -1; // template expr inside -> unsupported
      if (code[j] === quote) return j + 1;
      j++;
    }
    return n;
  };

  while (i < n) {
    // Skip comments and strings in outer scope so "sh('...')" inside a comment is ignored.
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
      const next = skipString(i);
      i = next === -1 ? skipStringLoose(code, i) : next;
      continue;
    }
    // Match identifier sh not preceded/followed by identifier chars or '.' (skip obj.sh).
    if ((code[i] === 's') && code[i + 1] === 'h') {
      const prev = i > 0 ? code[i - 1] : '';
      const afterName = code.slice(i + 2).match(/^\s*\(/);
      if (!/[A-Za-z0-9_$\.]/.test(prev) && afterName) {
        let p = i + 2 + afterName[0].length; // first non-space after '('
        while (p < n && /\s/.test(code[p])) p++;
        if (code[p] === '"' || code[p] === "'" || code[p] === '`') {
          const parsed = readLiteral(code, p);
          if (parsed) {
            let k = parsed.end;
            while (k < n && /\s/.test(code[k])) k++;
            // Only allow closing ')' or second-arg ',' after a literal; '+' or anything else means dynamic.
            if (code[k] !== ')' && code[k] !== ',') {
              unparsed++;
              i = parsed.end;
              continue;
            }
            commands.push(parsed.value);
            i = parsed.end;
            continue;
          }
          unparsed++;
          i = skipStringLoose(code, p);
          continue;
        }
        unparsed++;
      }
      i += 2;
      continue;
    }
    i++;
  }
  return { commands, unparsed };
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
  let j = start + 1;
  let out = '';
  while (j < code.length) {
    const ch = code[j];
    if (ch === '\\') {
      const next = code[j + 1];
      if (next === 'n') out += '\n';
      else if (next === 'r') out += '\r';
      else if (next === 't') out += '\t';
      else out += next ?? '';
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
