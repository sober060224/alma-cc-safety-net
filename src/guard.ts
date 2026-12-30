import type { AuditRecord } from './audit';
import { localRedact, summarizeCommand } from './audit';
import type { LoadedEngine } from './policy-resolver';
import { extractGuardTargets, resolveCwd } from './tool-matcher';
import { isBlockOnHookFailure } from './config';

export interface GuardDeps {
  // Engine getter; throws (or returns null) if vendor failed to load.
  getEngine: () => LoadedEngine;
  audit: (record: AuditRecord) => void;
  notify?: (message: string, type: 'warning' | 'error' | 'info') => void;
  logger?: { info?: (...a: any[]) => void; warn?: (...a: any[]) => void; error?: (...a: any[]) => void };
  env?: Record<string, string | undefined>;
}

export function createToolGuard(deps: GuardDeps) {
  return async function onToolWillExecute(input: any, output: any): Promise<void> {
    if (!output) return;
    const extracted = extractGuardTargets(input);
    const { cwd, cwdSource } = resolveCwd(input?.args, input?.context);
    const toolName = String(input?.tool ?? 'unknown');
    const sessionId = input?.context?.threadId ?? null;
    const env = deps.env ?? process.env;

    // Record unparsed sh() fragments in run_script for observability (never block on these).
    if (extracted.unparsedSh > 0) {
      deps.audit({
        time: new Date().toISOString(),
        tool: toolName,
        command: summarizeCommand('(unextractable sh() calls)'),
        decision: 'allow',
        ruleId: 'run_script.unparsed-sh',
        reason: `${extracted.unparsedSh} sh() call(s) could not be statically extracted (fail-open)`,
        cwd,
        cwdSource,
        unparsedSh: extracted.unparsedSh,
      });
    }
    if (extracted.targets.length === 0) return;

    // Alma-port-specific local guard: `alma lead spawn/send` with a multiline positional brief
    // and no --file. Multi-line positional briefs get truncated at the first real newline.
    for (const t of extracted.targets) {
      if (t.kind === 'command' && hasAlmaLeadMultilineBrief(t.command)) {
        const ruleId = 'alma.lead-multiline-positional-brief';
        const reason = 'alma lead spawn/send called with a multiline positional brief and without --file; write the brief to a file and pass --file <path> (or --file -) so the full brief is preserved.';
        const redactedReason = redactWithEngine(deps, reason);
        deps.audit({
          time: new Date().toISOString(),
          tool: toolName,
          command: summarizeCommand(redactWithEngine(deps, t.command)),
          decision: 'deny',
          ruleId,
          reason: redactedReason,
          cwd,
          cwdSource,
        });
        output.cancel = true;
        deps.logger?.warn?.(`CC Safety Net BLOCKED (${ruleId}): ${redactedReason}`);
        try { deps.notify?.(redactWithEngine(deps, `Blocked ${toolName} [${ruleId}]: ${redactedReason}`), 'warning'); } catch { /* best effort */ }
        return;
      }
    }

    let redact: (s: string) => string = localRedact;
    for (const target of extracted.targets) {
      let outcome;
      try {
        const engine = deps.getEngine();
        redact = (s: string) => { try { return engine.redact(s); } catch { return localRedact(s); } };
        outcome = target.kind === 'command'
          ? engine.evaluateCommand(target.label === 'run_script sh()' ? 'Bash' : toolName, target.command, target.shell, cwd, sessionId)
          : engine.evaluateTool(target.tool, target.args, cwd, sessionId);
        // Wrap outcome strings through upstream redaction before persisting/notification.
        if (outcome.reason) outcome = { ...outcome, reason: redact(outcome.reason) };
        deps.audit({
          time: new Date().toISOString(),
          tool: target.kind === 'command' && target.label === 'run_script sh()' ? `${toolName}(sh)` : toolName,
          command: summarizeCommand(redact(target.kind === 'command' ? target.command : safeJson(redact, target.args))),
          decision: outcome.decision,
          ruleId: outcome.ruleId,
          reason: outcome.reason,
          cwd,
          cwdSource,
        });
      } catch (err: any) {
        // Engine loading failed (dynamic import error) or unexpected guard crash.
        // Align with upstream BLOCK_ON_HOOK_FAILURE: default fail-open, env flag -> fail-closed.
        const rawMsg = err instanceof Error ? err.message : String(err);
        if (!isBlockOnHookFailure(env)) {
          outcome = { decision: 'fail-open' as const, ruleId: 'hook-load-error', reason: `cc-safety-net engine unavailable (fail-open): ${redact(rawMsg)}` };
          deps.audit({
            time: new Date().toISOString(),
            tool: toolName,
            command: summarizeCommand(redact(target.kind === 'command' ? target.command : safeJson(redact, target.args))),
            decision: 'fail-open',
            ruleId: outcome.ruleId,
            reason: outcome.reason,
            cwd,
            cwdSource,
          });
          deps.logger?.warn?.(outcome.reason);
          continue;
        }
        outcome = { decision: 'deny' as const, ruleId: 'hook-load-error', reason: `cc-safety-net engine unavailable (fail-closed via CC_SAFETY_NET_BLOCK_ON_HOOK_FAILURE): ${redact(rawMsg)}` };
        deps.audit({
          time: new Date().toISOString(),
          tool: toolName,
          command: summarizeCommand(redact(target.kind === 'command' ? target.command : safeJson(redact, target.args))),
          decision: 'deny',
          ruleId: outcome.ruleId,
          reason: outcome.reason,
          cwd,
          cwdSource,
        });
      }

      if (outcome.decision === 'deny') {
        output.cancel = true;
        deps.logger?.warn?.(`CC Safety Net BLOCKED (${outcome.ruleId}): ${outcome.reason}`);
        try {
          deps.notify?.(`Blocked ${toolName} [${outcome.ruleId}]: ${outcome.reason ?? ''}`, 'warning');
        } catch { /* notification is best effort */ }
        return; // cancel the whole tool call on first deny
      }
    }
  };
}

function safeJson(redact: ((s: string) => string) | undefined, args: Record<string, unknown>): string {
  try {
    const s = JSON.stringify(args);
    return redact ? redact(s) : s;
  } catch {
    return '[unserializable args]';
  }
}

function redactWithEngine(deps: GuardDeps, text: string): string {
  try { return deps.getEngine().redact(text); } catch { return localRedact(text); }
}

// Tokenize command lines into words (preserving newlines inside quotes) and shell operators.
export function tokenizeShellWords(command: string): string[] {
  const tokens: string[] = [];
  let cur = '';
  let hasCur = false;
  let i = 0;
  const n = command.length;
  while (i < n) {
    const ch = command[i];
    if (ch === ' ' || ch === '\t') {
      if (hasCur) { tokens.push(cur); cur = ''; hasCur = false; }
      i++;
      continue;
    }
    if (ch === '\n' || ch === '\r') {
      if (hasCur) { tokens.push(cur); cur = ''; hasCur = false; }
      tokens.push('\n');
      i++;
      continue;
    }
    if (ch === ';' || ch === '|' || ch === '&') {
      if (hasCur) { tokens.push(cur); cur = ''; hasCur = false; }
      tokens.push(ch);
      i++;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      hasCur = true;
      i++;
      while (i < n && command[i] !== ch) {
        if (ch !== "'" && command[i] === '\\' && i + 1 < n) {
          const next = command[i + 1];
          cur += next;
          i += 2;
          continue;
        }
        cur += command[i];
        i++;
      }
      i++;
      continue;
    }
    hasCur = true;
    cur += ch;
    i++;
  }
  if (hasCur) tokens.push(cur);
  return tokens;
}

export function hasAlmaLeadMultilineBrief(command: string): boolean {
  const tokens = tokenizeShellWords(command);
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i] !== 'alma') continue;
    if (tokens[i + 1] !== 'lead') continue;
    const sub = tokens[i + 2];
    if (sub !== 'spawn' && sub !== 'send') continue;
    let hasFileFlag = false;
    let hasMultilinePositional = false;
    for (let j = i + 3; j < tokens.length && tokens[j] !== ';' && tokens[j] !== '|' && tokens[j] !== '&' && tokens[j] !== '\n'; j++) {
      const tok = tokens[j];
      if (tok === '--file' || tok.startsWith('--file=')) hasFileFlag = true;
      else if (tok.startsWith('-')) { /* option flag */ }
      else if (tok.includes('\n') || tok.includes('\r')) hasMultilinePositional = true;
    }
    if (hasMultilinePositional && !hasFileFlag) return true;
  }
  return false;
}
