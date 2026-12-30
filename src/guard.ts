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

