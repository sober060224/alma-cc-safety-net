import type { AuditRecord } from './audit';
import { summarizeCommand } from './audit';
import type { CheckCommandFn } from './policy-resolver';
import { extractBashCall } from './tool-matcher';

export interface GuardDeps {
  checkCommand: CheckCommandFn;
  audit: (record: AuditRecord) => void;
  logger?: { info: (...a: any[]) => void; error: (...a: any[]) => void };
}

export function createToolGuard(deps: GuardDeps) {
  return async function onToolWillExecute(input: any, output: any): Promise<void> {
    const call = extractBashCall(input);
    if (!call) return;

    const base = { time: new Date().toISOString(), tool: String(input.tool), command: summarizeCommand(call.command) };
    try {
      const res = deps.checkCommand({ command: call.command, cwd: call.cwd });
      if (res.kind === 'deny') {
        output.cancel = true;
        deps.audit({ ...base, kind: 'deny', ruleId: res.ruleId, reason: res.reason });
        deps.logger?.info(`cc-safety-net BLOCKED (${res.ruleId}): ${res.reason}`);
      } else {
        deps.audit({ ...base, kind: 'allow', ruleId: null, reason: null });
      }
    } catch (err: any) {
      output.cancel = true;
      const reason = 'cc-safety-net check failed (fail-closed): ' + (err?.message || String(err));
      deps.audit({ ...base, kind: 'deny', ruleId: 'fail-closed-error', reason });
      deps.logger?.error(reason);
    }
  };
}
