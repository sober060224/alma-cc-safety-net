import fs from 'node:fs';
import path from 'node:path';
import { readRecentAudit, writeAudit } from './src/audit';
import { getConfigHome, getStateDir, isBlockOnHookFailure } from './src/config';
import { createToolGuard } from './src/guard';
import { loadEngine, type LoadedEngine } from './src/policy-resolver';

let activeDispose: (() => void) | null = null;

// Strip the "[Message sent-at: ...]\n" header Alma prepends before chat.message.willSend.
export function extractUserPrompt(content: string): string {
  return String(content || '').replace(/^\s*(?:\[Message sent-at:[^\]]*\]\s*)+/i, '').trim();
}

export function buildSlashPrompt(userText: string, stateDir: string, guide: string | null): string {
  const rest = userText.replace(/^[/@$]cc-safety-net(?::cc-safety-net)?\s*/i, '').trim();
  const sub = rest.split(/\s+/)[0]?.toLowerCase() || '';
  if (sub === 'logs' || sub === 'audit') {
    return `Please read the CC Safety Net plugin audit log file "${stateDir}/audit.jsonl" (use the Read tool), and summarize the most recent 15 entries for the user: time, tool, decision (allow/deny/fail-open), ruleId, and short reason. User request: ${rest || 'show recent logs'}`;
  }
  return `Answer the user's CC Safety Net request concisely and accurately.\n\nContext for you: this Alma instance runs the community plugin alma-cc-safety-net (upstream CC Safety Net by J Liew, v2.12.7 vendored). It hooks tool.willExecute for Bash, PowerShell, non-shell file/search tools (via upstream tool classification), and literal sh("...") plus literal alma("...") (reconstructed as "alma <subcmd>") calls in run_script/run_code. Non-literal arguments, dot-prefixed .sh(...) or known child_process receivers' .exec/.execSync/.spawnSync (cp, child_process, childProcess, require("child_process")) and simple sh aliases in real code are not statically checked as commands; they fail open and increment unparsed-sh audit entries (ruleId run_script.unparsed-sh). RegExp/unknown-receiver .exec(...) calls, function declarations like function alma(...) {}, and alias-looking text inside strings/comments do not count as unparsed. Config and rules are shared with upstream via CC_SAFETY_NET_HOME (default ~/.cc-safety-net), project .cc-safety-net/policy.json, and env vars CC_SAFETY_NET_LEVEL / STRICT / PARANOID / BLOCK_ON_HOOK_FAILURE. Legacy config files are .safety-net.json (project) and ~/.cc-safety-net/config.json (user) — they must be migrated with the cc-safety-net CLI (\`npx -y cc-safety-net rule migrate\`). Plugin audit log: ${stateDir}/audit.jsonl. Commands: /cc-safety-net (this help), /cc-safety-net logs (show recent audit entries).\n\nOfficial CC Safety Net reference guide (from upstream):\n\n${guide || 'Upstream reference guide unavailable in bundle; use npx -y cc-safety-net --help to inspect CLI options.'}\n\n## User request\n\n${rest || 'Help me with CC Safety Net: briefly explain what is blocked, how rules/policies are configured, and how to inspect logs.'}`;
}

function readManifestVersion(extensionPath: string): string | null {
  try {
    const manifest = JSON.parse(fs.readFileSync(path.join(extensionPath, 'manifest.json'), 'utf8'));
    return typeof manifest.version === 'string' ? manifest.version : null;
  } catch {
    return null;
  }
}

export async function activate(context: any) {
  const extensionPath = context.extensionPath;
  const version = readManifestVersion(extensionPath);
  const stateDir = getStateDir(context);
  const disposables: Array<{ dispose: () => void }> = [];

  let preloaded: LoadedEngine | null = null;
  try {
    preloaded = await loadEngine(extensionPath);
  } catch (err: any) {
    // Default fail-open unless CC_SAFETY_NET_BLOCK_ON_HOOK_FAILURE is set (aligned with upstream).
    context.logger?.warn?.('Preload of vendor cc-safety-net failed (guard will retry per call): ' + (err?.message || String(err)));
  }

  const notify = (msg: string, type: 'warning' | 'error' | 'info') => {
    try { context.ui?.showNotification?.(msg.slice(0, 500), { type: type === 'warning' ? 'warning' : 'error' }); } catch { /* ignore */ }
  };

  const guard = createToolGuard({
    getEngine: () => {
      if (!preloaded) throw new Error('cc-safety-net vendor engine not loaded');
      return preloaded;
    },
    audit: (rec) => writeAudit(stateDir, rec),
    notify,
    logger: context.logger,
  });

  disposables.push(context.events.on('tool.willExecute', async (input: any, output: any) => {
    if (!preloaded) {
      try { preloaded = await loadEngine(extensionPath); } catch { /* guard applies fail-open/closed policy */ }
    }
    return guard(input, output);
  }));

  // /cc-safety-net support: rewrite user prompt into model instructions (like upstream pi command).
  disposables.push(context.events.on('chat.message.willSend', async (input: any, output: any) => {
    try {
      const prompt = extractUserPrompt(input?.content || '');
      if (!/^[/@$]cc-safety-net(?:\b|:)/i.test(prompt)) return;
      if (output && typeof output === 'object') {
        if (!preloaded) { try { preloaded = await loadEngine(extensionPath); } catch { /* ignore */ } }
        output.content = buildSlashPrompt(prompt, stateDir, preloaded?.guide ?? null);
      }
    } catch (err: any) {
      context.logger?.warn?.('/cc-safety-net rewrite failed: ' + (err?.message || String(err)));
    }
  }));

  disposables.push(
    context.commands.register('status', {
      title: 'CC Safety Net: Status',
      description: 'Show CC Safety Net config root, fail mode, and recent guard decisions',
      handler: async () => ({
        plugin: 'alma-cc-safety-net',
        version,
        configHome: getConfigHome(),
        stateDir,
        auditFile: `${stateDir}/audit.jsonl`,
        vendorLoaded: preloaded !== null,
        blockOnHookFailure: isBlockOnHookFailure(process.env),
        envFlags: Object.fromEntries(Object.entries(process.env).filter(([k]) => k.startsWith('CC_SAFETY_NET_'))),
        recent: readRecentAudit(stateDir, 10),
      }),
    }),
  );

  let disposed = false;
  const cleanup = () => {
    if (disposed) return;
    disposed = true;
    for (const d of disposables.splice(0)) {
      try { d.dispose(); } catch { /* ignore */ }
    }
  };
  activeDispose = cleanup;
  return { dispose: cleanup };
}

export function deactivate() {
  if (activeDispose) {
    activeDispose();
    activeDispose = null;
  }
}
