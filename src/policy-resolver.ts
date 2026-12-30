import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { isBlockOnHookFailure } from './config';


export interface EvaluationOutcome {
  decision: 'allow' | 'deny' | 'fail-open';
  ruleId: string | null;
  reason: string | null;
}

export interface LoadedEngine {
  // Run upstream guard on a command (shell mode: auto/posix/powershell) or non-shell tool input.
  evaluateCommand: (toolName: string, command: string, shell: string, cwd: string, sessionId?: string | null) => EvaluationOutcome;
  evaluateTool: (toolName: string, args: Record<string, unknown>, cwd: string, sessionId?: string | null) => EvaluationOutcome;
  redact: (text: string) => string;
  guide: string | null;
}

export function resolveVendorDistDir(extensionPath: string): string {
  return path.join(extensionPath, 'vendor', 'cc-safety-net', 'dist');
}

// Use an indirect dynamic import so `bun build` never tries to inline/resolve vendor chunks
// at build time; the absolute file:// URL is resolved by the runtime loader.
const dynamicImport: (specifier: string) => Promise<any> = new Function('s', 'return import(s)') as any;

let enginePromise: Promise<LoadedEngine> | null = null;

export function loadEngine(extensionPath: string): Promise<LoadedEngine> {
  if (!enginePromise) {
    enginePromise = doLoadEngine(extensionPath).catch((err) => {
      // Allow retry on the next tool call if loading failed transiently.
      enginePromise = null;
      throw err;
    });
  }
  return enginePromise;
}

async function doLoadEngine(extensionPath: string): Promise<LoadedEngine> {
  const dist = resolveVendorDistDir(extensionPath);
  const chunks = path.join(dist, 'chunks');
  const [core, auditWrap, doc] = await Promise.all([
    dynamicImport(pathToFileURL(path.join(chunks, 'index-1ncqt359.js')).href),
    dynamicImport(pathToFileURL(path.join(chunks, 'index-pkpjs3ap.js')).href),
    dynamicImport(pathToFileURL(path.join(chunks, 'index-9rttc9th.js')).href).catch(() => null),
  ]);

  const { E, l, Lt, p, te, ue, h } = core;
  const { z, ke } = auditWrap;
  for (const [name, fn] of [['E', E], ['l', l], ['Lt', Lt], ['p', p], ['te', te], ['ue', ue], ['h', h], ['z', z], ['ke', ke]] as const) {
    if (typeof fn !== 'function') throw new Error(`vendor chunk is missing expected function: ${name}`);
  }
  if (doc !== null && typeof doc.le !== 'string') throw new Error('vendor chunk is missing expected export: le');

  function runExtraction(ex: any, sessionId: string | null | undefined): EvaluationOutcome {
    const env = l(); // captures process.env (CC_SAFETY_NET_* incl. LEVEL/STRICT/PARANOID) at call time
    const blockOnFailure = isBlockOnHookFailure(env.env ? Object.fromEntries(env.env) : process.env);
    const failOpen = !blockOnFailure;
    try {
      const evaluation = z(env, ex, {
        guard: {},
        // Always pass null session id: upstream skips session audit writes when getSessionId() is empty.
        // Plugin audit in context.storagePath is the sole audit destination.
        audit: { agent: 'alma', getSessionId: () => null, failOpen },
      });
      const block = ue(evaluation, { includeEvidence: true });
      if (!block) return { decision: 'allow', ruleId: null, reason: null };
      return {
        decision: 'deny',
        ruleId: block.ruleId ?? null,
        reason: block.reason ?? null,
      };
    } catch (err: any) {
      // GuardEvaluationError h carries partial evaluation results (e.g. policy load failure).
      if (h && err instanceof h && err.evaluation) {
        const isUnexpected = typeof ke === 'function' ? ke(err) : true;
        const block = ue(err.evaluation, { includeEvidence: ex?.route?.kind === 'command' });
        if (!block) return { decision: 'allow', ruleId: null, reason: null };
        if (failOpen && isUnexpected) {
          return {
            decision: 'fail-open',
            ruleId: block.ruleId ?? 'hook-failure',
            reason: `hook evaluation error (fail-open): ${block.reason ?? (err.cause?.message || String(err.cause || err))}`,
          };
        }
        return {
          decision: 'deny',
          ruleId: block.ruleId ?? 'hook-failure',
          reason: block.reason ?? 'hook evaluation failed (fail-closed)',
        };
      }
      const msg = te(err instanceof Error ? err.message : String(err));
      if (failOpen) {
        return { decision: 'fail-open', ruleId: 'hook-failure', reason: `hook error (fail-open): ${msg}` };
      }
      return { decision: 'deny', ruleId: 'hook-failure', reason: `hook error (fail-closed via CC_SAFETY_NET_BLOCK_ON_HOOK_FAILURE): ${msg}` };
    }
  }

  function cwdContext(cwd: string, paths: any) {
    const resolved = Lt('.', [cwd], paths) || cwd;
    return { configCwd: resolved, executionCwd: resolved };
  }

  return {
    evaluateCommand(toolName, command, shell, cwd, sessionId) {
      const env = l();
      const ctx = cwdContext(cwd, env.paths);
      const ex = p(toolName, { command }, { kind: 'command', shell }, ctx, command);
      return runExtraction(ex, sessionId);
    },
    evaluateTool(toolName, args, cwd, sessionId) {
      const env = l();
      const ctx = cwdContext(cwd, env.paths);
      const routeKind = toolName.toLowerCase() === 'edithashline' ? 'path' : E(toolName);
      const ex = p(toolName, args, { kind: routeKind }, ctx, null);
      const primary = runExtraction(ex, sessionId);
      if (primary.decision !== 'allow' || routeKind === 'path') return primary;
      // Engine route E() misses non-standard path keys (source/old_path/etc.) and tools it
      // classifies as 'unknown' (Move, Rename, Copy, EditFile, DeleteFile...). Re-check extracted
      // path values through upstream's path route so secret/policy/git rules apply uniformly.
      for (const candidate of collectPathCandidates(args)) {
        const extra = p(toolName, { file_path: candidate }, { kind: 'path' }, ctx, null);
        const outcome = runExtraction(extra, sessionId);
        if (outcome.decision !== 'allow') return outcome;
      }
      return primary;
    },
    redact: (text: string) => te(text),
    guide: typeof doc?.le === 'string' ? doc.le.slice(doc.le.indexOf('# CC Safety Net')).trimEnd() : null,
  };
}

// Path-bearing argument keys beyond the engine's built-in list, plus values nested in
// edits[] items and Move/Copy-style source/destination pairs.
const EXTRA_PATH_KEYS = new Set([
  'source', 'source_file', 'source_path', 'old_path', 'oldpath',
  'destination', 'destination_path', 'new_path', 'target', 'target_path',
  'dir', 'directory', 'dirpath', 'from', 'to', 'files', 'paths',
]);

function collectPathCandidates(args: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const [key, value] of Object.entries(args)) {
    const lk = key.toLowerCase();
    if (EXTRA_PATH_KEYS.has(lk)) {
      if (typeof value === 'string' && value.trim()) out.push(value);
      else if (Array.isArray(value)) for (const v of value) if (typeof v === 'string' && v.trim()) out.push(v);
    } else if (lk === 'edits' && Array.isArray(value)) {
      for (const item of value) {
        if (item && typeof item === 'object') out.push(...collectPathCandidates(item as Record<string, unknown>));
      }
    }
  }
  return out;
}