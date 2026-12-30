import os from 'node:os';
import path from 'node:path';

export function getConfigHome(env: Record<string, string | undefined> = process.env): string {
  return env.CC_SAFETY_NET_HOME && env.CC_SAFETY_NET_HOME.trim()
    ? env.CC_SAFETY_NET_HOME
    : path.join(os.homedir(), '.cc-safety-net');
}

export function getStateDir(context: any): string {
  if (context?.storagePath) return context.storagePath;
  if (context?.globalStoragePath) return context.globalStoragePath;
  return path.join(os.homedir(), '.config', 'alma', 'cc-safety-net');
}

// Upstream flag parser (chunk x(n, env)): only "1" or "true" (case-insensitive) enable it.
export function isBlockOnHookFailure(env: Record<string, string | undefined> = process.env): boolean {
  const v = env.CC_SAFETY_NET_BLOCK_ON_HOOK_FAILURE;
  return v === '1' || (typeof v === 'string' && v.toLowerCase() === 'true');
}
