import path from 'node:path';
import { pathToFileURL } from 'node:url';

export type CheckCommandFn = (input: { command: string; cwd: string }) => { kind: 'allow' } | { kind: 'deny'; reason: string; ruleId: string };

export function resolveVendorApiPath(extensionPath: string): string {
  return path.join(extensionPath, 'vendor', 'cc-safety-net', 'dist', 'api.js');
}

let cached: Promise<CheckCommandFn> | null = null;

export function loadCheckCommand(extensionPath: string): Promise<CheckCommandFn> {
  if (!cached) {
    const url = pathToFileURL(resolveVendorApiPath(extensionPath)).href;
    cached = import(url).then((mod) => {
      if (typeof mod.checkCommand !== 'function') {
        throw new Error('vendor cc-safety-net api.js does not export checkCommand');
      }
      return mod.checkCommand as CheckCommandFn;
    });
  }
  return cached;
}
