import { readRecentAudit, writeAudit } from './src/audit';
import { getConfigHome, getStateDir } from './src/config';
import { createToolGuard } from './src/guard';
import { loadCheckCommand, type CheckCommandFn } from './src/policy-resolver';

let activeDispose: (() => void) | null = null;

export async function activate(context: any) {
  const extensionPath = context.extensionPath;
  const stateDir = getStateDir(context);
  const disposables: Array<{ dispose: () => void }> = [];

  let loadedCheck: CheckCommandFn | null = null;
  try {
    loadedCheck = await loadCheckCommand(extensionPath);
  } catch (err: any) {
    // Stay active in fail-closed mode: guard fails closed on Bash until vendor loads.
    context.logger?.error('Failed to preload vendor cc-safety-net: ' + (err?.message || String(err)));
  }

  const guard = createToolGuard({
    checkCommand: (input) => {
      if (!loadedCheck) throw new Error('cc-safety-net vendor module is not loaded');
      return loadedCheck(input);
    },
    audit: (rec) => writeAudit(stateDir, rec),
    logger: context.logger,
  });

  disposables.push(context.events.on('tool.willExecute', guard));
  disposables.push(
    context.commands.register('status', {
      title: 'CC Safety Net: Status',
      handler: async () => ({
        plugin: 'alma-cc-safety-net',
        configHome: getConfigHome(),
        stateDir,
        vendorLoaded: loadedCheck !== null,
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
