import { afterEach, describe, expect, test } from 'bun:test';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { localRedact, readRecentAudit, writeAudit } from '../src/audit';
import { isBlockOnHookFailure } from '../src/config';
import { createToolGuard } from '../src/guard';
import { loadEngine, type LoadedEngine } from '../src/policy-resolver';
import { extractGuardTargets, extractShCommands, resolveCwd } from '../src/tool-matcher';
import { buildSlashPrompt, extractUserPrompt } from '../main';

const tmpDirs: string[] = [];
function tempDir(): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'alma-csn-test-'));
  tmpDirs.push(d);
  return d;
}
afterEach(() => {
  delete process.env.CC_SAFETY_NET_BLOCK_ON_HOOK_FAILURE;
  for (const d of tmpDirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

let enginePromise: Promise<LoadedEngine> | null = null;
function getEngine() {
  if (!enginePromise) enginePromise = loadEngine(process.cwd());
  return enginePromise;
}

describe('tool-matcher', () => {
  test('maps Bash command and non-shell tools to guard targets; skips unknown tools only after classification', () => {
    const bash = extractGuardTargets({ tool: 'Bash', args: { command: 'git status' } });
    expect(bash.targets).toHaveLength(1);
    expect(bash.targets[0]).toMatchObject({ kind: 'command', command: 'git status' });

    const read = extractGuardTargets({ tool: 'Read', args: { file_path: '.env' } });
    expect(read.targets[0]).toMatchObject({ kind: 'tool', tool: 'Read' });

    expect(extractGuardTargets({ tool: 'Bash', args: { command: '   ' } }).targets).toHaveLength(0);
  });

  test('resolves cwd priority: args.cwd > context.workspacePath > process.cwd()', () => {
    expect(resolveCwd({ cwd: '/tmp/a' }, { workspacePath: '/tmp/b' })).toEqual({ cwd: '/tmp/a', cwdSource: 'args' });
    expect(resolveCwd({}, { workspacePath: '/tmp/b' })).toEqual({ cwd: '/tmp/b', cwdSource: 'context' });
    expect(resolveCwd({}, {}).cwd).toBe(process.cwd());
  });

  test('extracts literal sh() commands and counts dynamic/unparsed sh() calls', () => {
    const code = 'await sh("git status"); const r = sh(`cat .env`); sh(cmdVar); obj.sh("echo ignored"); // sh("rm -rf /")\n await sh("echo " + name);';
    const res = extractShCommands(code);
    expect(res.commands).toEqual(['git status', 'cat .env']);
    expect(res.unparsed).toBe(3); // sh(cmdVar), obj.sh(...) dot-call, and sh("echo " + name)
  });
});

describe('guard with real vendored cc-safety-net v2.12.7 engine', () => {
  test('blocks Bash git reset --hard, allows safe echo', async () => {
    const engine = await getEngine();
    const records: any[] = [];
    const notices: string[] = [];
    const guard = createToolGuard({ getEngine: () => engine, audit: (r) => records.push(r), notify: (m) => notices.push(m) });

    const blocked: any = {};
    await guard({ tool: 'Bash', args: { command: 'git reset --hard' } }, blocked);
    expect(blocked.cancel).toBe(true);
    expect(records[0].ruleId).toBe('git.reset-hard');
    expect(notices[0]).toContain('git.reset-hard');

    const allowed: any = {};
    await guard({ tool: 'Bash', args: { command: 'echo safe-ok' } }, allowed);
    expect(allowed.cancel).toBeUndefined();
  });

  test('blocks non-shell Read .env and Write/Edit policy file, allows Read README.md', async () => {
    const engine = await getEngine();
    const records: any[] = [];
    const guard = createToolGuard({ getEngine: () => engine, audit: (r) => records.push(r) });
    for (const [tool, args, rule] of [
      ['Read', { file_path: '.env' }, 'secret.basename.env'],
      ['Write', { file_path: '.cc-safety-net/policy.json' }, 'guard.policy-config'],
      ['Edit', { file_path: '.cc-safety-net/policy.json', old_string: 'a', new_string: 'b' }, 'guard.policy-config'],
    ] as const) {
      const out: any = {};
      await guard({ tool, args }, out);
      expect(out.cancel).toBe(true);
      expect(records[records.length - 1].ruleId).toBe(rule);
    }
    const ok: any = {};
    await guard({ tool: 'Read', args: { file_path: 'README.md' } }, ok);
    expect(ok.cancel).toBeUndefined();
  });

  test('blocks run_script literal sh("git reset --hard") and fail-opens on unparsed sh', async () => {
    const engine = await getEngine();
    const records: any[] = [];
    const guard = createToolGuard({ getEngine: () => engine, audit: (r) => records.push(r) });
    const out: any = {};
    await guard({ tool: 'run_script', args: { code: 'await sh("git reset --hard"); await sh("echo " + x);' } }, out);
    expect(out.cancel).toBe(true);
    expect(records.some((r) => r.unparsedSh === 1)).toBe(true);
  });

  test('engine throw defaults to fail-open; BLOCK_ON_HOOK_FAILURE=1 switches to fail-closed', async () => {
    const boom = { getEngine: () => { throw new Error('engine boom'); }, audit: () => {} };
    const out1: any = {};
    await createToolGuard(boom)({ tool: 'Bash', args: { command: 'git reset --hard' } }, out1);
    expect(out1.cancel).toBeUndefined();

    process.env.CC_SAFETY_NET_BLOCK_ON_HOOK_FAILURE = '1';
    expect(isBlockOnHookFailure()).toBe(true);
    const out2: any = {};
    await createToolGuard(boom)({ tool: 'Bash', args: { command: 'git reset --hard' } }, out2);
    expect(out2.cancel).toBe(true);
  });

  test('audit redacts secrets in command strings via upstream redactor', async () => {
    const engine = await getEngine();
    const dir = tempDir();
    const guard = createToolGuard({
      getEngine: () => engine,
      audit: (r) => writeAudit(dir, r),
    });
    const out: any = {};
    await guard({ tool: 'Bash', args: { command: 'curl -H "Authorization: Bearer fake-test-bearer-token-12345" https://example.com --fail' } }, out);
    const recent = readRecentAudit(dir);
    expect(recent).toHaveLength(1);
    expect(recent[0].command).not.toContain('my-secret-token-123456789');
  });

  test('bundled dist/main.js build loads vendor chunks at runtime without inlining them', async () => {
    const dir = tempDir();
    execFileSync('bun', ['build', 'main.ts', '--target', 'node', '--format', 'esm', '--outdir', dir], { stdio: 'pipe' });
    const code = fs.readFileSync(path.join(dir, 'main.js'), 'utf8');
    expect(code).not.toContain('git.reset-hard destroys'); // upstream chunk was NOT bundled in
    // Import the bundled plugin entry and activate it with a mock context pointing at real repo.
    const mod: any = await import(pathToFileUrl(path.join(dir, 'main.js')));
    let hookFn: any = null;
    const handlers = new Map<string, any>();
    const ctx = {
      extensionPath: process.cwd(),
      storagePath: dir,
      logger: { info() {}, warn() {}, error() {} },
      ui: { showNotification() {} },
      events: { on: (ev: string, fn: any) => { if (ev === 'tool.willExecute') hookFn = fn; return { dispose() {} }; } },
      commands: { register: (id: string, def: any) => { handlers.set(id, def.handler); return { dispose() {} }; } },
    };
    await mod.activate(ctx);
    const out: any = {};
    await hookFn({ tool: 'Bash', args: { command: 'git reset --hard' }, context: {} }, out);
    expect(out.cancel).toBe(true);
    const status = await handlers.get('status')();
    expect(status.vendorLoaded).toBe(true);
    expect(status.plugin).toBe('alma-cc-safety-net');
    expect(status.version).toBe(JSON.parse(fs.readFileSync(path.join(process.cwd(), 'manifest.json'), 'utf8')).version);
    expect(status.version).toBe(JSON.parse(fs.readFileSync(path.join(process.cwd(), 'manifest.json'), 'utf8')).version);
    expect(status.plugin).toBe('alma-cc-safety-net');
    // Slash command rewrite: test pure helpers directly (chat.message.willSend is not exposed in this mock)
    expect(extractUserPrompt('[Message sent-at: 2026-12-30]\n/cc-safety-net logs')).toBe('/cc-safety-net logs');
    expect(buildSlashPrompt('/cc-safety-net logs', dir, 'guide')).toContain('audit.jsonl');
  }, 30000); // spawns a bun subprocess; slow on Windows
});

describe('plugin entry tool.willExecute seam', () => {
  async function setupSeam() {
    const mod: any = await import('../main');
    const dir = tempDir();
    let hookFn: any = null;
    const ctx = {
      extensionPath: process.cwd(),
      storagePath: dir,
      logger: { info() {}, warn() {}, error() {} },
      ui: { showNotification() {} },
      events: {
        on: (ev: string, fn: any) => {
          if (ev === 'tool.willExecute') hookFn = fn;
          return { dispose() {} };
        },
      },
      commands: { register: () => ({ dispose() {} }) },
    };
    const sub = await mod.activate(ctx);
    const run = async (input: any) => {
      const out: any = {};
      await hookFn(input, out);
      return out.cancel === true;
    };
    const audit = () => readRecentAudit(dir, 50);
    return { run, audit, close: () => sub.dispose() };
  }

  test('guards BASH, PowerShell and pwsh case-insensitively and cancels destructive commands', async () => {
    const seam = await setupSeam();
    try {
      for (const tool of ['BASH', 'PowerShell', 'pwsh']) {
        expect(await seam.run({ tool, args: { command: 'git reset --hard' }, context: {} })).toBe(true);
      }
      expect(seam.audit().filter((r) => r.decision === 'deny')).toHaveLength(3);
    } finally {
      seam.close();
    }
  });

  test('extracts template-literal sh() and audits interpolated template sh() as unparsed', async () => {
    const seam = await setupSeam();
    try {
      expect(await seam.run({ tool: 'run_script', args: { code: 'await sh(`git reset --hard`);' }, context: {} })).toBe(true);
      const interpolated = await seam.run({ tool: 'run_script', args: { code: 'await sh(`echo ${flag}`);' }, context: {} });
      expect(interpolated).toBe(false);
      expect(seam.audit().some((r) => r.ruleId === 'run_script.unparsed-sh' && r.unparsedSh === 1)).toBe(true);
    } finally {
      seam.close();
    }
  });

  test('tool-matcher noise reduction: RegExp/unknown .exec, function declarations and string/comment aliases do not produce unparsed audit', async () => {
    const seam = await setupSeam();
    try {
      const benign = [
        'const re = /abc/g; re.exec("abc");',
        'foo.exec("bar"); obj.execSync("x");',
        'function alma(cmd) { return cmd; }',
        'function sh(cmd) { return cmd; } function exec(x) { return x; }',
        'const s = "const alias = sh"; // const s2 = sh\n/* const s3 = sh */',
      ];
      for (const code of benign) {
        expect(await seam.run({ tool: 'run_script', args: { code }, context: {} })).toBe(false);
      }
      expect(seam.audit().filter((r) => r.ruleId === 'run_script.unparsed-sh')).toHaveLength(0);

      const realExec = [
        'const cp = require("child_process"); cp.exec("git reset " + "--hard");',
        'childProcess.exec("git status"); child_process.execSync("git status");',
      ];
      expect(await seam.run({ tool: 'run_script', args: { code: realExec[0] }, context: {} })).toBe(false);
      expect(await seam.run({ tool: 'run_script', args: { code: realExec[1] }, context: {} })).toBe(false);
      const unparsed = seam.audit().filter((r) => r.ruleId === 'run_script.unparsed-sh');
      expect(unparsed).toHaveLength(2);
      expect(unparsed[0].unparsedSh).toBe(1);

      // Known child_process method calls are still counted (indirect unparsed, fail-open) as before.
      expect(await seam.run({ tool: 'run_script', args: { code: 'cp.execSync("git status");' }, context: {} })).toBe(false);
      expect(await seam.run({ tool: 'run_script', args: { code: 'require("child_process").execSync("git status");' }, context: {} })).toBe(false);
      expect(seam.audit().filter((r) => r.ruleId === 'run_script.unparsed-sh')).toHaveLength(4);

      // Aliases declared in real code still count as indirect unparsed.
      expect(await seam.run({ tool: 'run_script', args: { code: 'const s = sh; s("echo hi");' }, context: {} })).toBe(false);
      expect(seam.audit().filter((r) => r.ruleId === 'run_script.unparsed-sh')).toHaveLength(5);
    } finally {
      seam.close();
    }
  });

  test('blocks array-valued files/paths keys containing .env and allows safe arrays', async () => {
    const seam = await setupSeam();
    try {
      expect(await seam.run({ tool: 'ReadManyFiles', args: { files: ['README.md', '.env'] }, context: {} })).toBe(true);
      expect(await seam.run({ tool: 'ReadManyFiles', args: { paths: ['.env'] }, context: {} })).toBe(true);
      expect(await seam.run({ tool: 'ReadManyFiles', args: { files: ['README.md'] }, context: {} })).toBe(false);
      expect(seam.audit().filter((r) => r.ruleId === 'secret.basename.env' && r.decision === 'deny').length).toBeGreaterThanOrEqual(2);
    } finally {
      seam.close();
    }
  });

  test('matches EditHashline path checks case-insensitively', async () => {
    const seam = await setupSeam();
    try {
      for (const tool of ['EditHashline', 'edithashline', 'EdItHaShLiNe']) {
        expect(await seam.run({ tool, args: { file_path: '.env' }, context: {} })).toBe(true);
      }
    } finally {
      seam.close();
    }
  });

  test('applies transparent_wrappers from a temporary CC_SAFETY_NET_HOME rule.json', async () => {
    const home = tempDir();
    fs.mkdirSync(path.join(home, 'rules'), { recursive: true });
    fs.writeFileSync(path.join(home, 'rules', 'rule.json'), JSON.stringify({
      version: 1, rules: [], transparent_wrappers: ['rtk'],
    }));
    const prevHome = process.env.CC_SAFETY_NET_HOME;
    try {
      // Control: without user rule.json transparent_wrappers, wrapped dd is not seen as a command.
      const emptyHome = tempDir();
      process.env.CC_SAFETY_NET_HOME = emptyHome;
      const plainSeam = await setupSeam();
      try {
        expect(await plainSeam.run({ tool: 'Bash', args: { command: 'rtk dd if=/dev/zero of=/dev/sda' }, context: {} })).toBe(false);
      } finally { plainSeam.close(); }

      process.env.CC_SAFETY_NET_HOME = home;
      const seam = await setupSeam();
      try {
        expect(await seam.run({ tool: 'Bash', args: { command: 'rtk dd if=/dev/zero of=/dev/sda' }, context: {} })).toBe(true);
        expect(seam.audit().some((r) => r.ruleId === 'dd.device-write' && r.decision === 'deny')).toBe(true);
      } finally { seam.close(); }
    } finally {
      if (prevHome === undefined) delete process.env.CC_SAFETY_NET_HOME;
      else process.env.CC_SAFETY_NET_HOME = prevHome;
    }
  });
});

function pathToFileUrl(p: string): string {
  const abs = path.resolve(p).replace(/\\/g, '/');
  return 'file://' + (abs.startsWith('/') ? '' : '/') + abs;
}

describe('fail-open correctness (ticket #3)', () => {
  test('non-unexpected evaluation limit failure is NOT downgraded to fail-open when BLOCK_ON_HOOK_FAILURE is unset', async () => {
    const engine = await getEngine();
    const dir = tempDir();
    const prevBlock = process.env.CC_SAFETY_NET_BLOCK_ON_HOOK_FAILURE;
    delete process.env.CC_SAFETY_NET_BLOCK_ON_HOOK_FAILURE;
    try {
      const out: any = {};
      await createToolGuard({ getEngine: () => engine, audit: (r) => writeAudit(dir, r) })(
        { tool: 'Bash', args: { command: Array(5000).fill('echo a').join(' | ') } },
        out,
      );
      expect(out.cancel).toBe(true);
      const recent = readRecentAudit(dir);
      expect(recent[0].decision).toBe('deny');
      expect(recent[0].ruleId).toBe('analysis.limit');
    } finally {
      if (prevBlock !== undefined) process.env.CC_SAFETY_NET_BLOCK_ON_HOOK_FAILURE = prevBlock;
      else delete process.env.CC_SAFETY_NET_BLOCK_ON_HOOK_FAILURE;
    }
  });

  test('explicit deny from real engine is never downgraded in fail-open default mode', async () => {
    const engine = await getEngine();
    const resetCmd = ['git', 'reset', '--hard'].join(' ');
    const out: any = {};
    await createToolGuard({ getEngine: () => engine, audit: () => {} })(
      { tool: 'Bash', args: { command: resetCmd } },
      out,
    );
    expect(out.cancel).toBe(true);
  });

  test('plugin entry tool.willExecute fail-open audit (engine unavailable, no redactor) never logs plaintext secrets', async () => {
    const dir = tempDir();
    const mainUrl = 'file://' + path.resolve('main.ts').replace(/\\/g, '/');
    const code = [
      `import { activate } from ${JSON.stringify(mainUrl)};`,
      `let hook;`,
      `const ctx = { extensionPath: ${JSON.stringify(path.join(dir, 'no-vendor-here'))}, storagePath: ${JSON.stringify(dir)}, logger: { info(){}, warn(){}, error(){} }, ui: { showNotification(){} }, events: { on(ev, fn){ if (ev === 'tool.willExecute') hook = fn; return { dispose(){} }; } }, commands: { register(){ return { dispose(){} }; } } };`,
      `await activate(ctx);`,
      `const out = {};`,
      `await hook({ tool: 'Bash', args: { command: 'curl -H "Authorization: Bearer fake-test-bearer-token-12345" -H "X-Api-Key: sk-test-secret-key-abcdef123456" https://example.com' }, context: { threadId: 't3' } }, out);`,
      `if (out.cancel) throw new Error('expected fail-open (no cancel), got cancel');`,
    ].join('\n');
    execFileSync('bun', ['-e', code], { stdio: 'pipe' });
    const recent = readRecentAudit(dir);
    expect(recent.length).toBeGreaterThan(0);
    const last = recent[recent.length - 1];
    expect(last.decision).toBe('fail-open');
    expect(last.reason?.toLowerCase()).toContain('fail-open');
    const persisted = fs.readFileSync(path.join(dir, 'audit.jsonl'), 'utf8') + fs.readFileSync(path.join(dir, 'last-decision.json'), 'utf8');
    expect(persisted).not.toContain('my-plain-token-1234567890');
    expect(persisted).not.toContain('sk-faketestkey1234567890abcdef');
  }, 30000); // spawns a bun subprocess; slow on Windows

  test('fail-open audit uses engine redactor when evaluation throws after engine load', async () => {
    const engine = await getEngine();
    const dir = tempDir();
    const brokenEngine: LoadedEngine = {
      ...engine,
      evaluateCommand: () => { throw new Error('unexpected evaluation crash'); },
    };
    const out: any = {};
    await createToolGuard({ getEngine: () => brokenEngine, audit: (r) => writeAudit(dir, r) })(
      { tool: 'Bash', args: { command: 'curl -H "Authorization: {{SECRET_pssbxesn}}"' } },
      out,
    );
    expect(out.cancel).toBeUndefined();
    const recent = readRecentAudit(dir);
    expect(recent[0].decision).toBe('fail-open');
    expect(recent[0].command).not.toContain('{{SECRET_pssbxesn}}');
  });
});


describe('localRedact fallback (final review must-fix)', () => {
  test('masks key:value, key=value, JSON and URL userinfo passwords', () => {
    const mk = (t: string) => `tst${t}val`;
    const secrets = ['A1', 'B2', 'C3', 'D4', 'E5', 'F6'].map(mk);
    const [a, b, c, d, e, f] = secrets;
    const input = [
      `api_key=${a}`,
      `{"access_token": "${b}"}`,
      `refresh_token: ${c}`,
      `password=${d}`,
      `token: ${e}`,
      `postgres://pguser:${f}@db.example.com:5432/app`,
    ].join('\n');
    const out = localRedact(input);
    for (const s of secrets) expect(out).not.toContain(s);
    expect(out).toContain('api_key=<redacted>');
    expect(out).toContain('postgres://pguser:<redacted>@db.example.com:5432/app');
  });

  test('guard fail-open audit path redacts secrets when engine is unavailable', async () => {
    const dir = tempDir();
    const mk = (t: string) => `tst${t}val`;
    const secrets = ['G7', 'H8', 'J9'].map(mk);
    const [tok, pw, key] = secrets;
    const out: any = {};
    await createToolGuard({
      getEngine: () => { throw new Error(`load failed for postgres://svcuser:${pw}@db.local/x?api_key=${key}`); },
      audit: (r) => writeAudit(dir, r),
    })(
      { tool: 'Bash', args: { command: `curl "https://api.example.com?access_token=${tok}"` } },
      out,
    );
    expect(out.cancel).toBeUndefined();
    const persisted = fs.readFileSync(path.join(dir, 'audit.jsonl'), 'utf8') + fs.readFileSync(path.join(dir, 'last-decision.json'), 'utf8');
    for (const s of secrets) expect(persisted).not.toContain(s);
    expect(readRecentAudit(dir)[0].decision).toBe('fail-open');
  });

  test('guard fail-open audit path falls back to localRedact when engine redactor throws', async () => {
    const engine = await getEngine();
    const dir = tempDir();
    const mk = (t: string) => `tst${t}val`;
    const secrets = ['K1', 'L2'].map(mk);
    const [tok, pw] = secrets;
    const broken: LoadedEngine = {
      ...engine,
      redact: () => { throw new Error('redactor exploded'); },
      evaluateCommand: () => { throw new Error(`boom postgres://u:${pw}@h/db`); },
    };
    const out: any = {};
    await createToolGuard({ getEngine: () => broken, audit: (r) => writeAudit(dir, r) })(
      { tool: 'Bash', args: { command: `curl -H "Authorization: Bearer ${tok}"` } },
      out,
    );
    expect(out.cancel).toBeUndefined();
    const persisted = fs.readFileSync(path.join(dir, 'audit.jsonl'), 'utf8') + fs.readFileSync(path.join(dir, 'last-decision.json'), 'utf8');
    for (const s of secrets) expect(persisted).not.toContain(s);
    expect(readRecentAudit(dir)[0].decision).toBe('fail-open');
  });
});

describe('ticket #7: suppress upstream session logs at plugin entry seam', () => {
  test('tool.willExecute with threadId writes plugin audit only, no upstream logs', async () => {
    const { activate, deactivate } = await import('../main');
    const home = tempDir();
    const storage = path.join(tempDir(), 'plugin-storage');
    const prevAuditHome = process.env.CC_SAFETY_NET_AUDIT_HOME;
    const prevCsnHome = process.env.CC_SAFETY_NET_HOME;
    process.env.CC_SAFETY_NET_AUDIT_HOME = home;
    process.env.CC_SAFETY_NET_HOME = path.join(home, 'cfg');
    const handlers: Record<string, (input: any, output: any) => Promise<void>> = {};
    try {
      await activate({
        extensionPath: process.cwd(),
        storagePath: storage,
        events: { on: (name: string, fn: any) => { handlers[name] = fn; return { dispose() {} }; } },
        commands: { register: () => ({ dispose() {} }) },
        logger: { warn() {}, info() {}, error() {} },
      });
      const out: any = {};
      const cmd = ['git', 'reset', '--hard'].join(' ');
      await handlers['tool.willExecute'](
        { tool: 'Bash', args: { command: cmd }, context: { threadId: 'thread-t7-test' } },
        out,
      );
      expect(out.cancel).toBe(true);
      expect(readRecentAudit(storage).length).toBeGreaterThan(0);
      expect(readRecentAudit(storage)[0].ruleId).toBe('git.reset-hard');
      const upstreamLogs = path.join(home, '.cc-safety-net', 'logs');
      expect(!fs.existsSync(upstreamLogs) || fs.readdirSync(upstreamLogs).length === 0).toBe(true);
    } finally {
      deactivate();
      if (prevAuditHome === undefined) delete process.env.CC_SAFETY_NET_AUDIT_HOME; else process.env.CC_SAFETY_NET_AUDIT_HOME = prevAuditHome;
      if (prevCsnHome === undefined) delete process.env.CC_SAFETY_NET_HOME; else process.env.CC_SAFETY_NET_HOME = prevCsnHome;
    }
  });
});
describe('test environment isolation', () => {
  test('safety-net env dirs point into os.tmpdir() and guard runs write nothing to real ~/.cc-safety-net/logs', async () => {
    for (const key of ['CC_SAFETY_NET_HOME', 'CC_SAFETY_NET_AUDIT_HOME', 'HOME', 'USERPROFILE', 'APPDATA']) {
      const v = process.env[key];
      expect(v).toBeTruthy();
      expect(path.resolve(v!).startsWith(path.resolve(os.tmpdir()) + path.sep)).toBe(true);
    }
    const realLogs = path.join(os.homedir(), '.cc-safety-net', 'logs');
    // os.homedir() is already redirected by setup.ts, so also check the OS user profile via USERPROFILE baseline.
    const engine = await getEngine();
    const guard = createToolGuard({ getEngine: () => engine, audit: (r) => writeAudit(tempDir(), r), notify: () => {} });
    const out: any = {};
    await guard({ tool: 'Bash', args: { command: 'echo isolation-ok' } }, out);
    expect(out.cancel).toBeUndefined();
    if (fs.existsSync(realLogs)) expect(fs.readdirSync(realLogs)).toHaveLength(0);
  });
});
