import { afterEach, describe, expect, test } from 'bun:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { readRecentAudit, writeAudit } from '../src/audit';
import { createToolGuard } from '../src/guard';
import { extractBashCall } from '../src/tool-matcher';

const tmpDirs: string[] = [];
function tempDir(): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'alma-csn-test-'));
  tmpDirs.push(d);
  return d;
}
afterEach(() => {
  for (const d of tmpDirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

describe('tool-matcher', () => {
  test('extracts Bash command and default cwd', () => {
    const call = extractBashCall({ tool: 'Bash', args: { command: 'git status' } });
    expect(call).not.toBeNull();
    expect(call!.command).toBe('git status');
    expect(call!.cwd).toBe(process.cwd());
  });

  test('passes through non-Bash tools and empty commands (including run_script)', () => {
    expect(extractBashCall({ tool: 'run_script', args: { code: 'sh("git reset --hard")' } })).toBeNull();
    expect(extractBashCall({ tool: 'Read', args: { file_path: '.env' } })).toBeNull();
    expect(extractBashCall({ tool: 'Bash', args: { command: '   ' } })).toBeNull();
  });
});

describe('guard', () => {
  test('allows safe commands and audits allow', async () => {
    const records: any[] = [];
    const guard = createToolGuard({
      checkCommand: () => ({ kind: 'allow' }),
      audit: (r) => records.push(r),
    });
    const output: any = {};
    await guard({ tool: 'Bash', args: { command: 'echo hello' } }, output);
    expect(output.cancel).toBeUndefined();
    expect(records).toHaveLength(1);
    expect(records[0].kind).toBe('allow');
  });

  test('blocks deny results and audits ruleId/reason', async () => {
    const records: any[] = [];
    const guard = createToolGuard({
      checkCommand: () => ({ kind: 'deny', ruleId: 'git.reset-hard', reason: 'dangerous' }),
      audit: (r) => records.push(r),
    });
    const output: any = {};
    await guard({ tool: 'Bash', args: { command: 'git reset --hard' } }, output);
    expect(output.cancel).toBe(true);
    expect(records[0].ruleId).toBe('git.reset-hard');
    expect(records[0].reason).toBe('dangerous');
  });

  test('fails closed when checkCommand throws', async () => {
    const records: any[] = [];
    const guard = createToolGuard({
      checkCommand: () => { throw new Error('boom'); },
      audit: (r) => records.push(r),
    });
    const output: any = {};
    await guard({ tool: 'Bash', args: { command: 'ls' } }, output);
    expect(output.cancel).toBe(true);
    expect(records[0].kind).toBe('deny');
    expect(records[0].ruleId).toBe('fail-closed-error');
  });
});

describe('audit + vendored cc-safety-net integration', () => {
  test('writes audit.jsonl and last-decision.json, and real vendor blocks git reset --hard', async () => {
    const dir = tempDir();
    const { loadCheckCommand } = await import('../src/policy-resolver');
    const checkCommand = await loadCheckCommand(process.cwd());
    const guard = createToolGuard({
      checkCommand,
      audit: (r) => writeAudit(dir, r),
    });

    const blocked: any = {};
    await guard({ tool: 'Bash', args: { command: 'git reset --hard' } }, blocked);
    expect(blocked.cancel).toBe(true);

    const allowed: any = {};
    await guard({ tool: 'Bash', args: { command: 'echo safe-ok' } }, allowed);
    expect(allowed.cancel).toBeUndefined();

    const recent = readRecentAudit(dir);
    expect(recent).toHaveLength(2);
    expect(recent[0].kind).toBe('deny');
    expect(recent[0].ruleId).toBe('git.reset-hard');
    expect(recent[1].kind).toBe('allow');
    const last = JSON.parse(fs.readFileSync(path.join(dir, 'last-decision.json'), 'utf8'));
    expect(last.kind).toBe('allow');
  });
});
