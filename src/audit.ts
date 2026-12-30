import fs from 'node:fs';
import path from 'node:path';

export interface AuditRecord {
  time: string;
  tool: string;
  command: string;
  decision: 'allow' | 'deny' | 'fail-open';
  ruleId: string | null;
  reason: string | null;
  cwd?: string;
  cwdSource?: string;
  unparsedSh?: number;
}

export function summarizeCommand(command: string, max = 500): string {
  return command.length > max ? command.slice(0, max) + '...' : command;
}

export function writeAudit(stateDir: string, record: AuditRecord): void {
  try {
    fs.mkdirSync(stateDir, { recursive: true });
    fs.appendFileSync(path.join(stateDir, 'audit.jsonl'), JSON.stringify(record) + '\n', 'utf8');
    fs.writeFileSync(path.join(stateDir, 'last-decision.json'), JSON.stringify(record, null, 2), 'utf8');
  } catch {
    // audit logging is best-effort; blocking decision is already applied
  }
}

export function readRecentAudit(stateDir: string, limit = 10): AuditRecord[] {
  try {
    const text = fs.readFileSync(path.join(stateDir, 'audit.jsonl'), 'utf8');
    return text
      .split(/\r?\n/)
      .filter(Boolean)
      .slice(-limit)
      .map((line) => {
        try { return JSON.parse(line) as AuditRecord; } catch { return null; }
      })
      .filter((r): r is AuditRecord => r !== null);
  } catch {
    return [];
  }
}
