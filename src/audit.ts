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

// Local fallback redaction for fail-open paths when the engine redactor is unavailable.
export function localRedact(text: string): string {
  return String(text)
    .replace(/((?:authorization|cookie|x-api-key|api-key)['"]?\s*:\s*['"]?)([^\r\n,}'"]+)/gi, '$1<redacted>')
    // URL userinfo (scheme, user, password, host): keep scheme and user, mask the password
    .replace(/(:\/\/[^/\s:@]+:)([^@\s/]+)(@)/g, '$1<redacted>$3')
    // key: value / key=value / "key": "value" for common secret-ish key names
    .replace(/(\b[A-Za-z0-9_-]*(?:api[_-]?key|access[_-]?token|refresh[_-]?token|token|secret|password)['"]?\s*[:=]\s*['"]?)([^\s,;'"&}\]]+)/gi, '$1<redacted>')
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, 'Bearer <redacted>')
    .replace(/\b([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASS|KEY|CREDENTIALS)[A-Z0-9_]*)=(\S+)/gi, '$1=<redacted>')
    .replace(/\bsk-[A-Za-z0-9_-]{12,}\b/g, '<redacted>')
    .replace(/\bgh[pousr]_[A-Za-z0-9]{16,}\b/g, '<redacted>')
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b/g, '<redacted>');
}
