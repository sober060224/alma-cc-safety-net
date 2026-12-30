export function extractBashCall(input: any): { command: string; cwd: string } | null {
  if (!input || input.tool !== 'Bash') return null;
  const args = input.args || {};
  const command = typeof args.command === 'string' ? args.command : '';
  if (!command.trim()) return null;
  const cwd = typeof args.cwd === 'string' && args.cwd.trim() ? args.cwd : process.cwd();
  return { command, cwd };
}
