# alma-cc-safety-net

Community Alma port of [**cc-safety-net**](https://github.com/kenryu42/cc-safety-net) (upstream by **J Liew**, MIT license).

It hooks Alma's `tool.willExecute` event and runs the upstream `cc-safety-net` `checkCommand({ command, cwd })` engine on **Bash** tool calls. Dangerous commands (like `git reset --hard`, `rm -rf /`) and secret-file reads (like `cat .env`) are cancelled **fail-closed**: if upstream denies, or if analysis throws an exception, the tool call is cancelled (`output.cancel = true`).

> This is an independent community port, not an official release of `cc-safety-net`.

## Install (Alma)

Alma has no `alma plugin install` CLI. Use either:

- **Desktop UI:** Settings → Plugins → Install, paste `https://github.com/sober060224/alma-cc-safety-net` and confirm.
- **REST API:** `POST http://localhost:23001/api/plugins` with JSON `{"url":"https://github.com/sober060224/alma-cc-safety-net"}`.

How installation works:
- Alma downloads the `main` branch zip from GitHub and unpacks it into `~/.config/alma/plugins/alma-cc-safety-net`.
- `manifest.json` is at the repository root and `main` is the default branch.
- Upstream `cc-safety-net` (v2.12.7) is **vendored** under `vendor/cc-safety-net/` (`dist/api.js`, `dist/chunks/`, `LICENSE`, `package.json`). Alma does **not** run `npm install` — do not delete `vendor/`.

### Avoid double-blocking

If you previously installed the combined local plugin `alma-ponytail-safety` (or another plugin hooking `Bash` with `cc-safety-net`), disable it before using this one — otherwise Bash commands get checked twice.

## Configuration

- Policy root directory is resolved by upstream `cc-safety-net` from `CC_SAFETY_NET_HOME` (if set in the environment Alma was launched with), otherwise `~/.cc-safety-net`.
  - Policy / custom rules live under that root (`policy.json`, `rules/<name>/rulebook.json`, `rule.json`, plus project-level `.cc-safety-net/` files in the command `cwd`).
  - Legacy `safety-net.json` is **not** read by the upstream library `checkCommand` code path.
- **Working directory (`cwd`)** of a command: uses `args.cwd` from the Bash tool call if present, otherwise the Alma server process `process.cwd()`.
- **State & audit directory**:
  - Uses Alma's per-plugin `context.storagePath` (under Alma's `userData/plugin-storage/alma-cc-safety-net`); falls back to `context.globalStoragePath` or `~/.config/alma/cc-safety-net`.
  - Every checked Bash command appends one JSON line to `audit.jsonl` and updates `last-decision.json` with `{ time, tool, command (truncated to 200 chars), kind, ruleId, reason }`.

### Status command

Registered command id: `alma-cc-safety-net.status` (listed as "CC Safety Net: Status"). It returns `configHome`, `stateDir`, `vendorLoaded`, and the 10 most recent audit records.

Via REST:
```bash
curl -X POST http://localhost:23001/api/plugins/execute-command \
  -H "Content-Type: application/json" \
  -d '{"commandId":"alma-cc-safety-net.status"}'
```

## Known limitations (v0.1.0)

- **Bash tool only:** `run_script` is intentionally **not** intercepted. Its `args.code` is a whole JavaScript program (which may call `sh(...)` internally), so embedded shell commands cannot be reliably extracted and checked with a single `command` string. `Read` / other file tools are also not covered by v1.
- **Block reason not fed back to the model:** Alma's `output.cancel = true` only surfaces `Tool execution cancelled by plugin hook: Bash` to the model. Full `ruleId` / `reason` are recorded in `audit.jsonl` / `last-decision.json` and plugin logs; the model may otherwise retry with a rephrased command.
- **Permissions schema vs runtime:** Alma's manifest lists `filesystem:read` / `filesystem:write` for writing local audit files; vendor loading and tool hooks run inside Alma's plugin runtime.

## Development

```bash
bun build main.ts --target node --format esm --outdir dist
bun test
```

CI (`.github/workflows/ci.yml`) runs the same build and tests on GitHub Actions.

## License & attribution

MIT — see [LICENSE](LICENSE) and `vendor/cc-safety-net/LICENSE`.

- Upstream `cc-safety-net` v2.12.7: Copyright (c) 2026 **J Liew**, https://github.com/kenryu42/cc-safety-net
- Alma community port: `sober060224`
