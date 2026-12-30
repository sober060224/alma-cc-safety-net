# alma-cc-safety-net

> Block destructive commands and secret-file access in Alma, with the exact upstream CC Safety Net v2.12.7 engine.

[中文说明 / Chinese README](README.zh-CN.md)

![CI](https://github.com/sober060224/alma-cc-safety-net/actions/workflows/ci.yml/badge.svg)
![Release](https://img.shields.io/github/v/release/sober060224/alma-cc-safety-net)
![License](https://img.shields.io/github/license/sober060224/alma-cc-safety-net)
![Alma](https://img.shields.io/badge/Alma-plugin-8b5cf6)

> **NOTE — Community port:** This is an independent, unofficial Alma port of [**cc-safety-net**](https://github.com/kenryu42/cc-safety-net) by **J Liew** (MIT). The upstream v2.12.7 engine is vendored unmodified under `vendor/cc-safety-net/`; this plugin adds the Alma `tool.willExecute` adapter.

## Features

- **Shell command guard:** checks `Bash` (`shell: "auto"`), `PowerShell` and `pwsh` (`shell: "powershell"`) commands via the upstream command analyzer (`git reset --hard`, recursive forced deletes, destructive pipelines, etc.). Tool names are matched case-insensitively, so `BASH` or `PWSH` are guarded too.
- **Non-shell tool guard:** routes `Read`/`Write`/`Edit`/`MultiEdit`/`NotebookEdit`/`EditHashline`/`Glob`/`Grep`/`LS` and other tools through upstream's tool classification (`E(toolName)`: `patch` / `grep` / `glob` / `path` / `unknown`), protecting policy files (`.cc-safety-net/policy.json`), git metadata, and secret paths (`.env`, private keys, cloud credentials).
- **`run_script` `sh()` guard:** extracts literal `sh("...")` / `sh('...')` / ``sh(`...`)`` (template literal without `${}`) string arguments from `run_script`'s `args.code` and checks each command string. Template literals with `${}` interpolation and other dynamic forms are counted as unparsed.
- **Shared configuration with pi / upstream:** reads `CC_SAFETY_NET_HOME` (default `~/.cc-safety-net`), project-level `.cc-safety-net/policy.json`, custom rulebooks, and `CC_SAFETY_NET_LEVEL` / `CC_SAFETY_NET_STRICT` / `CC_SAFETY_NET_PARANOID*` / `CC_SAFETY_NET_PROJECT_TIGHTEN_ONLY`.
- **Official failure semantics:** explicit `deny` decisions always block. Engine errors and dynamic-import failures **fail open** by default and are audited — matching upstream — unless `CC_SAFETY_NET_BLOCK_ON_HOOK_FAILURE=1` (or `true`) turns them fail-closed.
- **Redacted audit trail & notifications:** writes an audit record to `audit.jsonl` for **every evaluation, including allow decisions** (fail-open records are redacted too, via the upstream redactor or a local fallback when the engine failed to load), and fires an Alma desktop notification containing `ruleId` and `reason` on every block.
- **`/cc-safety-net` prompt command:** rewrites `/cc-safety-net` and `/cc-safety-net logs` into model instructions carrying the upstream official guide or a request to summarize recent audit entries.

## Demo

Real behavior from tests against the vendored engine:

| Input | Result |
|---|---|
| `Bash` `git reset --hard` | Cancelled (`git.reset-hard`) |
| `Read` `{"file_path": ".env"}` | Cancelled (`secret.basename.env`) |
| `Write` / `Edit` `.cc-safety-net/policy.json` | Cancelled (`guard.policy-config`) |
| `run_script` code `await sh("git reset --hard")` | Cancelled (`git.reset-hard`) |
| `Read` `README.md` / `echo hello` | Allowed |

**What the model actually sees on a block** (Alma's fixed message for `output.cancel = true`):

```text
Tool execution cancelled by plugin hook: Bash
```

Meanwhile the **user** gets a desktop notification with the full rule and reason, and the redacted record is appended to `audit.jsonl`:

```json
{"time":"2026-12-30T09:35:20.000Z","tool":"Bash","command":"git reset --hard","decision":"deny","ruleId":"git.reset-hard","reason":"git reset --hard destroys all uncommitted changes permanently. Use 'git stash' first.","cwd":"D:/repo","cwdSource":"fallback"}
```

## Install

Alma downloads the `main` branch zip and unpacks it into `~/.config/alma/plugins/alma-cc-safety-net`. `manifest.json` is at the repo root and `vendor/` is committed (Alma does not run `npm install`).

**Option A — REST API with a GitHub URL** (`sourcePath`, not `url`):

```bash
curl -X POST http://localhost:23001/api/plugins \
  -H "Content-Type: application/json" \
  -d '{"sourcePath":"https://github.com/sober060224/alma-cc-safety-net"}'
```

**Option B — Clone locally and install by local path:**

```bash
git clone https://github.com/sober060224/alma-cc-safety-net.git
curl -X POST http://localhost:23001/api/plugins \
  -H "Content-Type: application/json" \
  -d '{"sourcePath":"/absolute/path/to/alma-cc-safety-net"}'
```

Or use **Settings → Plugins → Install** in the Alma desktop app with the GitHub URL.

> **Avoid double-blocking:** If you run another `cc-safety-net` hook plugin for the same Alma instance (such as the older combined `alma-ponytail-safety`), disable its Bash guard or use only one safety plugin so commands are not checked twice.

## Usage

- **Protection scope:** `Bash` and `PowerShell` commands; non-shell file/search tools mapped by upstream `E()` (plus `EditHashline` → `path`); literal `sh(...)` calls inside `run_script`.
- **Commands:**
  - `alma-cc-safety-net.status` (via REST `/api/plugins/execute-command` with `{"commandId":"alma-cc-safety-net.status"}`, or the desktop command UI): returns `configHome`, `stateDir`, `vendorLoaded`, `blockOnHookFailure`, active `CC_SAFETY_NET_*` env vars, and the 10 most recent audit records.
  - `/cc-safety-net` typed in chat: asks the model to explain CC Safety Net using the bundled upstream guide.
  - `/cc-safety-net logs` typed in chat: asks the model to read `audit.jsonl` and summarize the last 15 entries.

## Configuration

All official upstream environment variables work because the plugin invokes the upstream core evaluation pipeline with `l()` (which snapshots `process.env`):

| Variable | Effect |
|---|---|
| `CC_SAFETY_NET_HOME` | User-level policy/rules root (default `~/.cc-safety-net`, containing `policy.json` and `rules/`). |
| `CC_SAFETY_NET_LEVEL` | `standard` (default), `strict`, or `paranoid`. |
| `CC_SAFETY_NET_STRICT` | Legacy strict toggle (`1`/`true`). |
| `CC_SAFETY_NET_PARANOID`, `CC_SAFETY_NET_PARANOID_RM`, `CC_SAFETY_NET_PARANOID_INTERPRETERS` | Paranoid-level toggles. |
| `CC_SAFETY_NET_PROJECT_TIGHTEN_ONLY` | Only allow project policy to tighten, never loosen, user policy. |
| `CC_SAFETY_NET_BLOCK_ON_HOOK_FAILURE` | `1` or `true` switches engine errors / load failures from fail-open to fail-closed. |

**Project policy:** `<cwd>/.cc-safety-net/policy.json` and rulebooks apply per upstream semantics (upstream checks `policy.json` at the resolved `cwd` level).

**Legacy filenames (corrected):** upstream's legacy config files are **`.safety-net.json`** (project) and **`~/.cc-safety-net/config.json`** (user), *not* `safety-net.json`. Legacy files are **not** read on the `checkCommand` / guard evaluation path; migrate them with `npx -y cc-safety-net rule migrate`.

**Working directory (`cwd`):** resolved in order `args.cwd` (if present) → `input.context.workspacePath` / `cwd` (if a future Alma provides it) → fallback `process.cwd()` of the Alma server process. Set `CC_SAFETY_NET_HOME` explicitly when launching Alma if you want a non-default config root.

**State & audit location:** `context.storagePath` (`%APPDATA%/alma/plugin-storage/alma-cc-safety-net/` on Windows), falling back to `context.globalStoragePath` or `~/.config/alma/cc-safety-net`. Files: `audit.jsonl` (append-only JSONL) and `last-decision.json`. Note that upstream's `ccsn logs` CLI reads upstream's own `.cc-safety-net/logs/...` directory, whereas this plugin writes its own plugin-state `audit.jsonl` (plus upstream's internal `z()` audit attempt, which only records non-allow outcomes through the upstream pipeline).

## Known limitations

- **Block reason is not returned to the model:** Alma's `output.cancel = true` hardcodes the tool error text `Tool execution cancelled by plugin hook: <tool>`. The model only sees that generic line and may retry a rephrased command; users must read notifications or `audit.jsonl` for `reason`/`ruleId`.
- **`run_script` coverage is best-effort static extraction:** Only string literals in `sh(...)` (single, double quotes, or backticks without `${}`) are extracted. Dynamic expressions (`sh("rm -rf " + dir)`), template `${}` substitutions, variable indirection (`sh(cmd)`), or `execSync` calls inside `code` are **not** checked — they fail open and are counted under `ruleId: "run_script.unparsed-sh"` in `audit.jsonl`.
- **`cwd` fallback:** `tool.willExecute`'s `context` carries `{threadId, messageId, source, ...}` with no workspace path, and Alma's Bash tool schema has no `cwd` argument. Commands are therefore evaluated against `process.cwd()` of the Alma server unless a thread/workspace cwd is supplied. In isolated threads or threads bound to a different workspace root, project-level `.cc-safety-net/policy.json` may resolve against the wrong directory.
- **Non-blocking commands are not audited by upstream's CLI log viewer:** use the plugin `status` command or read `audit.jsonl` directly.
- **Slash commands run a model turn:** Alma has no native slash-command interceptor; `/cc-safety-net` rewrites the user prompt in `chat.message.willSend` so the model answers it.

## Vendored engine loading and upstream upgrades

The plugin loads the vendored upstream engine by directly, dynamically importing the chunk files under `vendor/cc-safety-net/dist/chunks/` from `context.extensionPath` at runtime (through an indirect `new Function('s', 'return import(s)')`, so `bun build` never inlines them into `dist/main.js`). This is deliberate: upstream's `dist/api.js` only exports `checkCommand` for shell command strings, while non-shell tool classification, evaluation, redaction, and the bundled guide live in minified exports of the chunks. Importing a chunk statically would inline ~400 KB into the bundle and create a second module instance with different state.

To upgrade the upstream dependency:

1. Replace `vendor/cc-safety-net/` with the new upstream release's `dist/api.js`, `dist/chunks/`, `LICENSE`, and `package.json` (keep it unmodified).
2. Read the new chunk filenames from `vendor/cc-safety-net/dist/chunks/` and update the four `dynamicImport(...)` paths in `doLoadEngine` in `src/policy-resolver.ts` (`index-1ncqt359.js`, `index-atntx3e5.js`, `index-pkpjs3ap.js`, `index-9rttc9th.js` in v2.12.7).
3. Verify the minified export names used there (`E, l, Lt, p, te, ue, h` from the core chunk, `z, ke` from the audit wrapper, `le` from the doc chunk) still exist in the new bundle; `loadEngine` throws `vendor chunk is missing expected function: <name>` if one is missing.
4. Run `bun test` and `bun run build`, then update the version references in `README.md`, `README.zh-CN.md`, and `CHANGELOG.md`.

## Development

```bash
bun build main.ts --target node --format esm --outdir dist
bun test
```

CI (`.github/workflows/ci.yml`) runs `bun build` and `bun test` on every push/PR to `main`.

## Credits and License

MIT — see [LICENSE](LICENSE) and [vendor/cc-safety-net/LICENSE](vendor/cc-safety-net/LICENSE).

- Upstream **cc-safety-net** v2.12.7: Copyright (c) **J Liew** — https://github.com/kenryu42/cc-safety-net
- Alma community port: `sober060224`
