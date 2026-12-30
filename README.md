# alma-cc-safety-net

**Block destructive commands and secret-file access in Alma, using the unmodified upstream CC Safety Net v2.12.7 engine.**

[中文说明 / Chinese README](README.zh-CN.md)

[![CI](https://github.com/sober060224/alma-cc-safety-net/actions/workflows/ci.yml/badge.svg)](https://github.com/sober060224/alma-cc-safety-net/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/sober060224/alma-cc-safety-net)](https://github.com/sober060224/alma-cc-safety-net/releases)
[![License: MIT](https://img.shields.io/github/license/sober060224/alma-cc-safety-net)](LICENSE)
Alma >= 0.1.0

> **NOTE — Community port:** This is an independent, unofficial Alma port of [**cc-safety-net**](https://github.com/kenryu42/cc-safety-net) by **J Liew** (MIT). The upstream v2.12.7 engine is vendored unmodified under `vendor/cc-safety-net/`; this plugin hooks Alma's `tool.willExecute` event and invokes upstream's core pipeline (`E`, `l`, `Lt`, `p`, `z`, `ue`, `te` from the engine chunks), so all upstream built-in rule families, policies, custom rulebooks, and environment flags run the exact upstream code.

## Table of contents

- [Features](#features)
- [Demo](#demo)
- [Install](#install)
- [Usage](#usage)
- [Configuration](#configuration)
- [Coverage and rule details](#coverage-and-rule-details)
- [Known limitations](#known-limitations)
- [Development](#development)
- [Credits and License](#credits-and-license)

## Features

- Guards `Bash` / `PowerShell` commands through the vendored upstream command analyzer (`git reset --hard`, `rm -rf /`, reverse shells, dangerous downloads and more).
- Protects secret files and sensitive paths (`.env`, SSH/AWS keys, private key extensions, coding-CLI credential stores) for file, search, and patch tools.
- Inspects `Read`, `Write`, `Edit`, `MultiEdit`, `Glob`, `Grep`, `apply_patch`, and other path-taking tools via upstream's `E()` classifier, with an explicit path fallback for non-standard tool names.
- Statically extracts literal `sh(...)` / `execSync(...)` / `alma("...")` calls from `run_script` / `run_code` and checks the resulting commands.
- Shares upstream configuration through `CC_SAFETY_NET_HOME`, `policy.json`, live-reloaded custom rulebooks, and all `CC_SAFETY_NET_*` environment flags.
- Writes redacted audit records to plugin storage and shows a desktop notification with the block reason; the model only sees Alma's generic cancellation message.
- Registers one host command (`status`) and adds `/cc-safety-net` prompt rewriting for the built-in usage guide and recent audit logs.

<details>
<summary>Full rule-family coverage table (upstream v2.12.7)</summary>

Every upstream rule family documented in the [official docs](https://github.com/kenryu42/cc-safety-net) (and [ccsafetynet.com](https://ccsafetynet.com/docs)) is evaluated by the vendored engine, and all of them are active in this plugin:

| Upstream rule family | Examples | Status in this plugin |
|---|---|---|
| Catastrophic filesystem/device rules | `rm -rf /`, fork bombs, `mkfs`, `dd` writing raw devices | Enforced (`rm.*`, `device.*`, etc.) |
| Git destructive rules | `git reset --hard`, `git push --force`, `git clean -fd`, branch/history destruction | Enforced (`git.*`); relaxable only via upstream `policy.json` overrides or worktree mode |
| Filesystem destructive rules | Recursive/force deletes on sensitive targets, dangerous `find -delete`, permission destruction | Enforced (`rm.*`, `find.*`) |
| Device & disk commands | Formatting, partitioning, raw disk overwrite | Enforced |
| Network commands | Cloud metadata `169.254.169.254`, reverse shells, dangerous `curl`/`wget` pipes or uploads | Enforced (`network.*`); Strict additionally blocks remote uploads |
| `unshare` / user namespaces | Privilege/sandbox bypass via `unshare` | Enforced |
| Git metadata protection | Writing `.git/hooks/*` or git metadata from non-file/shell paths | Enforced (`guard.git-metadata`); `.git/config` write is allowed per upstream policy |
| Protected `policy.json` | Writing/editing `.cc-safety-net/policy.json` or rule config | Enforced (`guard.policy-config`); `Read` of policy files is allowed |
| PowerShell commands | Destructive `Remove-Item -Recurse -Force`, PowerShell encoded/obfuscated commands | Enforced via `powershell` shell mode |
| Shell wrappers & interpreter one-liners | `bash -c`, `sh -c`, `python -c`/`node -e` dangerous payloads (Paranoid blocks all one-liners) | Enforced |
| Container runs | Privileged/host-mounted destructive container runs | Enforced |
| Heredocs & scripts run from file | Unverifiable heredocs (Strict blocks unsupported ones), script file payloads | Enforced per upstream level semantics |
| Unparseable / oversized command text | `analysis.limit` (always blocks on limit), `analysis.strict-unparseable` (Strict/Paranoid) | Enforced |
| Secret protection — basename rules | `.env`, `.env.*` (except `.env.example` etc. exemptions), `.npmrc`, `.netrc`, `.git-credentials` | Enforced (`secret.basename.*`) |
| Secret protection — home directory rules | `~/.ssh/id_*`, `~/.aws/credentials`, `~/.gnupg`, kube/docker/git credentials | Enforced (`secret.home.*`) |
| Secret protection — key-variant & extension rules | Private keys, `id_rsa`/`id_ed25519` variants, `.pem`/`.key`/`.p12` extensions | Enforced (`secret.extension.*`, etc.) |
| Secret protection — coding CLI credential tier (on by default) | Claude Code / Codex / OpenAI / Gemini CLI credential stores | Enforced |
| Secret protection — coding CLI config tier (off by default) | CLI config files containing auth settings | Controlled by upstream policy (off by default, matching upstream) |
| User `denyPaths` / allow exemptions | `policy.json` `deny_paths` and `allow_paths` | Enforced via upstream policy engine |
| Custom rulebooks (`rulebook_version` 1 and 2) | `rules` + `subcommand`/`block_args` (v1), `command` + `match.command_path`/`any_args`/`exclude_args` (v2), `overrides` | Enforced, live-reloaded from disk on every tool call (`custom.<book>/<rule>`) |
| `transparent_wrappers` & `command_tools` | Custom wrapper commands (e.g. `rtk`), community shell tools (`ops_bash`, custom `command` arg, `cwd` arg or `false`) | Enforced via `rule.json` evaluation inside the engine |

</details>

## Demo

| Input | Result |
|---|---|
| `Bash` `git reset --hard` | Cancelled (`git.reset-hard`) |
| `sh` `cat .env` / `cmd` `git reset --hard` | Cancelled (`secret.basename.env` / `git.reset-hard`) |
| `Read` `{"file_path": ".env"}` / `Move` `{"source": ".env", "destination": "x"}` | Cancelled (`secret.basename.env`) |
| `Write` / `Edit` `.cc-safety-net/policy.json` | Cancelled (`guard.policy-config`) |
| `apply_patch` adding `.env` | Cancelled (`secret.basename.env`) |
| `run_script` code `execSync("git reset " + "--hard")` | Cancelled (`git.reset-hard`) |
| `Bash` `alma lead spawn alma --file /tmp/brief.md` / `Read` `README.md` / `echo hello` | Allowed |

**What the model actually sees on a block** (Alma's fixed message for `output.cancel = true`):

```text
Tool execution cancelled by plugin hook: Bash
```

Meanwhile the **user** gets a desktop notification with the full `ruleId` and redacted `reason`, and the redacted record is appended to `audit.jsonl`.

## Install

No `npm install` is needed: the vendored engine ships with the package, and Alma unpacks the repository directly into `~/.config/alma/plugins/alma-cc-safety-net`.

1. **Alma desktop app (Settings → Plugins → Install):** paste the GitHub URL `https://github.com/sober060224/alma-cc-safety-net`.
2. **Plugin REST endpoint:**

```bash
curl -X POST http://127.0.0.1:23001/api/plugins \
  -H "Content-Type: application/json" \
  -d '{"sourcePath":"https://github.com/sober060224/alma-cc-safety-net","source":"global"}'
```

3. **Local clone by absolute path:**

```bash
git clone https://github.com/sober060224/alma-cc-safety-net.git
curl -X POST http://127.0.0.1:23001/api/plugins \
  -H "Content-Type: application/json" \
  -d '{"sourcePath":"/absolute/path/to/alma-cc-safety-net","source":"global"}'
```

> **Avoid double-blocking:** If you run another `cc-safety-net` hook plugin for the same Alma instance (such as the older combined `alma-ponytail-safety`), disable its Bash guard or use only one safety plugin so commands are not checked twice.

## Usage

The plugin adds one host command and one prompt-rewrite entry point:

- **`status` command** — the only registered Alma command (`manifest.json` `contributes.commands` id `status`, registered in `main.ts` with no arguments; invoked over REST as `alma-cc-safety-net.status`). It returns the plugin version, config home, state dir, audit file path, whether the vendored engine loaded, the fail-mode flag, `CC_SAFETY_NET_*` env flags, and the 10 most recent audit decisions.

```bash
curl -X POST http://127.0.0.1:23001/api/plugins/execute-command \
  -H "Content-Type: application/json" \
  -d '{"commandId":"alma-cc-safety-net.status","args":[]}'
```

- **`/cc-safety-net` prompt rewrite** — not a native slash command. The plugin matches the outgoing message in `chat.message.willSend` with `^[/@$]cc-safety-net(?:\b|:)/i` and rewrites the prompt before it reaches the model:
  - `/cc-safety-net` (or any argument other than the ones below) sends a usage guide built from the bundled upstream reference.
  - `/cc-safety-net logs` and `/cc-safety-net audit` are equivalent: both ask the model to read `<stateDir>/audit.jsonl` and summarize the most recent 15 entries.

## Configuration

All official upstream environment variables work because the plugin invokes the upstream core evaluation pipeline with `l()` (which snapshots `process.env` on every call):

| Variable | Effect |
|---|---|
| `CC_SAFETY_NET_HOME` | User-level config root (default `~/.cc-safety-net`): moves user `policy.json` and `rules/` (`rule.json`, `<book>/rulebook.json`). Does **not** move project files or audit logs. |
| `CC_SAFETY_NET_LEVEL` | `standard` (default), `strict`, or `paranoid`. Raises `policy.json`'s `safety.level`, never lowers it. |
| `CC_SAFETY_NET_STRICT` | `1` or `true` forces `fail_closed` (Strict) capability on (blocks unparseable commands, unsupported heredocs, dynamic delete targets, remote uploads, secret-file metadata probes). |
| `CC_SAFETY_NET_PARANOID` | `1` or `true` forces both `paranoid_rm` and `paranoid_interpreters` on (does not turn on `fail_closed` by itself). |
| `CC_SAFETY_NET_PARANOID_RM` | `1` or `true` blocks non-temp `rm -r`/`rm -rf`/`find -delete` even inside the working directory. |
| `CC_SAFETY_NET_PARANOID_INTERPRETERS` | `1` or `true` blocks every interpreter one-liner (`python -c`, `node -e`, etc.). |
| `CC_SAFETY_NET_WORKTREE` | `1` or `true` relaxes local-discard git rules inside a confirmed linked git worktree. |
| `CC_SAFETY_NET_PROJECT_TIGHTEN_ONLY` | `1`/`true` only allows project policy to tighten, never weaken, user policy. |
| `CC_SAFETY_NET_BLOCK_ON_HOOK_FAILURE` | `1` or `true` switches hook/engine failures (not explicit denies) from fail-open to fail-closed. |
| `CC_SAFETY_NET_AUDIT_HOME` | Redirects the upstream engine's audit home (`<CC_SAFETY_NET_AUDIT_HOME>/.cc-safety-net/logs`). It has no effect on this plugin's own audit because `getSessionId: () => null` disables upstream session logging; plugin audit always stays in `context.storagePath/audit.jsonl`. |

Legacy `SAFETY_NET_*` aliases and `CC_SAFETY_NET_AUDIT_SCOPE` / `CC_SAFETY_NET_DEBUG` are read by upstream `l()` directly as well.

**Policy and custom rule files:**

- User scope: `<CC_SAFETY_NET_HOME>/policy.json` and `<CC_SAFETY_NET_HOME>/rules/rule.json` (+ `rules/<name>/rulebook.json`).
- Project scope: `<cwd>/.cc-safety-net/policy.json` and `<cwd>/.cc-safety-net/rules/rule.json` (+ `rules/<name>/rulebook.json`). Upstream resolves project config at the resolved `cwd` level (not walking parent directories). Rulebooks and `rule.json` are read from disk on every call, so edits apply to the next tool call.
- `command_tools` in `rule.json` (e.g. `["ops_bash", {"name": "ctx_execute", "command": "code"}]`) promotes community shell tools to full upstream command analysis.

**Legacy filenames (corrected):** upstream's legacy config files are **`.safety-net.json`** (project) and **`~/.cc-safety-net/config.json`** (user), *not* `safety-net.json`. Legacy files are **not** read at runtime; migrate them with `npx -y cc-safety-net rule migrate`.

**Working directory (`cwd`):** resolved in order `args.cwd` → `input.context.cwd` / `input.context.workspacePath` → `process.cwd()` of the Alma server process.

**State and audit location:** `context.storagePath` (`%APPDATA%/alma/plugin-storage/alma-cc-safety-net/` on Windows), falling back to `context.globalStoragePath` or `~/.config/alma/cc-safety-net`. Audit records are written only for evaluations with at least one check target (allow and deny records alike); an unparsed script fragment (`run_script.unparsed-sh`) is audited only and not blocked. Files: `audit.jsonl` (append-only JSONL) and `last-decision.json`. This plugin storage is the **sole audit destination**: the upstream engine is invoked with `getSessionId: () => null`, so it writes no session logs under `~/.cc-safety-net/logs`. Any pre-existing upstream log files there are left untouched on disk.

## Coverage and rule details

| Category | Tool names (shell names case-insensitive) | Arguments inspected | Route / mode |
|---|---|---|---|
| Shell commands | `Bash`, `PowerShell`, `pwsh`, `sh`, `zsh`, `cmd` (plus `BASH`, `PWSH`, etc.) | `command`, `script`, `cmd` (string or array of strings) | Upstream command analysis (`auto` for `Bash`/`cmd`, `powershell` for PowerShell/pwsh, `posix` for sh/zsh) |
| File/path tools — upstream native routes | `Read`, `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `EditHashline`, `WriteFile`, `ReadFile`, `ReplaceFileContent`, `LS`, `ListDir`, `Glob`, `Grep` | `path`, `file_path`, `filePath`, `notebook_path`, `target_file`, `destination`, `edits[].file_path` (engine keys); `Glob` checks `pattern` and `path`; `Grep` checks `path` (`pattern` is a search regex, not a path) | Upstream `E()` route (`path` / `glob` / `grep`) |
| File/path tools — explicit fallback | `EditFile`, `DeleteFile`, `Move`, `Rename`, `Copy`, and any other non-shell tool | Standard keys plus `source`, `source_file`, `source_path`, `old_path`, `oldpath`, `destination`, `destination_path`, `new_path`, `target`, `target_path`, `dir`, `directory`, `dirpath`, `from`, `to`, `files`, `paths`, and nested `edits[]` path fields | Primary `E()` route first; if `allow` and route is not `path`, each extra path candidate is re-checked via upstream `path` route |
| Patch tools | `apply_patch`, `Patch` | `patch`, `input` (upstream patch parser) | Upstream `patch` route (`E()`) plus path fallback |
| Code-execution tools | `run_script`, `run_code` | `code` or `script`: static string literals and `+` concatenation of literals in `sh(...)`, `execSync(...)`, `exec(...)`, `spawnSync(...)` (backticks without `${}` supported), plus literal `alma("subcmd")` reconstructed as `alma subcmd` | Each extracted string checked as a shell command (`auto`) |

The full rule-family table lives in the collapsible [Features](#features) details block above.

## Known limitations

- **Host working directory is not exposed to the hook:** `tool.willExecute`'s `context` in current Alma builds carries `{threadId, messageId, source, ...}` with no workspace path. Unless `args.cwd` is present, relative-path rules and project-level `.cc-safety-net/policy.json` fall back to the Alma server process directory.
- **The model sees only the generic cancellation message:** Alma's `output.cancel = true` hardcodes `Tool execution cancelled by plugin hook: <tool>`. The full `ruleId` and `reason` are written to the audit record and the desktop notification only.
- **Dynamically composed scripts fail open:** `run_script` / `run_code` calls that cannot be statically extracted into a checked command string (dot-prefixed `.sh(...)`, `.exec`/`.execSync`/`.spawnSync` on known child_process receivers, local aliases, runtime-computed values) are not blocked; they are audited only as `run_script.unparsed-sh`. Noise reduction: unknown-receiver or RegExp-style `.exec(...)`, function declarations, and alias-looking text inside strings/comments do not count as unparsed.
- **Block reasons go to audit and notification:** users see the full `ruleId` and redacted `reason` in the desktop notification or `audit.jsonl`; the model cannot be relied on to see or relay them.
- **`/cc-safety-net` runs a model turn:** Alma has no native slash-command interceptor; the plugin rewrites the user prompt via `chat.message.willSend`.

## Development

```bash
bun run build   # bun build main.ts --target node --format esm --outdir dist
bun test        # unit tests, isolated temp config/project/state dirs
```

**CI (`.github/workflows/ci.yml`):** runs on pushes to `main`, `v*` tags, and pull requests; matrix `ubuntu-latest` + `windows-latest` with `fail-fast: false`; `oven-sh/setup-bun@v2` with `bun-version: latest`; steps: version consistency check (`manifest.json` vs `package.json`, and on `v*` tag builds the tag must equal the manifest version), `bun run build`, then `bun test`. Tests use isolated temporary `CC_SAFETY_NET_HOME`, project, and state directories and never read or write your real user config directory.

**Companion ponytail repository:** [alma-ponytail](https://github.com/sober060224/alma-ponytail) uses the same triggers (`push` on `main` / `v*` tags, `pull_request`) and the same two-OS matrix with `fail-fast: false`, a pinned bun version, and runs tests then build.

**Vendored engine loading and upstream upgrades:** the plugin dynamically imports chunk files under `vendor/cc-safety-net/dist/chunks/` from `context.extensionPath` via an indirect `new Function('s', 'return import(s)')`, so `bun build` never inlines them into `dist/main.js`. To upgrade upstream:

1. Replace `vendor/cc-safety-net/` with the new upstream `dist/api.js`, `dist/chunks/`, `LICENSE`, and `package.json` (unmodified).
2. Update the `dynamicImport(...)` paths in `src/policy-resolver.ts` (`index-1ncqt359.js`, `index-pkpjs3ap.js`, `index-9rttc9th.js` in v2.12.7).
3. Verify the minified export names (`E, l, Lt, p, te, ue, h` from core, `z, ke` from audit wrapper, `le` from doc chunk) still exist.
4. Run `bun test` and `bun run build`, and update README/CHANGELOG versions.

## Credits and License

MIT — see [LICENSE](LICENSE) and [vendor/cc-safety-net/LICENSE](vendor/cc-safety-net/LICENSE).

- Upstream **cc-safety-net** v2.12.7: Copyright (c) **J Liew** — https://github.com/kenryu42/cc-safety-net
- Alma community port: `sober060224`
