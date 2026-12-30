# alma-cc-safety-net

> Block destructive commands and secret-file access in Alma, using the unmodified upstream CC Safety Net v2.12.7 engine.

[中文说明 / Chinese README](README.zh-CN.md)

![CI](https://github.com/sober060224/alma-cc-safety-net/actions/workflows/ci.yml/badge.svg)
![Release](https://img.shields.io/github/v/release/sober060224/alma-cc-safety-net)
![License](https://img.shields.io/github/license/sober060224/alma-cc-safety-net)
![Alma](https://img.shields.io/badge/Alma-plugin-8b5cf6)

> **NOTE — Community port:** This is an independent, unofficial Alma port of [**cc-safety-net**](https://github.com/kenryu42/cc-safety-net) by **J Liew** (MIT). The upstream v2.12.7 engine is vendored unmodified under `vendor/cc-safety-net/`; this plugin hooks Alma's `tool.willExecute` event and invokes upstream's core pipeline (`E`, `l`, `Lt`, `p`, `z`, `ue`, `te` from the engine chunks), so all upstream built-in rule families, policies, custom rulebooks, and environment flags run the exact upstream code.

## Upstream rule coverage (v2.12.7)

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

## Tool and argument coverage

| Category | Tool names (shell names case-insensitive) | Arguments inspected | Route / mode |
|---|---|---|---|
| Shell commands | `Bash`, `PowerShell`, `pwsh`, `sh`, `zsh`, `cmd` (plus `BASH`, `PWSH`, etc.) | `command`, `script`, `cmd` (string or array of strings) | Upstream command analysis (`auto` for `Bash`/`cmd`, `powershell` for PowerShell/pwsh, `posix` for sh/zsh) |
| File/path tools — upstream native routes | `Read`, `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `EditHashline`, `WriteFile`, `ReadFile`, `ReplaceFileContent`, `LS`, `ListDir`, `Glob`, `Grep` | `path`, `file_path`, `filePath`, `notebook_path`, `target_file`, `destination`, `edits[].file_path` (engine keys); `Glob` checks `pattern` and `path`; `Grep` checks `path` (`pattern` is a search regex, not a path) | Upstream `E()` route (`path` / `glob` / `grep`) |
| File/path tools — explicit fallback | `EditFile`, `DeleteFile`, `Move`, `Rename`, `Copy`, and any other non-shell tool | Standard keys plus `source`, `source_file`, `source_path`, `old_path`, `oldpath`, `destination`, `destination_path`, `new_path`, `target`, `target_path`, `dir`, `directory`, `dirpath`, `from`, `to`, and nested `edits[]` path fields | Primary `E()` route first; if `allow` and route is not `path`, each extra path candidate is re-checked via upstream `path` route |
| Patch tools | `apply_patch`, `Patch` | `patch`, `input` (upstream patch parser) | Upstream `patch` route (`E()`) plus path fallback |
| Code-execution tools | `run_script`, `run_code` | `code` or `script`: static string literals and `+` concatenation of literals in `sh(...)`, `execSync(...)`, `exec(...)`, `spawnSync(...)` (backticks without `${}` supported), plus literal `alma("subcmd")` reconstructed as `alma subcmd` | Each extracted string checked as a shell command (`auto`) |


## Demo

| Input | Result |
|---|---|
| `Bash` `git reset --hard` | Cancelled (`git.reset-hard`) |
| `sh` `cat .env` / `cmd` `git reset --hard` | Cancelled (`secret.basename.env` / `git.reset-hard`) |
| `Read` `{"file_path": ".env"}`, `Move` `{"source": ".env", "destination": "x"}` | Cancelled (`secret.basename.env`) |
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

Legacy `SAFETY_NET_*` aliases and `CC_SAFETY_NET_AUDIT_SCOPE` / `CC_SAFETY_NET_DEBUG` are read by upstream `l()` directly as well.

**Policy and custom rule files:**
- User scope: `<CC_SAFETY_NET_HOME>/policy.json` and `<CC_SAFETY_NET_HOME>/rules/rule.json` (+ `rules/<name>/rulebook.json`).
- Project scope: `<cwd>/.cc-safety-net/policy.json` and `<cwd>/.cc-safety-net/rules/rule.json` (+ `rules/<name>/rulebook.json`). Upstream resolves project config at the resolved `cwd` level (not walking parent directories). Rulebooks and `rule.json` are read from disk on every call, so edits apply to the next tool call.
- `command_tools` in `rule.json` (e.g. `["ops_bash", {"name": "ctx_execute", "command": "code"}]`) promotes community shell tools to full upstream command analysis.

**Legacy filenames (corrected):** upstream's legacy config files are **`.safety-net.json`** (project) and **`~/.cc-safety-net/config.json`** (user), *not* `safety-net.json`. Legacy files are **not** read at runtime; migrate them with `npx -y cc-safety-net rule migrate`.

**Working directory (`cwd`):** resolved in order `args.cwd` → `input.context.cwd` / `input.context.workspacePath` → `process.cwd()` of the Alma server process.

**State & audit location:** `context.storagePath` (`%APPDATA%/alma/plugin-storage/alma-cc-safety-net/` on Windows), falling back to `context.globalStoragePath` or `~/.config/alma/cc-safety-net`. Files: `audit.jsonl` (append-only JSONL, records each evaluation that has at least one check target (including allow and `run_script.unparsed-sh` counts); evaluations with zero targets only write `run_script.unparsed-sh` records and return early without target audit entries) and `last-decision.json`. This plugin storage is the **sole audit destination** going forward: the upstream engine is invoked with `getSessionId: () => null`, so it no longer writes its own session logs under `~/.cc-safety-net/logs`. Any upstream log files written before this change are left untouched on disk (never deleted or migrated).

## Known limitations (runtime boundaries, not unimplemented rules)

- **Block reason is not returned to the model:** Alma's `output.cancel = true` hardcodes `Tool execution cancelled by plugin hook: <tool>`. Users see the full reason/ruleId in the desktop notification or `audit.jsonl`.
- **`run_script` static-extraction boundary:** Only literal strings (and `+` concatenations of literals) in bare `sh`/`execSync`/`exec`/`spawnSync` calls are extracted and checked directly as shell commands. Literal `alma("subcmd")` calls are reconstructed as `alma subcmd` and checked by the same upstream command check (so `alma("git reset --hard")` is denied). Because `alma("...")` strings are checked as full command lines, unquoted dangerous-looking word sequences in the argument may be caught by upstream string-level checks; quoting inner search terms avoids that false positive. Calls that cannot be statically resolved into a checked command string — dot-prefixed `.sh(...)` (e.g. `obj.sh(...)`), `.exec`/`.execSync`/`.spawnSync` on known child_process receivers (`cp`, `child_process`, `childProcess`, or `require("child_process")`), local function aliases declared in real code (`const s = sh; s(...)`, `const s = globalThis.sh; s(...)`), and runtime-computed values (`sh(cmdVar)`, `sh("rm -rf " + dir)`, ``sh(`echo ${x}`)``) — fail open: they increment the unparsed count and write an allow audit record with `ruleId: "run_script.unparsed-sh"` rather than being denied on that path. **Noise reduction:** unknown-receiver or RegExp-style `.exec(...)` calls (e.g. `re.exec("abc")`), `function name(...)` declarations (e.g. `function alma(cmd) {}` or `function sh(...) {}`), and alias-looking text inside strings or comments do **not** increment unparsed or write `run_script.unparsed-sh`. Remaining noise/limit: string literals or comments containing literal code that is executed dynamically (e.g. `eval(src)` or indirect VM execution of a string containing `sh("...")`) are not seen by the static scanner; and custom child_process receivers named something other than `cp`/`child_process`/`childProcess` are not tracked as indirect calls.
- **`cwd` fallback:** `tool.willExecute`'s `context` in current Alma builds carries `{threadId, messageId, source, ...}` with no workspace path. Unless `args.cwd` is present, project-level `.cc-safety-net/policy.json` resolves against the Alma server process `cwd`.
- **`/cc-safety-net` runs a model turn:** Alma has no native slash-command interceptor; `/cc-safety-net` and `/cc-safety-net logs` rewrite the user prompt via `chat.message.willSend`.

## Vendored engine loading and upstream upgrades

The plugin dynamically imports chunk files under `vendor/cc-safety-net/dist/chunks/` from `context.extensionPath` via an indirect `new Function('s', 'return import(s)')`, so `bun build` never inlines them into `dist/main.js`.

To upgrade upstream:
1. Replace `vendor/cc-safety-net/` with the new upstream `dist/api.js`, `dist/chunks/`, `LICENSE`, and `package.json` (unmodified).
2. Update the `dynamicImport(...)` paths in `src/policy-resolver.ts` (`index-1ncqt359.js`, `index-pkpjs3ap.js`, `index-9rttc9th.js` in v2.12.7).
3. Verify the minified export names (`E, l, Lt, p, te, ue, h` from core, `z, ke` from audit wrapper, `le` from doc chunk) still exist.
4. Run `bun test` and `bun run build`, and update README/CHANGELOG versions.

## Development

```bash
bun build main.ts --target node --format esm --outdir dist
bun test
```

CI (`.github/workflows/ci.yml`) runs `bun build` and `bun test` on `ubuntu-latest`. Tests create isolated temporary `CC_SAFETY_NET_HOME`, project, and state directories and never read or write your real user config directory.

## Credits and License

MIT — see [LICENSE](LICENSE) and [vendor/cc-safety-net/LICENSE](vendor/cc-safety-net/LICENSE).

- Upstream **cc-safety-net** v2.12.7: Copyright (c) **J Liew** — https://github.com/kenryu42/cc-safety-net
- Alma community port: `sober060224`
