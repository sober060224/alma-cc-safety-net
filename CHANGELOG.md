# Changelog

## [0.1.6] - 2026-12-31

### Docs
- Fixed README (EN/ZH) nits: added `files` and `paths` to the explicit fallback key list, added the `/i` flag to the `/cc-safety-net` regex, documented "most recent 15 entries" for `/cc-safety-net logs` and `/cc-safety-net audit`, replaced the self-linking Alma badge with plain text, and documented `CC_SAFETY_NET_AUDIT_HOME` (explaining why it does not affect plugin audit).
- CHANGELOG hygiene: added the blank line after the heading and unified on American spelling (`behavior`).
- No runtime behavior change.

## [0.1.5] - 2026-12-30

### Docs and repo hygiene
- Rewrote `README.md` and `README.zh-CN.md` with identical section order: Features summary plus collapsible rule-family table, aligned Demo, unified Install options, new Usage section (only `status` is a registered command; `/cc-safety-net` is a prompt rewrite in `chat.message.willSend`; `logs` and `audit` are equivalent), configuration accuracy fixes, double-OS CI description, and Credits/License.
- Stopped tracking local agent docs (`AGENTS.md`, `docs/adr`).
- No runtime behavior change.

## [0.1.4] - 2026-12-30

### Changed
- `run_script` static-extractor noise reduction: unknown-receiver / RegExp-style `.exec(...)` calls (e.g. `re.exec("abc")`), `function name(...)` declarations (e.g. `function alma(cmd) {}`, `function sh(...) {}`), and `sh`-alias assignments appearing only inside string literals or comments no longer increment `unparsed` or write `run_script.unparsed-sh` audit records. Bare `exec`/`execSync`/`sh`/`spawnSync` literals, literal `alma(...)`, real-code aliases, and dot/child-process indirect calls (`obj.sh(...)`, `.exec*` on `cp`/`child_process`/`childProcess`/`require("child_process")`) keep their existing behavior.

### CI / repo hygiene
- CI now also runs on `v*` tag pushes and runs build + tests on a matrix of `ubuntu-latest` and `windows-latest`, with a cross-platform `manifest.json` vs `package.json` (and tag) version consistency check.
- Committed engineering `AGENTS.md` (build/test, vendor rules, audit behavior, parallel-ticket merge assertion checks) and `docs/adr/` (0001–0003 updated to match current code); removed stale local-only pointers. Kept `GLOSSARY.md` and `docs/agents/` local-only via `.git/info/exclude`.
- Deleted local merged branch `feat/review-fixes-20261230` (`git branch -d`).

## [0.1.3] - 2026-12-30

### Added
- `run_script` / `run_code` static extraction now also recognizes literal `alma("subcmd")` calls (reconstructed as `alma subcmd` and checked through upstream `evaluateCommand`, so `alma("git reset --hard")` is denied) and static `+` concatenations of string literals (#6).
- Calls that cannot be statically resolved into a checked command string — dot-prefixed method calls (`cp.execSync(...)`, `require(...).execSync(...)`, `obj.sh(...)`), simple local `sh` aliases (`const s = sh; s(...)`), and dynamic arguments (`sh(cmdVar)`, template `${}` interpolation, non-literal `+` operands) — now increment the unparsed count and write an allow audit record with `ruleId: "run_script.unparsed-sh"` (never blocked on that path) (#6).

### Fixed
- Stopped the upstream engine from writing its own session audit logs under `~/.cc-safety-net/logs/` by passing `audit.getSessionId: () => null` to upstream `z()`; plugin `context.storagePath/audit.jsonl` is now the sole audit destination (historical upstream logs are left untouched). Removed unused `CODE_ARG_NAMES` constant (#7).
- Path extraction now collects `files` and `paths` array keys, `EditHashline` matching is case-insensitive, and a real `transparent_wrappers` seam test was added (#8).
- Updated `/cc-safety-net` prompt context and README (EN/ZH) Known limitations / audit-wording to document `alma(...)` extraction, `run_script.unparsed-sh` fail-open auditing, and the false-positive note that unquoted dangerous word sequences inside `alma("...")` arguments may be caught by string-level checks (quote inner search terms to avoid it). Removed unused `sessionId` pass-through parameter from the internal engine wrapper (`runExtraction`, `evaluateCommand`, `evaluateTool`). Clarified local ADR 0003 to match current extractor behavior (local-only, not committed).

### Removed
- Removed the local Alma-port-only rule `alma.lead-multiline-positional-brief` (blocking multiline positional briefs to `alma lead spawn` / `alma lead send` without `--file`) along with its tests and docs: it is a functional-correctness guard, not a security policy. The guard now only enforces upstream CC Safety Net security policy (including user-configured upstream custom rulebooks).

## [0.1.2] - 2026-12-30

### Added
- Expanded shell tool coverage to `Bash`, `PowerShell`, `pwsh`, `sh`, `zsh`, `cmd` (all case-insensitive) and command argument aliases `command` / `script` / `cmd` (string or string array).
- Explicit path-route fallback in `src/policy-resolver.ts` for file tools or path keys upstream `E()` classifies as `unknown` (`EditFile`, `DeleteFile`, `Move`, `Rename`, `Copy`, etc.) and extra path aliases (`source`, `source_file`, `source_path`, `old_path`, `destination`, `new_path`, `target`, `dir`, `directory`, `from`, `to`, nested `edits[]`, etc.), in addition to `path`, `file_path`, `filePath`, `notebook_path`, `target_file`, `pattern`, `Glob`/`Grep` path arguments, and `apply_patch`/`Patch`.
- `run_script` / `run_code` static extraction now covers `sh`, `execSync`, `exec`, and `spawnSync` calls and static `+` concatenation of string literals; dynamic fragments increment `run_script.unparsed-sh` and fail open (documented static-extraction runtime boundary).
- Added `tests/rules.test.ts` (engine-backed seam tests for all rule/tool categories, temp `CC_SAFETY_NET_HOME` user rules, project `policy.json` overrides and `rule.json` v1/v2 rulebooks including live reload, `command_tools`, and all `CC_SAFETY_NET_*` level flags).

### Verified
- Verified against temporary directories that `CC_SAFETY_NET_HOME`, user `policy.json` and `rules/rule.json`, project `.cc-safety-net/policy.json` and `.cc-safety-net/rules/rule.json` (live-reloaded from disk), `command_tools`, `transparent_wrappers`, and `CC_SAFETY_NET_LEVEL` / `STRICT` / `PARANOID` / `PARANOID_RM` / `PARANOID_INTERPRETERS` / `BLOCK_ON_HOOK_FAILURE` all take effect via upstream `l()` + `z()`.
- `vendor/` remains unmodified (upstream v2.12.7).

## [0.1.1] - 2026-12-30

### Fixed
- Fail-open audit records are now redacted: they go through the upstream engine redactor, with a local fallback (Authorization/Cookie/X-Api-Key headers, Bearer tokens, `KEY=value` secrets, `sk-`/`gh*_`/JWT tokens) when the engine failed to load.
- Fail-open downgrade narrowed to unexpected evaluation errors only; explicit `deny` decisions and hook-failure blocks are never downgraded to allow.
- Shell tool matching is case-insensitive and covers `pwsh` alongside `Bash` and `PowerShell`.
- `run_script` `sh()` calls written as template literals without `${}` interpolation are extracted and checked; template literals with interpolation are counted under `run_script.unparsed-sh`.

### Changed
- The plugin status command reports the version read from `manifest.json` instead of a hardcoded string.
- Removed dead code (`loadCheckCommand`/`CheckCommandResult`/`CheckCommandFn`, `classifyTool`, `blockMessage`, `formattedBlock`, `ExtractResult.skipped`, `classifyNonShellTool`, `EXTRA_PATH_TOOLS`) while keeping the audit record shape unchanged.
- Tests assert the `ruleId` instead of discarding the assertion; README (EN/ZH) states that an audit record is written on every evaluation (including allow), drops the contradictory `almaTool("Bash")` wording, and documents the direct dynamic import of the vendor chunk plus the upstream upgrade steps.
- `vendor/` is unchanged (upstream v2.12.7).

## [0.1.0] - 2026-12-30

Initial public release — community Alma port of CC Safety Net v2.12.7.

### Added
- Vendored upstream cc-safety-net v2.12.7 (`dist/api.js`, `dist/chunks/`, `LICENSE`, `package.json`) loaded via runtime `file://` dynamic imports from `context.extensionPath`.
- `tool.willExecute` guard for `Bash` / `PowerShell` commands, non-shell tools classified with upstream `E()` (plus `EditHashline` → `path`), and literal `sh("...")` calls inside `run_script`.
- Upstream-aligned failure policy: explicit `deny` always cancels; engine/import errors fail open by default and fail closed when `CC_SAFETY_NET_BLOCK_ON_HOOK_FAILURE` (`1`/`true`) is set.
- Shared config support via `CC_SAFETY_NET_HOME` and `CC_SAFETY_NET_*` level/strict/paranoid/project-tighten env vars.
- Redacted `audit.jsonl` + `last-decision.json` in plugin storage, desktop block notifications with `ruleId`/`reason`, and `alma-cc-safety-net.status` command.
- `/cc-safety-net` and `/cc-safety-net logs` prompt rewriting via `chat.message.willSend` using the bundled upstream guide.
- Bilingual README (English + 中文), `bun test` suite and GitHub Actions CI.
