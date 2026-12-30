# Changelog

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
- Bilingual README (English + 中文), `bun test` suite (9 tests) and GitHub Actions CI.
