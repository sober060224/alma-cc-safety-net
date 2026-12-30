# Changelog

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
