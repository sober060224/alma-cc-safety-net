# ADR 0003: Best-effort literal sh()/alma() extraction for run_script without a JS parser dependency

- Status: Accepted (2026-12-30, updated 2026-12-30 for v0.1.4 noise reduction)

## Context
`run_script` / `run_code` receives JS/TS source in `args.code` (or `args.script`). At the `tool.willExecute` hook seam we only see source text, not expanded shell calls. Adding a full JS parser dependency is undesirable; naive regex matching produces false positives from comments/strings.

## Decision
`extractGuardTargets` routes `run_script` / `run_code` (case-insensitive) to `extractShCommands(code)` and returns command targets labelled `run_script sh()` with `shell: "auto"`.

`extractShCommands` scans code skipping `//` and `/* */` comments and string/template literals, and recognizes bare (non-dot-prefixed) identifiers `sh`, `execSync`, `exec`, `spawnSync`, and `alma`:
- `sh` / `execSync` / `exec` / `spawnSync` literal arguments are extracted verbatim; `alma("subcmd")` is reconstructed as `"alma " + subcmd`.
- String/template literals (no `${}` interpolation) support escape decoding and static `+` concatenation of literals, terminated by `)` or `, {` (options second argument).
- `function name(...)` declarations/expressions are skipped by advancing past the `function` keyword and declared name, so `function alma(cmd) {...}` / `function sh(...)` is neither extracted as a call nor counted as unparsed.

### What counts as unparsed (and what no longer does, v0.1.4)
Counted as **unparsed** (`unparsedSh` + 1 per call, fail-open, never blocked solely for being unparsed, audited with `ruleId: "run_script.unparsed-sh"`, `decision: "allow"`):
- Dot-prefixed `sh`: `obj.sh(...)`, `.sh(...)`.
- Known child-process method calls: `.exec`, `.execSync`, `.spawnSync` whose receiver before the dot is `cp`, `child_process`, `childProcess` (e.g. `cp.execSync(...)`), or `require("child_process")` (e.g. `require("child_process").execSync(...)`).
- Simple `sh` aliases declared in real (non-string/non-comment) code: `const s = sh; s(...)` or `const s = globalThis.sh; s(...)`. Alias declarations are collected after masking string bodies and comments, so string/comment text like `const s = "const x = sh"` does not register an alias.
- Non-literal or partially dynamic arguments to bare calls (`sh(cmdVar)`, ``sh(`echo ${x}`)``, `sh("rm -rf " + dir)`).

**No longer counted as unparsed (noise reduction):**
- Unknown-receiver or RegExp-style `.exec` / `.execSync` / `.spawnSync` calls such as `re.exec("abc")` or `foo.exec(x)`. Trade-off: a custom variable named e.g. `cpexec` is ignored; only the receiver names above are recognized.
- Function declarations (`function alma(...) {}`, `function sh(...) {}`).
- `sh`-alias-looking text inside string literals or comments (aliases found there are not registered; ordinary string text is already skipped by the scanner).

### Audit & fail-open behavior
`src/guard.ts` writes `unparsedSh > 0` to `context.storagePath/audit.jsonl` under `ruleId: "run_script.unparsed-sh"`, `decision: "allow"`. If `extracted.targets.length === 0`, the guard returns early after that audit write; extracted targets are checked normally alongside unparsed siblings, and the first `deny` sets `output.cancel = true`.

## Consequences
- Eliminates false `run_script.unparsed-sh` audit noise from `re.exec(...)`, user-defined `.exec` helpers, function declarations named `alma`/`sh`/`exec`, and `sh`-alias-like snippets inside strings/comments.
- Real `cp.exec*` / `child_process.exec*` / `require("child_process").exec*` calls still fail open with unparsed audit (indirect calls are not statically extracted as shell strings), while bare `exec("...")` / `execSync("...")` literals are still extracted and checked.
- Because `alma("...")` strings are checked as full command lines, unquoted dangerous-looking word sequences inside an `alma(...)` argument may still trigger upstream string-level checks; quote inner search terms.
