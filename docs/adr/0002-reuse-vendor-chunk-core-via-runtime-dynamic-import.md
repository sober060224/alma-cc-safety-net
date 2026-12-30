# ADR 0002: Reuse vendor chunk core via runtime dynamic import instead of rewriting rules or static import

- Status: Accepted (2026-12-30)

## Context
`dist/api.js` only exports `checkCommand({command, cwd})` for shell strings. Non-shell inspection needs upstream's classification `E`, extraction builder `p`, evaluator `M` (wrapped by `z`), block formatter `ne`/`ue`, and redactor `te`, all exported from `vendor/cc-safety-net/dist/chunks/index-*.js` (minified export names verified against v2.12.7).
Alma compiles `main.ts` with `bun build --target node --format esm`. A static relative `import()` of a vendor chunk would inline ~400 KB of minified code into the entry bundle and duplicate the module instance (different module state than `api.js`).

## Decision
Load chunks via an indirect runtime `new Function('s', 'return import(s)')` with `pathToFileURL(path.join(context.extensionPath, 'vendor', ...)).href` URLs. Wrap core evaluation in `z(env, ex, {guard:{}, audit:{agent:'alma', getSessionId, failOpen}})` so upstream policy loading, env flags, and error wrapping apply unchanged.

## Consequences
- Built `dist/main.js` stays ~18 KB and vendor stays one shared module graph.
- Depends on minified chunk file/export names of pinned upstream v2.12.7 — acceptable because the version is vendored and immutable; upgrading vendor requires re-verifying names.
