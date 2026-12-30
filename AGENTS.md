# AGENTS.md

## Build & test
- Runtime/toolchain: Bun (`bun test`, `bun run build`).
- `bun run build` runs `bun build main.ts --target node --format esm --outdir dist`, producing `dist/main.js`.
- Run `bun test` and `bun run build` on Windows before pushing changes that touch path handling, temp dirs, or subprocesses.

## Versioning & release
- Keep three version strings identical: `manifest.json` `version`, `package.json` `version`, and the git tag (`vX.Y.Z` -> `X.Y.Z`). CI enforces manifest/package equality and tag equality on `refs/tags/v*`.
- Release flow: bump versions + `CHANGELOG.md` -> `bun test` & `bun run build` -> push `main` -> wait for CI green -> annotated tag `vX.Y.Z` -> push tag -> `gh release create`.

## Vendor runtime rules
- Never edit `vendor/` (pinned upstream cc-safety-net v2.12.7 minified chunks and `dist/api.js`).
- Runtime loads chunks via indirect dynamic import `new Function('s', 'return import(s)')` with URLs under `path.join(context.extensionPath, 'vendor', ...)`; do not statically import vendor chunks into the bundle (would inline ~400 KB and split module state).

## Audit behavior
- Audit records go only to plugin storage `context.storagePath/audit.jsonl` (plus `last-decision.json`).
- Upstream engine is invoked with `audit.getSessionId: () => null`, so it writes no session logs under `~/.cc-safety-net/logs`. Do not delete pre-existing historical logs there.

## Parallel tickets & merge conventions
- Assign any given source/test file to at most one ticket where possible. If tickets must touch a shared file (`README.md`, `README.zh-CN.md`, `CHANGELOG.md`), pre-partition distinct sections or bullet lines per ticket in the ticket briefs.
- After merging ticket branches into an integration branch, run assertion checks proving every ticket's marker strings exist and retired strings remain absent. Example (run with `bun -e`):

```bash
bun -e "const fs=require('fs');const read=p=>fs.readFileSync(p,'utf8');const tm=read('src/tool-matcher.ts');const all=[tm,read('tests/plugin.test.ts'),read('README.md')].join('\n');if(!tm.includes('isChildProcessMethod'))throw new Error('missing ticket marker isChildProcessMethod');if(all.includes('CODE_ARG_NAMES'))throw new Error('retired marker CODE_ARG_NAMES still present');console.log('merge assertions ok')"
```
