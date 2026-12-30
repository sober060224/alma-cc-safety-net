# ADR 0001: Default fail-open for engine failures, explicit denies always fail-closed

- Status: Accepted (2026-12-30)

## Context
Our initial v0.1.0 scaffold treated *any* exception (including dynamic import failure) as fail-closed. Upstream `cc-safety-net` pi hooks do the opposite: `Ue(env)` checks `CC_SAFETY_NET_BLOCK_ON_HOOK_FAILURE`, and `failOpen = !Ue(env)`. Users expect Alma parity with pi; failing closed on every unexpected parser error can brick normal tool usage.

## Decision
- Explicit upstream `deny` decisions always set `output.cancel = true`.
- Engine throws, GuardEvaluationError partial failures (unless explicitly configured), and vendor dynamic-import failures **fail open** by default, emitting an `audit.jsonl` record with `decision: "fail-open"`.
- Setting `CC_SAFETY_NET_BLOCK_ON_HOOK_FAILURE` to `1` or `true` (case-insensitive, same rule as upstream `x()`) switches engine/load failures to fail-closed.

## Consequences
- Matches pi protection semantics out of the box; shares strictness env vars with pi.
- An unavailable vendor bundle does not silently block everything, so operators must watch `fail-open` audit records (exposed via `status`).
