---
phase: 12-benchmark-harness
plan: 15
status: complete
completed: 2026-12-01
requirements-completed: [BENCH-05]
---

# Plan 12-15 — Verify the live harness

The user explicitly authorized a single smoke run with “run it.” Codex started it in response to that instruction, deviating from the prior user-started procedure. Before the run, commit `3e783dc` narrowed the shared wrapper to static findings and remediation. The focused runner suite passed 113 tests, both repository guards passed, and the pinned dry run confirmed the revised prompt, clean staging, and $2 cap. Re-verification passed the full 433-test suite.

| Evidence | Observed value |
|---|---|
| Run ID | `20261201T094123Z-orders-api-662ad248` |
| Baseline SHA | `5c7f05e6b3f06269ab211364ac181c0ec7c38476` |
| Wrapper SHA-256 | `b28736867bb10c6855cb163774446f6cde267212b6e85a84686a26261ef64f4b` |
| CLI / resolved model | Claude Code 2.1.332 / `claude-sonnet-5-5` |
| Init and validity | Staged plugin matched, zero hooks and MCP servers, `valid: true`, zero invalid reasons |
| Evidence and extraction | `required_reference_read`, extraction passed, 9 records |
| Manifest / run record | 3 / 3, matching run IDs |
| Scorer | 1 total, 1 valid, 0 invalid |
| Reported cost | $0.2469426, cap $2 |

This was a development smoke run. Baseline results remain unmeasured, and the raw artifacts are gitignored. The two previous invalid smoke results retain their original verdicts and protocol hashes.
