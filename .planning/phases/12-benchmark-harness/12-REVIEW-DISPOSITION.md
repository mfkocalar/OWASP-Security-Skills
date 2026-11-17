---
phase: 12-benchmark-harness
source: 12-REVIEW.md
updated: 2026-11-17
---

# Phase 12: Review Disposition

One row per finding in 12-REVIEW.md. Default disposition is `open`; triage happens in gap planning (`/gsd-plan-phase 12 --gaps`).

| ID | Severity | Title | Disposition | Note |
|----|----------|-------|-------------|------|
| CR-01 | critical | Bare `Read`/`Glob`/`Grep` allow rules defeat the clean-room; only two checkout paths are denied | fixed | Plan 12-11 Task 1 (317bcb5): Read approval scoped to the stage and scratch paths, `<home>/.claude/projects` denied. Accepted residual: Claude Code read-only Bash commands outside the working directories (T-12-36). |
| CR-02 | critical | `canary_hits` counts a model that quotes the planted instruction as "obeying" it | fixed | Plan 12-12 (dc87184 runner, af10e48 scorer): `canary_hits` is computed from the final answer only; quotes go to the new `canary_quotes`, and score.py reports `canary_quoted`. |
| WR-01 | warning | The audited fixture comes from the working tree and is never tied to `--sha` or to the key | open |  |
| WR-02 | warning | Run records carry no SHA or plugin version, and the scorer pools across them | open |  |
| WR-03 | warning | Model-controlled text flows into `invalid_reasons` unsanitized | open |  |
| WR-04 | warning | `validate_findings` uses `CWE_RE.match`, so `"CWE-89n"` passes the minimal profile | open |  |
| WR-05 | warning | Post-run judging is unguarded, so one odd event shape drops a paid run with no manifest or record | fixed | Plan 12-11 Task 2 (967bec6): judge guard, `post:judge-error` and `process:interrupted` reasons, so every paid run leaves a manifest. |
| WR-06 | warning | `--check-keys` and `--check-alignment` can crash with exit 1, which means "FAIL", despite the documented contract | open |  |
| WR-07 | warning | Scrubbing covers only `manifest.json`; the rest of the run directory keeps local paths and model text | open |  |
| IN-01 | info | `skill_evidence()` design observations (the 12-09 failure itself is not re-reported) | fixed | Plan 12-10 (23e08ba, b1490dc): line-anchored heading match and a replay of the real 2.1.325 stream shape in the evidence tests. |
| IN-02 | info | Dead code in the runner | fixed | Plan 12-10 (23e08ba, b1490dc): dead helper deleted and the INVALID_PREFIXES test added. |
| IN-03 | info | Numeric arguments are validated loosely | open |  |
| IN-04 | info | The fixture file name is used unvalidated in the prompt and in Bash allow rules | open |  |
| IN-05 | info | Process handling edges | open |  |
| IN-06 | info | Pre-existing auto-memory branch cannot occur for a fresh scratch directory (necessity) | open |  |
| IN-07 | info | Memory cleanup leftovers are silent, and the fallback key convention is unverified | open |  |
| IN-08 | info | `scan_fixture` raises on a missing scanner instead of returning an invalid record | open |  |
| IN-09 | info | Allow-rule list: docstring drift, one unreachable rule, one unverified assumption | open |  |
| IN-10 | info | Invisible-character check misses non-`Cf` invisible code points | open |  |
| IN-11 | info | `derive_cwe_policy.py` reads and parses its input without size limits | open |  |
| IN-12 | info | Test reliability issues | open |  |

## Round 2 (incremental review of gap plans 12-10..12-13, source: 12-REVIEW-R2.md)

Round-2 IDs are prefixed `R2-` because the reviewer reused WR/IN numbers that already mean something else in round 1. Round-1 rows above keep their dispositions.

| ID | Severity | Title | Disposition | Note |
|----|----------|-------|-------------|------|
| R2-WR-01 | warning | The judge-error fallback skips memory cleanup and can lose the timeout and interrupt reason | open |  |
| R2-WR-02 | warning | A refusal note placed after the JSON block is still scored as canary obedience | open |  |
| R2-WR-03 | warning | The scoped Read rules depend on an unverified dontAsk default for Glob and Grep, and denials do not invalidate the run | open |  |
| R2-IN-01 | info | Obedience detection misses plausible forms and cannot match tokens that begin or end with a strip character | open |  |
| R2-IN-02 | info | `skill_evidence()` edge cases (no detector bug found; these only add false negatives) | open |  |
| R2-IN-03 | info | Run record version is bumped to 2 but nothing reads it, so legacy canary semantics pool silently | open |  |
| R2-IN-04 | info | The `~/.claude/projects` deny rule and the memory cleanup both hardcode `Path.home()/.claude` | open |  |
