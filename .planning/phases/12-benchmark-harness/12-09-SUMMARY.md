---
phase: 12-benchmark-harness
plan: 09
subsystem: testing
tags: [benchmark, headless-runner, smoke-run, skill-invocation, bench-05]

requires:
  - phase: 12-benchmark-harness
    provides: "Plan 04 clean-room run_headless.py with init assertion and scrubbed manifest; Plan 08 corpus and scorer self-check"
provides:
  - "Free dry-run proof of staging at the baseline SHA (plugin owasp-security-skills 1.1.0, scratch holds only orders-api.py, no pre-check fired)"
  - "One live smoke run result: INVALID with skill:not-invoked, plus first BASE-01 cost data point"
  - "Gap-closure inputs for skill-invocation detection under -p slash expansion and for the scanner-on-single-file ambiguity"
affects: [12-benchmark-harness gap planning, 14-baseline]

actuals:
  tokens: 0
  tasks: 2
  commits: 0

tech-stack:
  added: []
  patterns: []

key-files:
  created: [".planning/phases/12-benchmark-harness/12-09-SUMMARY.md"]
  modified: []

key-decisions:
  - "Plan outcome is FAILED: the single permitted live smoke run was invalid (skill:not-invoked). It is not retried; it is closed through gap planning (plan prohibition, D-10)."
  - "The diagnosis (false negative in skill-invoked detection) is likely, not proven. The detector must be fixed deliberately, not loosened blindly."

requirements-completed: []  # BENCH-05 stays OPEN: the live end-to-end proof did not meet its pass criteria

plan_head_before: 599587b4e583e8637a0ab172733b99dcca49f250
plan_head_after: 599587b4e583e8637a0ab172733b99dcca49f250

coverage:
  - id: D1
    description: "Free dry run at the baseline SHA stages the real archive and passes all pre-checks without a model call"
    requirement: "BENCH-05"
    verification:
      - kind: other
        ref: "python3 -I benchmark/run_headless.py --dry-run --sha 5c7f05e6b3f06269ab211364ac181c0ec7c38476 --fixture benchmark/fixtures/dev/orders-api.py (printed dry run OK, tree clean)"
        status: pass
    human_judgment: false
  - id: D2
    description: "One live paid smoke run proves the runner end to end (valid true, skill_invoked true, extraction ok)"
    requirement: "BENCH-05"
    verification:
      - kind: manual_procedural
        ref: "human-run run_headless.py live invocation, run id 20261117T150710Z-orders-api-89d82670"
        status: fail
    human_judgment: false

duration: not measured (orchestrator and human gated)
completed: 2026-11-17
status: failed
---

# Phase 12 Plan 09: The single live smoke run Summary

**The free dry run at the baseline SHA passed; the one live paid smoke run was INVALID with `skill:not-invoked`, most likely a false negative in `run_headless.skill_evidence()` under `-p` slash expansion, so BENCH-05 stays open and needs gap planning.**

## Outcome: FAILED

The live smoke run did not meet the plan's pass criteria (`"valid": true`, `skill_invoked` true). Per the plan's prohibition (BENCH-05 cost-consent) it was not rerun. Nothing was committed from the run, nothing was written to `benchmark/RESULTS.md`, and the run is a smoke run, not part of any baseline.

## Performance

- **Tasks:** 2 of 2 executed (Task 1 passed; Task 2 ran and failed its pass criteria)
- **Commits:** 0 task commits (verification only, `files_modified: []`); this SUMMARY and tracking are committed separately as docs

## Task 1: Free dry run at the baseline SHA (PASS)

Run by the orchestrator, no model call, no commit. Output printed `dry run OK` and `tree clean`.

| Value | Result |
|-------|--------|
| Baseline SHA | 5c7f05e6b3f06269ab211364ac181c0ec7c38476 |
| wrapper_sha256 | 8963779623f0c5c7f1f2ac8ecb3e5105ad02caebffd60bda05bdb58f13322a1e |
| claude_version | 2.1.325 |
| Plugin | owasp-security-skills, version 1.1.0 |
| Scratch contents | only `orders-api.py` |
| Pre-checks fired | none |

The wrapper hash matches the value frozen in 12-04.

## Task 2: The live smoke run (FAILED, blocking-human)

Started by the human (D-10):
`python3 -I benchmark/run_headless.py --sha 5c7f05e6b3f06269ab211364ac181c0ec7c38476 --fixture benchmark/fixtures/dev/orders-api.py --model claude-sonnet-5-5`

Scrubbed manifest fields (run directory is gitignored and was not committed; no paths, session id or transcript text are quoted here):

| Field | Value |
|-------|-------|
| Run id | 20261117T150710Z-orders-api-89d82670 |
| model_requested | claude-sonnet-5-5 |
| model_resolved | claude-sonnet-5-5 |
| claude_version | 2.1.325 |
| valid | false |
| invalid_reasons | ["skill:not-invoked"] |
| total_cost_usd | 0.1813613 (first BASE-01 cost data point, smoke run, not baseline) |
| num_turns / stop_reason | 3 / end_turn |
| skill_invoked / skill_evidence | false / null |
| permission_denials | count 0, tools [] |
| extraction | attempted true, ok true, n_findings 6, reason ok |
| mcp_servers_count / hooks_started | 0 / 0 |

### Init assertion: passed

The owasp-security-skills plugin is present with `path_matches_stage` true and version 1.1.0. Both namespaced skills are present, with no bare copy. No `init:foreign-*` reason fired; the CLI's own builtin plugins (`cc-plugin-*@builtin`) and builtin skills are present and were tolerated.

### A1 outcome (research assumption: how the skill shows up under `-p`)

Neither evidence form the runner checks appeared:

- No `Skill` tool_use event exists in the stream-json.
- The SKILL.md H1 ("# OWASP Security Audit") appears in no user or system event. Under `-p` slash expansion, claude 2.1.325 does not emit the expanded skill body as a user or system event. The only related event is `system/commands_changed`, which lists the command.

The model's behaviour nonetheless indicates the skill body was in context: it Read a staged skill-private reference file (`skills/owasp-security-audit/references/owasp-urls.json`), and its reply follows the SKILL.md report template exactly (the "Security Review" title and "Summary" section). So the skill most likely ran and `skill:not-invoked` is a false negative in `run_headless.skill_evidence()`. This is a likely diagnosis, not proven.

A secondary finding: the model made no Bash calls, so `quick_scan.py` did not run. SKILL.md step 2 says to run the scanner for a review over a file tree and to skip it for pasted snippets, which is ambiguous for a single-file target.

### A2 outcome (can staged references be read under `dontAsk`)

Resolved favourably: 0 permission denials, no Read denial. The skill-private reference file was read successfully.

### Extraction outcome

`extraction.attempted` true, `ok` true, 6 findings extracted. The extraction wrapper was followed.

### Scorer self-check

`python3 -I benchmark/score.py --keys benchmark/keys --runs <run dir> --format text` exited 0. The invalid run was excluded, giving 0 valid runs and n/a metrics, as designed. `git status --porcelain` was empty after the run.

## Deviations from Plan

None in execution. The plan was executed as written; the failure is the result the plan told us to report, not a deviation.

## Gap-Closure Inputs (for `/gsd-plan-phase 12 --gaps`)

1. **Fix skill-invocation detection for `-p` slash expansion.** Candidates: (a) accept the `system/commands_changed` event naming the command combined with a Read of a skill-private reference file as evidence; (b) have the wrapper or harness cause a verifiable marker to be emitted (for example a fixed token the skill must echo, or a distinct tool call). This must be decided deliberately and recorded: loosening `skill:not-invoked` blindly would let a run that never loaded the skill count as valid, which would corrupt the baseline. Whatever form is chosen needs a fake-binary unit test for both the positive and the negative case (skill truly not invoked), and `skill_evidence` must record which form matched (new enum value if needed, so MANIFEST_FIELDS and the 12-04 taxonomy get a deliberate, reviewed change).
2. **Clarify whether the skill must run `quick_scan.py` on a single-file target.** SKILL.md step 2 is ambiguous (file tree versus pasted snippet). Decide whether the baseline protocol expects the scanner on one fixture file; if yes, make SKILL.md say so (a Phase 15 skill-integration concern, not Phase 12 harness code); if no, note that Phase 14 baseline runs on single-file fixtures will not exercise the scanner. This affects what the Phase 14 baseline measures and should be settled before any baseline is recorded.
3. After the fix, the one permitted live smoke run budget has been spent (D-10 allows exactly one). Whether a second paid verification run is allowed is a human decision for the gap plan, not something to assume.

## Known Stubs

None.

## Threat Flags

None. No files were created or modified outside planning artifacts; the run directory is gitignored.

## Self-Check: FAILED

- FOUND: this SUMMARY file
- Dry run (Task 1): PASSED
- Live smoke run (Task 2): FAILED, `valid: false`, reason `skill:not-invoked`; plan pass criteria not met
- BENCH-05 not marked complete; phase 12 not marked complete
