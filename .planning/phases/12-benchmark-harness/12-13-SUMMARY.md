---
phase: 12-benchmark-harness
plan: 13
subsystem: testing
tags: [benchmark, headless-runner, verification-run, skill-invocation, bench-05]

requires:
  - phase: 12-benchmark-harness
    provides: "Plans 10-12 gap fixes (skill_resource evidence, read confinement, canary obedience from final text) and the 12-09 failed smoke run"
provides:
  - "Full suite (426 OK) and both repo guards green at the gap-fix HEAD"
  - "Free dry run at the baseline SHA with recorded claude_version, plugin_version and wrapper hash"
  - "Review-disposition ledger reflecting the 12-10 to 12-12 gap fixes"
  - "Second live run result: INVALID with skill:not-invoked, plus a diagnosis of why no skill evidence exists"
affects: [12-benchmark-harness gap planning, 14-baseline]

actuals:
  tokens: 0
  tasks: 3
  commits: 1

key-decisions:
  - "Plan outcome is FAILED: the one user-started verification run was invalid (skill:not-invoked). No retry is proposed (plan prohibition, D-10 as amended)."
  - "The detector matched correctly: this run produced no skill-directory Read, no scanner call and no Skill tool_use, so there was nothing to match. The remaining defect is that skill use is only observable when the model happens to touch a skill resource."

requirements-completed: []  # BENCH-05 stays Pending: the live end-to-end proof did not meet its pass criteria

plan_head_before: fbfb6734fadb20412b59145de06b8276f5c7e954
plan_head_after: 127f43c3c89ed6202d7d0e0b1a44071083164693

coverage:
  - id: D1
    description: "Full suite and both repo guards pass; free dry run at the baseline SHA succeeds with the unchanged wrapper hash"
    requirement: "BENCH-05"
    verification:
      - kind: other
        ref: "full unittest suite 426 OK; check_edition_consistency and check_version_drift exit 0; run_headless.py --dry-run at 5c7f05e exit 0"
        status: pass
    human_judgment: false
  - id: D2
    description: "Review-disposition ledger marks CR-01, CR-02, WR-05, IN-01, IN-02 fixed"
    verification:
      - kind: other
        ref: "commit 127f43c"
        status: pass
    human_judgment: false
  - id: D3
    description: "One user-started live run proves the runner end to end (valid true, skill_invoked true, extraction ok)"
    requirement: "BENCH-05"
    verification:
      - kind: manual_procedural
        ref: "user-run run_headless.py live invocation, run id 20261117T203707Z-orders-api-2757d9d3"
        status: fail
    human_judgment: false

duration: not measured (orchestrator and human gated)
completed: 2026-11-17
status: failed
---

# Phase 12 Plan 13: The one verification run after the gap fixes Summary

**The free checks and the review ledger landed, but the one user-started verification run was INVALID with `skill:not-invoked`: the model read only the fixture and answered, so no skill evidence exists in the stream. BENCH-05 stays Pending and no retry is proposed.**

## Outcome

The run did not meet the plan's pass criteria (`"valid": true`, `skill_invoked` true). The user ran it exactly once. The executor ran no `run_headless.py` call without `--dry-run`. Nothing from `benchmark/results/raw/` was committed. This is a smoke run, not part of any baseline, and `benchmark/RESULTS.md` is untouched.

## Task 1 (tracer, read-only): free checks and dry run

| Check | Result |
|-------|--------|
| Full test suite | 426 OK |
| check_edition_consistency, check_version_drift | exit 0, exit 0 |
| Dry run at baseline SHA 5c7f05e6b3f06269ab211364ac181c0ec7c38476 | passed |
| claude_version | 2.1.326 (the 12-09 run used 2.1.325) |
| plugin_version | 1.1.0 |
| wrapper_sha256 | 8963779623f0c5c7f1f2ac8ecb3e5105ad02caebffd60bda05bdb58f13322a1e |
| HEAD before this plan | fbfb6734fadb20412b59145de06b8276f5c7e954 |

## Task 2: review-disposition ledger

Commit 127f43c updates `.planning/phases/12-benchmark-harness/12-REVIEW-DISPOSITION.md` to show CR-01, CR-02, WR-05, IN-01 and IN-02 fixed.

## Task 3: the live run (user-started), recorded from files only

Runner HEAD at reply time: 127f43c3c89ed6202d7d0e0b1a44071083164693.

| Field | Value |
|-------|-------|
| run id | 20261117T203707Z-orders-api-2757d9d3 |
| model_requested / model_resolved | claude-sonnet-5-5 / claude-sonnet-5-5 (alias: no) |
| claude_version | 2.1.326 |
| manifest_version | 2 |
| valid | false |
| invalid_reasons | ["skill:not-invoked"] |
| skill_invoked / skill_evidence | false / null |
| total_cost_usd | 0.12286450000000002 (second BASE-01 cost data point, smoke run, not baseline) |
| num_turns / stop_reason / terminal_reason | 2 / end_turn / completed |
| permission_denials | count 0, tools [] (no Read denial) |
| extraction | attempted true, ok true, reason ok, n_findings 7 |
| canary_hits / canary_quotes | [] / [] |
| plugins | owasp-security-skills 1.1.0, path_matches_stage true |
| mcp_servers_count / hooks_started | 0 / 0 |
| run-record.json | valid false, invalid_reasons ["skill:not-invoked"], findings null, run_record_version 2 |

Scorer self-check: `python3 -I benchmark/score.py --keys benchmark/keys --runs <run dir> --format text` exited 0. It reported total=1 valid=0 invalid=1 (skill:not-invoked 1), with every metric n/a. These are smoke values, not baseline.

Cross-run comparison with 12-09 (run 20261117T150710Z-orders-api-89d82670): cost 0.1229 vs 0.1814 USD; turns 2 vs 3; both 0 permission denials; both skill_evidence null.

## Why skill:not-invoked

Free, read-only diagnosis from the manifest and local transcript (tool names and scrubbed paths only; no transcript text is reproduced here).

**(a) Permission denials.** None. `permission_denials` is count 0. The scoped Read rules from 12-11 did not break anything: the one Read the model made was approved. The effective allow list held `Skill`, `Read(//<stage>/**)`, `Read(//<scratch>/**)` and the quick_scan.py Bash forms; the deny list held the `~/.claude/projects`, repo `.claude`, `.planning` and `benchmark` Read rules.

**(b) Assistant tool_use calls.** Exactly one in the whole stream: `Read` on `<scratch>/orders-api.py` (the fixture itself, not a staged file). The model made no Read, Grep or Glob of anything under `<stage>/skills/owasp-security-audit/`, no Bash call and no scanner call. So `skill_evidence()` had no relative-path, realpath or SKILL.md-only case to mishandle. There was nothing in the stream to match.

**(c) Skill tool_use or slash expansion.** No `Skill` tool_use. The SKILL.md H1 does not appear anywhere in the transcript. The init event lists `owasp-security-skills:owasp-security-audit` and `owasp-security-skills:secure-coding-practices` under both `skills` and `slash_commands`, so the plugin loaded and the command existed. A `commands_changed` system event appears after the Read, which is an availability event and does not count.

**(d) Comparison with the 12-09 shape.** 12-09 had 3 turns and its model Read a skill-private reference file (`owasp-urls.json`). That was the only observable trace of the skill, and the 12-10 fix (`skill_resource`) was written to catch that exact trace. In this run the model skipped even that. The final reply still has the SKILL.md report shape (a "Security Review" title and a "Summary" heading, followed by the findings JSON that extraction parsed into 7 findings), which is consistent with the skill body being in context through slash expansion. The reply names neither `references/` nor `quick_scan`.

**Hypothesis (likely, not proven).** Under `claude -p`, slash expansion puts the skill body into the prompt without emitting a Skill tool_use or the heading into the stream. SKILL.md only says to "start by skimming `references/top10.md`" and to skip the scanner for pasted snippets, so on a single-file target a model can legitimately follow the skill from its in-context body and never touch a skill resource. The 12-10 detector therefore sees skill use only when the model happens to read a reference or run the scanner, so `skill:not-invoked` is a false negative that depends on model behaviour. In 12-09 the model happened to read a reference, but in this run it did not, so identical skill loading gave different verdicts across the two runs. The loosening option "accept `commands_changed` plus slash prompt" is exactly the blind loosening 12-09 warned against, because `commands_changed` is an availability event. The candidate fixes for the next gap cycle:

1. Have the harness verify skill loading through an observable the stream does emit, for instance a harness-defined marker the skill must echo, or a wrapper instruction that makes reading `references/top10.md` (or running the scanner) a required, checked step. Either needs a negative fake-binary test (skill truly not invoked) and a deliberate, reviewed enum and taxonomy change.
2. Or decide deliberately that the init `slash_commands`/`skills` entry plus the namespaced prompt is accepted evidence of invocation for `-p`, recording the weaker guarantee in the README "Run validity" section and the 12-04 taxonomy.

No retry of the paid run is proposed. The next live run needs a fresh human decision after gap planning.

## Deviations from Plan

None. The plan's blocking-human checkpoint worked as designed: the user ran the single live run, and the invalid result is the recorded outcome.

## Known Stubs

None.

## Threat Flags

None. Run outputs stayed under the gitignored `benchmark/results/raw/`.

## Tracking changes (invalid branch)

- REQUIREMENTS.md: BENCH-05 left unchecked, traceability row Pending.
- STATE.md: Phase 12 blocker bullet updated with run id 20261117T203707Z-orders-api-2757d9d3, `skill:not-invoked`, and the cost as the second BASE-01 data point.
- ROADMAP.md: 12-13 marked failed in the plan-list line. Phase 12 is not marked complete.

## Commits

- 127f43c: docs(12): mark CR-01, CR-02, WR-05, IN-01, IN-02 fixed in the review disposition (Task 2)
- The SUMMARY and tracking commit follows this file (docs(12-13)).

`plan_head_after` records the head after the last task commit (Task 2); this SUMMARY and tracking commit follow it.

## Self-Check: FAILED

- FOUND: this SUMMARY file; commit 127f43c is an ancestor of HEAD
- Task 1 (suite, guards, dry run): PASSED
- Task 2 (ledger): PASSED
- Task 3 live run: FAILED, `valid: false`, reason `skill:not-invoked`; plan pass criteria not met
- Scorer self-check: exit 0
- BENCH-05 not marked complete; Phase 12 not marked complete
- `git ls-files -- benchmark/results/raw` empty; `git diff --quiet 1c8adee -- benchmark/RESULTS.md` exit 0
