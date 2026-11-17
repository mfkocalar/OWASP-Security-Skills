---
phase: 12-benchmark-harness
plan: 10
subsystem: testing
tags: [benchmark, headless-runner, skill-evidence, replay-fixture, bench-05, gap-closure]

requires:
  - phase: 12-benchmark-harness
    provides: "Plan 04 clean-room run_headless.py and fake binary; Plan 09 failed smoke run (skill:not-invoked) that exposed the detector gap"
provides:
  - "skill_evidence(events, plugin, h1, stage) with the new skill_resource value, derived from the real claude 2.1.325 stream"
  - "SKILL_EVIDENCE_VALUES = (tool_use, heading, skill_resource), frozen beside MANIFEST_FIELDS"
  - "tests/data/stream_replay.jsonl: 11-event sanitized replay of the real stream shape"
  - "Fake modes: replay, replay-no-skill, skill-tool-use (synthetic), commands-changed-only, skill-md-read, stage-root-read, relative-reference-read, scanner-call"
  - "benchmark/README.md Run validity section with the evidence rule and invalid-reason taxonomy"
affects: [12-11, 12-12, 12-13, 14-baseline]

actuals:
  tokens: 7800
  tasks: 2
  commits: 2

tech-stack:
  added: []
  patterns: ["realpath-compared absolute target inside the staged skill directory as the invocation proxy"]

key-files:
  created: ["tests/data/stream_replay.jsonl"]
  modified: ["benchmark/run_headless.py", "tests/data/fake_claude.py", "tests/data/stream_golden.jsonl", "tests/test_benchmark_runner.py", "benchmark/README.md"]

key-decisions:
  - "Chosen signal skill_resource: an assistant Read file_path or Grep/Glob path, absolute and realpath-inside the staged skills/owasp-security-audit/ (not its SKILL.md), or a Bash command naming the staged quick_scan.py."
  - "Rejected system/commands_changed naming the command: it lists every available command (56 in the real run), so it would accept a skill-less run. Pinned by the commands-changed-only negative test."
  - "Rejected report-template headings in the result text: coupled to the pre-core template that Phase 15 moves, and easy to produce without the skill."
  - "Rejected a wrapper or staged-skill marker: the wrapper is frozen (D-05) and editing the staged skill changes what is measured."
  - "Excluded a Read of the staged SKILL.md and relative paths: a model reading its own instructions from disk signals a failed expansion, and relative paths resolve against the runner cwd, not the model's."
  - "Tool_use and heading stay accepted but are labelled synthetic: claude 2.1.325 did not emit them under -p."

requirements-completed: []  # BENCH-05 stays OPEN until plan 12-13 records a valid real run

plan_head_before: 892412dac927fb01861d12f24882031ef92d1344
plan_head_after: b1490dc4a8fc5bfe4d7ebc3c9f2c7f4d2faf18b3

coverage:
  - id: D1
    description: "A sanitized replay of the real stream shape is a valid run with skill_evidence skill_resource"
    requirement: "BENCH-05"
    verification:
      - kind: automated
        ref: "tests.test_benchmark_runner.ReplayTest.test_replayed_real_stream_is_a_valid_run_with_skill_resource_evidence"
        status: pass
    human_judgment: false
  - id: D2
    description: "Every stream where the skill was truly not loaded is invalid with exactly skill:not-invoked"
    requirement: "BENCH-05"
    verification:
      - kind: automated
        ref: "ReplayTest replay-no-skill; InvalidModeTest modes commands-changed-only, skill-md-read, stage-root-read, relative-reference-read, no-skill-invocation"
        status: pass
    human_judgment: false
  - id: D3
    description: "The committed replay fixture carries no identifying data"
    requirement: "BENCH-05"
    verification:
      - kind: automated
        ref: "tests.test_benchmark_runner.ReplayFixtureTest (5 tests); grep for the operator username and absolute-path prefixes prints 0"
        status: pass
    human_judgment: false
  - id: D4
    description: "Evidence values are frozen and the rule and taxonomy are documented"
    requirement: "BENCH-05"
    verification:
      - kind: automated
        ref: "ManifestTest asserts skill_evidence in SKILL_EVIDENCE_VALUES; test_every_reason_in_the_taxonomy_table_has_a_known_prefix; benchmark/README.md Run validity"
        status: pass
    human_judgment: false

duration: ~25min
completed: 2026-11-17
status: complete
---

# Phase 12 Plan 10: Skill-invoked evidence that matches the real `claude -p` stream Summary

**skill_evidence now accepts a realpath-compared Read, Grep, Glob or scanner call inside the staged audit skill directory (`skill_resource`), proven on a sanitized replay of the real 2.1.325 stream and against five negative shapes.**

## Performance

- **Tasks:** 2 of 2 (Task 1 tracer, Task 2 TDD-style auto)
- **Commits:** 23e08ba (Task 1), b1490dc (Task 2)
- **Suite:** runner module 70 to 88 tests; full suite 386 to 404, all OK

## Accomplishments

- Real-shape detection: the one real run read `<stage>/skills/owasp-security-audit/references/owasp-urls.json` by absolute path. That is now the evidence form, compared by realpath on both sides (macOS temp dir symlink).
- `system/commands_changed` and init `skills` are explicitly not evidence. The negative test `commands-changed-only` pins this.
- The hand-written golden stream no longer carries a Skill tool_use (0 blocks, was 1). Its evidence event is a Read of a staged reference. The Skill tool_use and H1 forms survive only as modes `skill-tool-use` and `skill-h1`, commented synthetic.
- The replay fixture holds 11 events in real order: init, commands_changed, Read of the fixture, its tool_result, Read of a staged reference, rate_limit_event, its tool_result, one thinking_tokens, a thinking block, a text block, result/success. All paths are placeholders, every uuid is all-zero, ids are synthetic, and the report text is `<RESULT_TEXT>`.

## New tests

- `ReplayTest` (2), `ReplayFixtureTest` (5: JSON objects, real shape, no absolute path, all-zero UUIDs, no API id, email or sensitive key).
- `SkillEvidenceUnitTest` (4): quoted H1 in a sentence is not heading; symlinked-alias Read is skill_resource; Grep/Glob paths count while a SKILL.md-only Read does not; a tool_result payload is never evidence.
- Four new `INVALID_MODES` rows, `ValidVariantTest` additions for `skill-tool-use` and `scanner-call`, `test_every_reason_in_the_taxonomy_table_has_a_known_prefix`, and ManifestTest now expecting `skill_resource`.

## Folded-in review items

- **IN-01:** heading match is line-anchored (`(?m)^<h1>[ \t]*$`), and the suite gains a replay captured from the real stream shape.
- **IN-02:** the uncalled `skill_invoked` helper is deleted; `INVALID_PREFIXES` is enforced by a test. The manifest field `skill_invoked` is unchanged.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 3 - Blocking] Deleted the uncalled `skill_invoked` helper in Task 1 instead of Task 2**
- **Found during:** Task 1 (signature change of `skill_evidence` left the helper calling it with the old arity)
- **Fix:** removed the helper one task early rather than leave a broken function between commits
- **Files modified:** benchmark/run_headless.py
- **Commit:** 23e08ba

Otherwise: none, the plan executed as written.

## Known residual (documented in README, accepted)

A run where the skill ran but the model touched no skill-private file is a false negative (`skill:not-invoked`). A model that never got the expansion but searched the stage and read a reference would count as `skill_resource`. The rule is a behavioural proxy, not proof of expansion.

## Cost-consent and privacy

No run of `benchmark/run_headless.py` without `--dry-run` and no real `claude -p` call happened. All runner evidence came from the fake binary. Nothing from `benchmark/results/raw/` was staged (`git status --porcelain benchmark/results` empty). The real transcript was read locally for event shape only; the fixture was built by hand from a keep-list script kept in the session scratchpad. The wrapper sha256 is unchanged (8963779623f0c5c7...).

## Known Stubs

None.

## Threat Flags

None. No new network endpoint, auth path or trust boundary beyond the plan's threat model (T-12-32 mitigated by ReplayFixtureTest, T-12-33 by realpath containment and the named negative tests, T-12-34 by the real-shape replay and the documented residual).

## Verification

- `python3 -B -m unittest tests.test_benchmark_runner.ReplayTest tests.test_benchmark_runner.ReplayFixtureTest -v`: 7 tests OK
- `python3 -B -m unittest tests.test_benchmark_runner`: 88 tests OK
- `python3 -m unittest discover -s tests`: Ran 404 tests, OK
- `python3 scripts/check_edition_consistency.py`: exit 0
- golden check: `skill tool_use blocks: 0`; `grep -c SKILL_EVIDENCE_VALUES benchmark/run_headless.py` 2; `grep -c "def skill_invoked"` 0; `grep -c skill_resource benchmark/README.md` 2

## Self-Check: PASSED

- FOUND: tests/data/stream_replay.jsonl, benchmark/run_headless.py, tests/data/fake_claude.py, tests/data/stream_golden.jsonl, tests/test_benchmark_runner.py, benchmark/README.md
- FOUND commits: 23e08ba, b1490dc
