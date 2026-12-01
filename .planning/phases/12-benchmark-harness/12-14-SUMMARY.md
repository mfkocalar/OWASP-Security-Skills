---
phase: 12-benchmark-harness
plan: 14
subsystem: testing
tags: [benchmark, headless-runner, reference-evidence, bench-05, gap-closure]
requires:
  - phase: 12-benchmark-harness
    provides: "Headless runner, sanitized replay, and missing reference access observed by 12-13"
provides:
  - "Version 3 model protocol with a successful staged reference Read as its evidence gate"
  - "Offline scoring and replay evidence for successful and missing reference access"
affects: [12-15, 14-baseline, 16-comparison]
actuals:
  tokens: 14216
  tasks: 3
  commits: 3
tech-stack:
  added: []
  patterns: ["Correlate structured tool request and result by ID and exact staged realpath"]
key-files:
  created: [tests/data/stream_replay_no_touch.jsonl]
  modified: [benchmark/run_headless.py, benchmark/prompts/harness-wrapper.md, benchmark/README.md, tests/test_benchmark_runner.py, tests/data/fake_claude.py, tests/data/stream_golden.jsonl]
key-decisions:
  - "The user chose a required observable reference read on 2026-11-30. It demonstrates reference access. The smoke-run decision remains separate."
  - "Phase 14 and Phase 16 share the version 3 template and substitution rule. The earlier smoke runs retain their own protocol and outcomes."
requirements-completed: []
plan_head_before: 86227445f383f98a6c44c4af301a1e2074f00eb5
plan_head_after: 10d0e463ce86940cf1ba13b365b9e9475230e126
coverage:
  - id: D1
    description: "Only a successful matched Read of the exact staged reference establishes the new evidence"
    requirement: BENCH-05
    verification:
      - kind: integration
        ref: "tests.test_benchmark_runner.RequiredReferenceReadTest"
        status: pass
    human_judgment: false
  - id: D2
    description: "The fixture-only replay remains invalid and its findings are excluded from scoring"
    requirement: BENCH-05
    verification:
      - kind: integration
        ref: "tests.test_benchmark_runner.NoTouchReplayTest and ReplayFixtureTest"
        status: pass
    human_judgment: false
  - id: D3
    description: "Protocol and its comparability limits are documented, with the baseline and historical replay preserved"
    requirement: BENCH-05
    verification:
      - kind: other
        ref: "433 offline tests, edition consistency and version drift passed. Scoped diff against 8622744 was empty for skills, RESULTS.md and stream_replay.jsonl."
        status: pass
    human_judgment: false
duration: 6min
completed: 2026-12-01
status: complete
---

# Phase 12 Plan 14: Required reference evidence

The headless harness admits model findings to scoring only after a successful Read of the exact staged audit reference. The fake CLI and sanitized replay verify both sides of that boundary offline.

The wrapper requires `skills/owasp-security-audit/references/top10.md` before reviewing a fixture and substitutes its one marker with the JSON-quoted staged path. The validator correlates a top-level assistant call with its later structured result and rejects denials, mismatched paths, ambiguous IDs and results, and quoted or nested events. New manifests and model records report version 3. The 45 manifest fields remain intact.

| Wrapper protocol | Template SHA-256 |
|---|---|
| Version 3 | `e1b5e7ce411d2b19c3f2633cc331bee8af75aafabd3e2a9d3fcb7a8722a51572` |
| Earlier smoke runs | `8963779623f0c5c7f1f2ac8ecb3e5105ad02caebffd60bda05bdb58f13322a1e` |

The version 3 wrapper retains the previous output-format paragraph byte for byte. The baseline SHA remains `5c7f05e6b3f06269ab211364ac181c0ec7c38476`. The diff against the plan start is empty for `skills/`, `benchmark/RESULTS.md`, and the original 2.1.325 replay.

## Verification

- The new tracer tests failed against the original runner on the acceptance assertions. For example, a request with no result originally exited 0 where the new protocol requires exit 1. The passing implementation and tests were committed together.
- The runner suite passed 105 tests at the tracer milestone. All 16 focused evidence and replay tests passed after adding the fixture-only replay. The full suite passed 433 tests after the terminal-event correction. Edition consistency, version drift and `git diff --check` passed.
- The new replay preserves the observed fixture-only event order in a minimal, sanitized stream. Its JSON block still extracts one finding, but the model record contains no findings and the scorer counts one invalid run. A positive synthetic run contributes one valid run and one finding.
- Plan 12-15 owns the next dry run and the decision about a live smoke run. This plan made no paid model call. BENCH-05 stays open pending a valid live result and re-verification.

## Task commits

1. `466d1aa` — Require a correlated staged reference read.
2. `09af08d` — Replay missing and ambiguous reference evidence.
3. `10d0e46` — Reject ambiguous terminal evidence and document the protocol.

## Deviations

- The final review found that result parsing selects the last result whereas the evidence scan originally stopped at the first. The evidence check now rejects a stream with more than one terminal event, and a regression subcase covers it.
- The tracer test failures were observed in the test output. A separate failing-test commit and machine-readable GSD RED record were not captured.

## Self-Check: PASSED

The runner, wrapper, documented protocol, and replay are present. All three task commits are ancestors of the verified head. The existing round-two warnings remain outside this repair.
