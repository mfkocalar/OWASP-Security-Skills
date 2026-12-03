---
phase: 12-benchmark-harness
plan: 08
subsystem: testing
tags: [benchmark, corpus-test, scanner-arm, public-holdout, readme, results-stub, release-pathspec, python]

requires:
  - phase: 12-benchmark-harness
    provides: "12-01 scorer and scanner adapter, 12-02 leak_lint and hygiene_check, 12-03 CWE policy, key schema, --check-keys and --check-alignment, 12-04 headless runner, 12-05 to 12-07 dev and holdout fixtures with keys"
provides:
  - "tests/test_benchmark_fixtures.py: 18 tests proving the corpus invariants, the scanner arm over every fixture, the echo and empty anchors on real keys, the lints, check-keys, alignment and the repo guards"
  - "benchmark/README.md: layout, exact commands for both arms, scoring summary, checks, fixture rules and limits"
  - "benchmark/RESULTS.md: public-holdout disclosure and baseline SHA, no metric values"
  - "ROADMAP release recipe pathspec now ends in benchmark"
affects: [12-09 smoke run, phase-14 baseline and protocol freeze, phase-15 tuning, phase-16 holdout measurement]

requirements-completed: [BENCH-01, BENCH-03, BENCH-06]

actuals:
  tokens: 6900
  tasks: 2
  commits: 3

tech-stack:
  added: []
  patterns:
    - "Corpus helper (load_corpus, corpus_problems, corpus_summary) lives in the test module; split membership comes only from the directory and discovery is sorted by (split, basename)"
    - "The scanner arm is run once per test module and cached, so scoring, tolerance-source and per-fixture checks share one subprocess pair"

key-files:
  created:
    - tests/test_benchmark_fixtures.py
    - benchmark/README.md
    - benchmark/RESULTS.md
  modified:
    - .planning/ROADMAP.md

key-decisions:
  - "The standards-spread check scans every key code (expected items and negatives) for MASVS or MASWE, and measures the Top 10 or API share and the K, LLM and ASI presence on expected items only, as the plan states"
  - "The empty-run anchor asserts recall n equal to the confirmed-keyed item count in the confirmed_only view only; confirmed_plus_nv asserts x == 0"
  - "The README states that --dry-run stages the plugin and prints argv, pre-run checks and the wrapper hash, because the runner still queries the claude version there"

duration: 22min
completed: 2026-11-17
status: complete
plan_head_before: 3c3ff3eb3cfe4799a2c7f30753072dc62205d567
plan_head_after: 3452722f86f1bf510ae30b720255c47f2a5f3304
commits: 3

coverage:
  - id: D1
    description: "The shipped corpus meets BENCH-01 counts and mix: 15 fixtures (9 dev, 6 holdout) in .py, .js and .yaml, 45 expected items, 50-220 lines each, a 60/40 split of files and items, per-half vulnerable and twin fixtures, present and absent_control items, hard negatives (one scanner-trippable), needs_validation items and canaries, basenames unique, twins in the same split, no MASVS or MASWE code, Top 10 or API codes on at least half of the items plus K and LLM or ASI codes"
    requirement: BENCH-01
    verification:
      - kind: test
        ref: "tests/test_benchmark_fixtures.py#CorpusInvariants"
        status: pass
    human_judgment: false
  - id: D2
    description: "The scanner arm scores every fixture with no model call (15 of 15 valid records), the echo anchor gives recall n/n with zero false positives in all four view and credit cells, valid empty runs give recall 0/42, both lints, --check-keys and --check-alignment exit 0, and the three repo guards pass with benchmark/ present"
    requirement: BENCH-06
    verification:
      - kind: test
        ref: "tests/test_benchmark_fixtures.py#ScannerArmAndAnchors, #LintsAndKeys, #RepoGuards"
        status: pass
      - kind: command
        ref: "python3 -I benchmark/quick_scan_adapter.py --all --out <dir>; python3 -I benchmark/score.py --runs <dir> (valid scanner runs 15 of 15 fixtures)"
        status: pass
    human_judgment: false
  - id: D3
    description: "benchmark/RESULTS.md states the holdout is public, not secret, records the baseline SHA and no metric value; benchmark/README.md documents every tool with exact commands and the limits; the ROADMAP release pathspec ends in benchmark"
    requirement: BENCH-01
    verification:
      - kind: test
        ref: "tests/test_benchmark_fixtures.py#BenchmarkDocs"
        status: pass
      - kind: command
        ref: "grep -q 'install.sh .gitignore benchmark' .planning/ROADMAP.md"
        status: pass
    human_judgment: false
  - id: D4
    description: "Whether the README reads clearly to a maintainer who has not seen the phase, and whether the limits section is complete enough for the Phase 14 protocol freeze"
    verification: []
    human_judgment: true
    rationale: "Tests assert the exact commands and the disclosure sentence are present, not that the prose is clear or complete; a maintainer read is the check"
---

# Phase 12 Plan 08: Corpus test, scanner arm over every fixture, README and RESULTS Summary

**One 18-test module proves the 15-fixture, 45-item corpus meets BENCH-01 and that the deterministic scanner arm scores every fixture with no model call, backed by a benchmark README with exact commands for both arms, a RESULTS stub that states the holdout is public, not secret, and a release pathspec that now ends in `benchmark`.**

## Performance

- **Duration:** about 22 min
- **Tasks:** 2 (one tracer, one auto)
- **Files:** 3 created, 1 modified

## Accomplishments

- Tracer: `tests/test_benchmark_fixtures.py` runs the adapter over all 15 fixtures, scores them, and asserts the corpus invariants, both lints, `--check-keys`, `--check-alignment`, the echo and empty anchors on the real keys, the key-set tolerance, and the three repo guards. The tracer verified end to end before any doc work started.
- Corpus helper `corpus_problems` is also exercised on a temporary corpus: a 0-byte fixture, a 10-line fixture and an empty `holdout/` directory are each reported.
- `benchmark/README.md` (160 lines): purpose, layout with covering tests, scanner arm, headless run (defaults, init assertion, contamination checks, `--dry-run`, unverified `--bare`), the scoring contract in summary, the check commands, fixture rules, and the limits.
- `benchmark/RESULTS.md`: disclosure sentence and baseline SHA `5c7f05e6b3f06269ab211364ac181c0ec7c38476`; no `%` and no decimal rate, asserted by a test.
- ROADMAP `Release recipe`: the pathspec ends `install.sh .gitignore benchmark` and the append-later parenthetical is gone; nothing else in ROADMAP changed apart from plan-level progress.

## Corpus summary line (printed by the test)

`corpus: dev 9 files 27 items; holdout 6 files 18 items; needs_validation 3`

Confirmed-keyed items: 42. Hard negatives 17, secure twin units 23 (the 23 false-positive-rate negatives).

## Scanner-arm self-check (not a baseline)

These figures are a harness self-check on the shipped corpus. They are not a baseline and are not recorded in RESULTS.md. The scanner sees only regex-visible patterns, so a middling recall is expected.

```
Benchmark score: arm=scanner mode=scanner model=quick_scan split=all tolerance=3 (key-set)
runs: total=15 valid=15 invalid=0
confirmed_only strict recall 20/42 0.4762 [0.3336, 0.6228]
confirmed_only lenient recall 21/42 0.5000 [0.3553, 0.6447]
confirmed_only strict fpr 0/23 0.0000 [0.0000, 0.1431]
```

CLI check: `valid scanner runs 15 of 15 fixtures`. Anchors: echo recall 42/42 with zero false positives and FPR 0/23 in all four cells; empty runs recall 0/42.

## Task Commits

1. **Task 1: Tracer, corpus invariants and scanner arm scored over every fixture** - `9c12f16` (test)
2. **Task 2: README and RESULTS stub, doc tests** - `7a1f8a6` (docs)
3. **Task 2: release pathspec includes benchmark** - `3452722` (docs, ROADMAP.md, force-added)

**Plan metadata:** committed separately (docs: complete plan)

## Decisions Made

- The no-MASVS and no-MASWE check covers every code in every key (expected items and negatives); the Top 10 or API share and the K, LLM and ASI presence are measured on expected items, as the plan words them.
- The empty-run anchor asserts `n` equal to the confirmed-keyed count in the `confirmed_only` view and only `x == 0` in `confirmed_plus_nv`, whose recall denominator is not specified by the plan.
- The README describes `--dry-run` as staging and printing argv, pre-run checks and the wrapper hash, since the runner also queries the `claude` version there; it does not run the audit.

## Deviations from Plan

None - plan executed exactly as written. The TDD flag on the tracer does not apply in the red-first sense: the task adds only tests over an already-built corpus and no benchmark code, so there was no failing state to commit. Its negative path is covered by the temporary-corpus test for empty, short and fixture-less splits.

## Issues Encountered

- A first `sed -i` invocation used GNU syntax and failed on macOS; it was rerun with the BSD form. No file was affected.

## Known Stubs

None.

## Threat Flags

None. The docs add no network endpoint, auth path or file-access pattern; RESULTS.md carries no figures (T-12-27), and `git diff --quiet c2d1e27 HEAD -- skills` passes with `assets/examples/` still at 9 files (T-12-28).

## Next Phase Readiness

Ready for Plan 09 (smoke run). Full suite: 386 tests OK (368 before this plan plus 18). `check_edition_consistency.py`, `lint_skill_md.py skills` and `check_version_drift.py` print `RESULT: PASS`. Per the project rule, no requirement or phase is marked complete here; verification and phase completion belong to the orchestrator.

## Self-Check: PASSED

- `tests/test_benchmark_fixtures.py`, `benchmark/README.md` and `benchmark/RESULTS.md` exist; commits `9c12f16`, `7a1f8a6` and `3452722` are ancestors of HEAD.
- Task verification re-run at HEAD: `corpus tracer OK`, `docs OK`, `valid scanner runs 15 of 15 fixtures`; the full suite ends OK; nothing under `skills/` differs from c2d1e27.
