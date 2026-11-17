---
phase: 12-benchmark-harness
plan: 01
subsystem: testing
tags: [benchmark, scorer, wilson-interval, quick_scan, owasp, stdlib, unittest]

requires:
  - phase: 11-baseline-sha
    provides: recorded baseline SHA and an untouched skill tree that the scanner arm treats as a black box
provides:
  - "benchmark/score.py: minimal-profile check, fenced-block extraction, deterministic matching, Wilson intervals, four-view report, echo anchor, sweep, text output"
  - "benchmark/quick_scan_adapter.py: scanner arm with the frozen 30-entry PATTERN_TO_CWE table and run records"
  - "The frozen scoring contract (15 items) that Plans 03-09 and Phases 13-14 read"
affects: [12-03 check-keys and check-alignment, 12-04 headless runner, 12-05..12-07 fixtures and keys, 12-08 corpus test, phase-13 profile subset proof, phase-14 baseline]

actuals:
  tokens: 19800
  tasks: 3
  commits: 3

tech-stack:
  added: []
  patterns:
    - "Scripts under benchmark/ load by file path in tests (registered in sys.modules before exec_module), never as packages"
    - "Every rate is an object {x, n, rate, wilson95}; the text form prints x/n and the interval or n/a"
    - "Invalid runs and scanner failures are recorded with a reason and counted, never read as zero findings"

key-files:
  created:
    - benchmark/score.py
    - benchmark/quick_scan_adapter.py
    - tests/test_benchmark_score.py
    - tests/test_benchmark_adapter.py
  modified: []

key-decisions:
  - "A11: a rejected status anywhere in the extracted block makes the run invalid (strict); compliance is a measured quantity"
  - "needs_validation: headline recall counts items keyed confirmed only; nv-keyed items are reported as flagged_nv, flagged_confirmed and missed"
  - "Twin units may carry spans (or null for file-wide), so one wrong finding does not flag several units"
  - "B1/N1: a null-line finding credits an absent_control item or span-keyed twin unit only on a CWE intersection, under both credits"
  - "Off-target findings are reported in counts.off_target and excluded from tp, fp and precision"
  - "Unkeyed findings at one (file, line) count once as fp_unkeyed; later ones are duplicates_unkeyed"
  - "A finding that matches an nv-keyed item is neither tp nor fp, so it stays out of precision"
  - "A7: the pattern-to-CWE table is fixed by commit 10baa35, before any answer key exists"

patterns-established:
  - "Pure functions plus one main(): exit 0 success, 2 for usage or input errors, 1 (adapter only) for invalid records"
  - "Sorted findings and records plus sort_keys=True give a byte-identical report for any input order"

requirements-completed: [BENCH-04, BENCH-06]

duration: 7min
completed: 2026-11-17
status: complete
plan_head_before: 02dea064723045fe89699609cf92d79afd22e1ef
plan_head_after: a47fa040625bfc077e7bd3ffe370a654cb310bfd
commits: 3

coverage:
  - id: D1
    description: "Scanner arm: the adapter runs the unmodified quick_scan.py as a list-argv subprocess on a scratch copy and emits run records; every hit is confirmed, with no deduplication"
    requirement: BENCH-06
    verification:
      - kind: integration
        ref: "tests/test_benchmark_adapter.py#ScannerArmTracerTest.test_one_file_through_scanner_adapter_and_scorer"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_adapter.py#ScanFixtureTest.test_two_scanner_hits_on_one_line_are_kept_and_scored_as_tp_plus_duplicate"
        status: pass
    human_judgment: false
  - id: D2
    description: "Scanner failures surface as invalid records (exit, non-JSON, unknown pattern or standard, timeout), the CLI exits 1, and quick_scan.py is byte-identical after the tests"
    requirement: BENCH-06
    verification:
      - kind: unit
        ref: "tests/test_benchmark_adapter.py#AdapterCliTest.test_an_invalid_record_makes_the_cli_exit_one_but_still_writes_the_record"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_adapter.py#AdapterCliTest.test_the_scanner_file_is_unchanged_after_running_the_adapter"
        status: pass
    human_judgment: false
  - id: D3
    description: "PATTERN_TO_CWE has exactly the 30 quick_scan pattern ids and every translated code is an owasp-urls.json key"
    requirement: BENCH-06
    verification:
      - kind: unit
        ref: "tests/test_benchmark_adapter.py#PatternTableTest.test_table_matches_quick_scan_patterns"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_adapter.py#TranslateStandardTest.test_every_scanner_standard_translates_to_an_owasp_urls_key"
        status: pass
    human_judgment: false
  - id: D4
    description: "Fitness of the individual pattern-to-CWE choices (discretionary under research A7); the tests prove the table is complete and well formed, not that each CWE is the best fit"
    requirement: BENCH-06
    verification: []
    human_judgment: true
    rationale: "Choosing one primary CWE per scanner pattern is a judgment call; the maintainer confirms it before Plans 05-07 write keys"
  - id: D5
    description: "Wilson intervals reproduce the research vectors; every rate is {x, n, rate, wilson95}; text output never prints a bare percentage and prints n/a at n=0"
    requirement: BENCH-04
    verification:
      - kind: unit
        ref: "tests/test_benchmark_score.py#WilsonVectorsTest.test_all_research_vectors_to_four_places"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_score.py#SplitCanaryAndTextTest.test_every_text_rate_line_shows_x_over_n_and_an_interval_or_n_a"
        status: pass
    human_judgment: false
  - id: D6
    description: "Minimal-profile check and fenced-block extraction: every failure mode returns None with the contract reason, and an empty findings array is a valid run"
    requirement: BENCH-04
    verification:
      - kind: unit
        ref: "tests/test_benchmark_score.py#ExtractFindingsTest"
        status: pass
    human_judgment: false
  - id: D7
    description: "Deterministic matching: strict and lenient credit, tolerance boundary, adjacency, duplicates, negatives, the null-line rule, off-target, and order independence"
    requirement: BENCH-04
    verification:
      - kind: unit
        ref: "tests/test_benchmark_score.py#MatchingTest"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_score.py#NullLineTest"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_score.py#EdgeTest"
        status: pass
    human_judgment: false
  - id: D8
    description: "Synthetic anchors: empty output scores recall 0/N and an echo of the key scores N/N with fp 0 and FPR 0 in all four view and credit cells; invalid runs change no numerator or denominator"
    requirement: BENCH-04
    verification:
      - kind: unit
        ref: "tests/test_benchmark_score.py#InvalidRunAccountingTest"
        status: pass
    human_judgment: false
  - id: D9
    description: "Refusals (mixed arms, unknown fixture, malformed key, oversize record, echo and runs together) exit 2 with an error line"
    requirement: BENCH-04
    verification:
      - kind: unit
        ref: "tests/test_benchmark_score.py#CliTest"
        status: pass
    human_judgment: false
---

# Phase 12 Plan 01: Scorer core and the scanner arm Summary

**Stdlib scorer with Wilson intervals, four view-by-credit cells and invalid-run accounting, plus a scanner arm that turns the unmodified quick_scan.py into scored run records under a frozen 30-entry pattern-to-CWE table**

## Performance

- **Duration:** 7 min
- **Started:** 2026-11-17T13:19:42Z
- **Completed:** 2026-11-17T13:26:31Z (SUMMARY written after the final verification run)
- **Tasks:** 3
- **Files modified:** 4 (all created)

## Accomplishments

- A maintainer can point `benchmark/quick_scan_adapter.py` at a file and score the result with `benchmark/score.py` to get recall with raw counts and a Wilson 95% interval, with `quick_scan.py` untouched (`git status --porcelain -- skills` empty after every task).
- `score.py` implements all 15 contract items: minimal profile, last-fenced-block extraction, order-independent greedy matching, strict and lenient credit, both views, FPR units, hard-negative rate, needs_validation outcomes, canary obedience, compliance, a tolerance sweep, an echo anchor and a text form.
- The adapter fails loud: a scanner exit, unparseable output, an unknown pattern or standard, or a timeout produces an invalid record with an `adapter:` reason and the CLI exits 1.
- 80 new tests (57 scorer, 23 adapter). The full suite now runs 85 tests, OK, and the three repo guards print `RESULT: PASS`.

## Task Commits

1. **Task 1: Tracer, one file through quick_scan.py, the adapter and the scorer** - `10baa35` (feat)
2. **Task 2: Full scoring contract** - `15c6f74` (feat)
3. **Task 3: Adapter --all, fail-loud invalid records, table completeness** - `a47fa04` (feat)

**Plan metadata:** committed separately (docs: complete plan).

_TDD note: tasks carry `tdd="true"` but the plan is `type: execute`, so each task is one commit as the plan prescribes, not a test/feat pair. RED was run and observed before each implementation: Task 1 failed at load because both modules were absent (the baseline the plan names), Task 2 failed 51 of 56 tests on the missing behaviour, Task 3 failed 13 of 23. `workflow.tdd_mode` is not enabled in `.planning/config.json`, so no RED-evidence classifier gate applied._

## Files Created/Modified

- `benchmark/score.py` - extraction, matching, Wilson, report, echo, sweep, text output, CLI
- `benchmark/quick_scan_adapter.py` - `PATTERN_TO_CWE`, `translate_standard`, `scan_fixture`, `--all` CLI
- `tests/test_benchmark_score.py` - 57 synthetic self-tests, including a CLI class
- `tests/test_benchmark_adapter.py` - 23 tests including the end-to-end tracer and the scanner-unchanged sha256 check (also asserted in `tearDownModule`)

## Decisions Made

Frozen by this plan (the plan lists the first five; the last four are execution-time choices where the plan was silent):

- **A11:** a `rejected` status anywhere in the extracted block makes the run invalid.
- **needs_validation:** headline recall counts `confirmed`-keyed items only; nv-keyed items are reported separately as `flagged_nv`, `flagged_confirmed` and `missed`, each with x/n and a Wilson interval.
- **Twin units carry spans:** `lines` may be a span or null (file-wide).
- **Off-target findings** are counted in `counts.off_target` and excluded from tp, fp and precision.
- **Unkeyed duplicates:** unkeyed findings at one (file, non-null line) count once.
- **Precision and nv-keyed matches:** a finding credited to an nv-keyed item is neither a tp nor an fp, so it is not in precision's denominator. The contract defines tp as matches on confirmed-keyed items; this follows from that.
- **Distance for a `lines: null` entry is 0**, so a located finding that hits both a span item and a file-level item at equal distance goes to the lowest id. The contract fixes only the null-line finding case.
- **`translate_standard` validates codes** (A01-A10, K01-K10, `LLMnn:2026`) instead of only stripping the prefix, because the plan's test requires `Top10:A99:2021` to give None.
- **Duplicate fixture basenames are refused** by the adapter (exit 2), since records are named by basename and one would silently overwrite the other.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 1 - Bug] Wilson bounds left float noise at x=0 and x=n**
- **Found during:** Task 2 (a test for "bounds clamped to [0, 1]" failed)
- **Issue:** The research snippet's `max(0.0, c-h)` and `min(1.0, c+h)` return 5.55e-17 for 0/3 and 0.9999999999999999 for 30/30 and 10/10.
- **Fix:** Pin the lower bound to exactly 0.0 when x == 0 and the upper bound to exactly 1.0 when x == n (mathematically exact), keeping the clamp elsewhere. All eight research vectors still match to 4 places.
- **Files modified:** `benchmark/score.py`
- **Verification:** `WilsonVectorsTest` (vectors and clamp)
- **Committed in:** 15c6f74

**2. [Rule 2 - Missing critical] Adapter could silently overwrite records and crash on a missing scanner**
- **Found during:** Task 3
- **Issue:** Two fixtures with one basename (for example in `dev/` and `holdout/`) would write the same `<basename>.run-record.json`; a bad `--scanner` path raised a traceback.
- **Fix:** Exit 2 with `error:` for a duplicate basename and for a missing scanner, before any scan runs.
- **Files modified:** `benchmark/quick_scan_adapter.py`
- **Verification:** `AdapterCliTest.test_two_fixtures_with_one_basename_are_refused_not_overwritten`, `test_usage_errors_exit_two`
- **Committed in:** a47fa04

**3. [Rule 3 - Blocking] Edition guard flagged a stale-edition literal in a new test**
- **Found during:** Task 3 verification (`check_edition_consistency.py` printed `RESULT: FAIL`)
- **Issue:** A negative test case spelled the superseded LLM 2025 code, which the guard treats as a stale claim.
- **Fix:** Replaced it with `LLM01:2024` and `LLM11:2026`, which exercise the same rejection branch.
- **Files modified:** `tests/test_benchmark_adapter.py`
- **Verification:** all three guards `RESULT: PASS`
- **Committed in:** a47fa04

---

**Total deviations:** 3 auto-fixed (1 bug, 1 missing critical, 1 blocking)
**Impact on plan:** No contract name or semantic changed. The three fixes are confined to numeric edge handling, adapter input safety and one test string.

## Issues Encountered

- A mutation spot check showed the first order-independence test would not notice removal of the pre-match sort (its data happened to be order-independent). I added `test_matching_does_not_depend_on_the_order_findings_arrive_in` with a case where arrival order changes the greedy result, and confirmed it fails when the sort is removed.
- ROADMAP.md (Phase 14 rationale) says the scorer reads `file`, `line`, `code` and `status`, while this plan's frozen profile uses `cwe` and `owasp` in place of `code`. Phase 13's subset proof against CTR-05 should reconcile the two before baseline scoring.

## Known Stubs

None.

## Threat Flags

None. No new network, auth or file-access surface beyond the plan's threat model (T-12-01 to T-12-04 are covered by tests: duplicate keys, NaN, bool-as-int, status enum, `line >= 1`, CWE regex, invalid-run accounting, size caps, list-argv subprocess with `-I`, `stdin=DEVNULL`, a timeout and a scratch copy).

## User Setup Required

None - no external service configuration required.

## Next Phase Readiness

- Plan 03 can import the key-shape constants (`KEY_REQUIRED`, `ITEM_REQUIRED`, `NEGATIVE_REQUIRED`, `ROLES`, `SPLITS`, `EXPECTED_KINDS`, `NEGATIVE_KINDS`) from `score.py`, and can add `key-set.json` tolerance as the default (`tolerance_source` already reports `default` or `cli`).
- The pattern-to-CWE table is fixed and committed, so Plans 05-07 may write keys whose accept sets contain the adapter's CWE. The maintainer should still confirm the table (coverage item D4).
- Ready for 12-02.

## Self-Check: PASSED

- Files found: `benchmark/score.py`, `benchmark/quick_scan_adapter.py`, `tests/test_benchmark_score.py`, `tests/test_benchmark_adapter.py`.
- Commits found on HEAD: `10baa35`, `15c6f74`, `a47fa04`.
- `python3 -B -m unittest discover`: 85 tests, OK. `python3 -B -m unittest discover -s tests -p "test_benchmark*.py"`: 80 tests, OK.
- `check_edition_consistency.py`, `lint_skill_md.py skills` and `check_version_drift.py` each print `RESULT: PASS`; `git status --porcelain -- skills` is empty.

---
*Phase: 12-benchmark-harness*
*Completed: 2026-11-17*
