---
phase: 12-benchmark-harness
plan: 02
subsystem: testing
tags: [benchmark, leak-lint, hygiene, secrets, unicode, nfkc, stdlib, unittest]

requires:
  - phase: 11-baseline-sha
    provides: untouched skill tree and green repo guards that the new files must not disturb
provides:
  - "benchmark/leak_lint.py: 22 TOKEN_RULES on NFKC-normalised text plus 9 FILENAME_TOKENS checked per path component below the scan root"
  - "benchmark/hygiene_check.py: 9 SECRET_RULES, PEM header, 19 manifest names plus 2 globs, per-code-point invisible-character check on raw text"
  - "tests/test_benchmark_lints.py: 78 tests, every probe built at runtime, plus guard-interplay tests"
affects: [12-05 dev fixtures A, 12-06 dev fixtures B, 12-07 holdout fixtures, 12-08 corpus test]

actuals:
  tokens: 8200
  tasks: 3
  commits: 3

tech-stack:
  added: []
  patterns:
    - "Guard scripts follow scripts/check_*.py: stdlib only, soft checks, JSON by default, --format text ends in a RESULT line, exit 0/1, 2 on usage error"
    - "Planted probes are assembled at runtime by concatenation or chr(); one test reads the test file's own text to prove no literal probe is tracked"
    - "Per-rule and per-code-point tests are generated with setattr on the TestCase, so the Ran N count reflects rule coverage"
    - "A table-coverage test compares the probe table to the script's own rule list, so a new rule without a probe fails"

key-files:
  created:
    - benchmark/leak_lint.py
    - benchmark/hygiene_check.py
    - tests/test_benchmark_lints.py
  modified: []

key-decisions:
  - "Two scripts rather than one module with subcommands, matching the scripts/check_*.py style"
  - "Each clean file yields a PASS result, so a clean scan has visible per-file evidence and passed is never vacuous"
  - "Manifest filenames are compared case-insensitively (superset of the plan list) so Package.JSON on a case-insensitive filesystem cannot slip through"
  - "An unreadable file fails with the check `unreadable` rather than raising; the plan listed only `undecodable`"
  - "Invisible characters are reported once per (line, code point) as `U+XXXX`, with the matched secret values never printed"

patterns-established:
  - "Rule names are stable identifiers (marker-word, top10-code, aws-access-key, ...) that tests and later plans cite"

requirements-completed: [BENCH-03]

duration: 6min
completed: 2026-11-17
status: complete
plan_head_before: ad495ce25c3f5b5b65bfdc7530643dab56fee8b4
plan_head_after: a9257c9345aea5e0a1fb9e7768d4790350678437
commits: 3

coverage:
  - id: D1
    description: "Leak-lint fails on every answer-revealing token (22 rules, including the marker word, SECURE: marker and every OWASP category-ID form) and on filename tokens, passes a neutral control, and matches on NFKC-normalised text"
    requirement: BENCH-03
    verification:
      - kind: unit
        ref: "tests/test_benchmark_lints.py#LeakRuleTests"
        status: pass
      - kind: integration
        ref: "tests/test_benchmark_lints.py#TracerTests.test_leak_lint_fails_planted_marker_with_line"
        status: pass
    human_judgment: false
  - id: D2
    description: "Hygiene check fails on every provider-format secret shape, PEM header, dependency manifest filename and literal invisible code point, reports U+XXXX with the line, never prints a secret value, and passes a plain non-provider secret phrase"
    requirement: BENCH-03
    verification:
      - kind: unit
        ref: "tests/test_benchmark_lints.py#HygieneRuleTests"
        status: pass
    human_judgment: false
  - id: D3
    description: "Both scripts fail closed: no-files, undecodable bytes and unreadable files fail, a missing path exits 2 with error: on stderr, 0-byte and CRLF files pass"
    requirement: BENCH-03
    verification:
      - kind: unit
        ref: "tests/test_benchmark_lints.py#TracerTests"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_lints.py#LeakRuleTests.test_undecodable_bytes_fail_both_lints"
        status: pass
    human_judgment: false
  - id: D4
    description: "The tracked test file holds no literal marker word or PEM header, and the repo guards (edition consistency, skill lint, version drift) stay green with benchmark/ tracked and no ALLOW entry added"
    requirement: BENCH-03
    verification:
      - kind: unit
        ref: "tests/test_benchmark_lints.py#TracerTests.test_this_file_holds_no_literal_probe"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_lints.py#HygieneRuleTests.test_repo_guards_stay_green_with_benchmark_tracked"
        status: pass
    human_judgment: false
  - id: D5
    description: "Adequacy of the answer-adjacent word list (for example `injection` and `exploit` as hard failures) for the real fixtures; Plans 05-07 are the first real consumers"
    verification: []
    human_judgment: true
    rationale: "Whether the list is too strict or too lax for realistic fixture code is only visible once fixtures are written against it; a fixture that trips a lint is rewritten, never exempted"
---

# Phase 12 Plan 02: Leak-lint and hygiene check Summary

**Two stdlib guard scripts that fail a benchmark fixture on 22 answer-revealing tokens (NFKC-normalised), 9 pairing filename tokens, 9 provider-format secret shapes, PEM headers, dependency manifest names and literal invisible characters, proven by 78 runtime-built probe tests.**

## Performance

- **Duration:** 6 min
- **Started:** 2026-11-17T13:28:30Z
- **Completed:** 2026-11-17T13:35:00Z
- **Tasks:** 3 (one tracer, two expansion tasks)
- **Files modified:** 3 created, 0 modified

## Accomplishments

- Tracer: both scripts walk a directory, apply one rule each, emit JSON and exit 0/1/2, proven on one planted probe and one neutral control before any rule was added. The tracer verify re-ran green and expansion followed.
- `benchmark/leak_lint.py` carries the full `TOKEN_RULES` (22) and `FILENAME_TOKENS` (9). Matching runs on NFKC-normalised text, so a fullwidth spelling of a banned word still fails; the scan root's own path is never checked.
- `benchmark/hygiene_check.py` carries `SECRET_RULES` (9), `PEM_RE`, `MANIFEST_NAMES` (19) plus `MANIFEST_GLOBS` (2) and `is_invisible()`, applied per code point on the raw text so a BOM fails.
- `tests/test_benchmark_lints.py` runs 78 tests (51 after Task 2, 8 after Task 1). The full suite is 163 tests, all passing (`python3 -B -m unittest discover -s tests`).
- `check_edition_consistency.py`, `lint_skill_md.py` and `check_version_drift.py` print `RESULT: PASS` with `benchmark/` tracked; `scripts/check_edition_consistency.py` is byte-identical to HEAD (no ALLOW entry).

## Task Commits

1. **Task 1: Tracer, both lints walk a directory with one planted probe each** - `0d6f265` (feat)
2. **Task 2: Full leak-lint token, filename and NFKC rules** - `68d3a8b` (feat)
3. **Task 3: Full hygiene rules and guard-interplay tests** - `a9257c9` (feat)

**Plan metadata:** committed separately (docs: complete plan)

_Note: the plan is `type: execute` with `tdd="true"` tasks and requires one commit per task, so each task wrote its tests first, ran them RED, then went GREEN inside a single commit. No separate `test(...)` commits exist, by the plan's design._

## RED evidence (per task, before implementation)

- Task 1: 8 tests, 14 failures or errors (script not found, so each subprocess returned 2 with empty stdout). Semantic assessment: the targeted tests failed because the scripts did not exist, which is the planned reason.
- Task 2: 51 tests, 35 failures or errors (22 rule probes, 9 filename tokens, filename-in-directory, fullwidth, table-coverage tests). The pass-case tests (lowercase option, 0-byte, CRLF, dev/holdout) passed already, as expected, since they assert behaviour the tracer already had.
- Task 3: 78 tests, 21 failures or errors (9 secret probes, 3 manifest probes, 5 invisible code points, the table and manifest-list tests, the secret-never-printed test). The repo-guard test passed at RED time because the guards were already green; it guards against regression, not against a missing feature.

## Files Created/Modified

- `benchmark/leak_lint.py` - answer-revealing token and filename lint for fixtures (`TOKEN_RULES`, `FILENAME_TOKENS`, `iter_files`, `check_file`, `_emit`, `main`)
- `benchmark/hygiene_check.py` - provider secret, PEM, manifest filename and invisible character check (`SECRET_RULES`, `PEM_RE`, `MANIFEST_NAMES`, `MANIFEST_GLOBS`, `is_invisible`, `iter_files`, `check_file`, `_emit`, `main`)
- `tests/test_benchmark_lints.py` - probe builders `_probe_marker`, `_probe_owasp_id`, `_probe_pem`, `_probe_zero_width`, `_probe_manifest_name`, `_probe_fullwidth`, `_probe_provider_key`, with tracer, leak-rule and hygiene-rule test classes

## Decisions Made

- Two scripts rather than one module, matching `scripts/check_*.py`.
- Clean files emit a PASS result each, so `passed` always rests on visible per-file evidence.
- Manifest names compare case-insensitively (a superset of the plan list).
- An `unreadable` check was added next to `undecodable` so an OS read error fails instead of raising.
- A matched secret value is never printed; messages name the rule and line only (a test proves this for JSON and text output).
- Rule names are stable identifiers (for example `marker-word`, `top10-code`, `aws-access-key`) because tests and later plans cite them.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 1 - Bug] Sort-order test used a probe that trips two rules**
- **Found during:** Task 2 (full leak-lint rules)
- **Issue:** my first `test_results_are_sorted_by_file_then_line` used the marker word, which also matches the case-insensitive `vuln` rule, so each line produced two results and the expected list was wrong. The lint was correct; the test was not.
- **Fix:** the test now plants a probe that trips exactly one rule.
- **Files modified:** `tests/test_benchmark_lints.py`
- **Verification:** `python3 -B -m unittest tests.test_benchmark_lints` ends `OK` (51 tests at that point)
- **Committed in:** `68d3a8b` (part of the Task 2 commit)

---

**Total deviations:** 1 auto-fixed (1 test bug, no production impact)
**Impact on plan:** none. Rule lists match the plan exactly (22 token rules, 9 filename tokens, 9 secret rules, 19 manifest names plus 2 globs); `git diff` of `scripts/check_edition_consistency.py` is empty.

## Issues Encountered

None. `benchmark/fixtures` does not exist yet, so running either script with no argument exits 2 with `error: path does not exist`. That is the specified behaviour until Plans 05-07 add fixtures.

## Known Stubs

None.

## Threat Flags

None. The scripts open no network surface and never execute, import or `eval` scanned content (T-12-08 mitigation by construction).

## TDD Gate Compliance

The plan is `type: execute`, so the plan-level gate sequence does not apply. Each task ran its tests RED before implementing (see RED evidence); the single-commit-per-task shape is the plan's own acceptance criterion.

## User Setup Required

None - no external service configuration required.

## Next Phase Readiness

- Plans 05-07 can run `python3 -I benchmark/leak_lint.py <fixture dir>` and `python3 -I benchmark/hygiene_check.py <fixture dir>` on every fixture before committing it. Fake secrets must use non-provider forms (a plain phrase), and fixture names must avoid the nine filename tokens (`secure`, `safe`, `fixed`, `twin`, `good`, `bad`, `vuln`, `test`, `demo`), including inside directory names.
- Plan 08's corpus test owns the minimum-length rule; a 0-byte file passes both lints by design.

## Self-Check: PASSED

- Files found: `benchmark/leak_lint.py`, `benchmark/hygiene_check.py`, `tests/test_benchmark_lints.py`
- Commits found: `0d6f265`, `68d3a8b`, `a9257c9`
- Plan-level verification: `python3 -B -m unittest discover` ends `OK`; edition-consistency, skill lint and version-drift guards print `RESULT: PASS`; `git status --porcelain` empty after the three commits.

---
*Phase: 12-benchmark-harness*
*Completed: 2026-11-17*
