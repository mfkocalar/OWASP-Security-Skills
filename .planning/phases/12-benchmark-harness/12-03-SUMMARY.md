---
phase: 12-benchmark-harness
plan: 03
subsystem: testing
tags: [benchmark, answer-keys, cwe-5.0, check-keys, check-alignment, json-schema-draft-07, stdlib, unittest]

requires:
  - phase: 12-benchmark-harness
    provides: "12-01 score.py key constants, load_keys, CWE_RE and the adapter's PATTERN_TO_CWE table"
provides:
  - "benchmark/tools/derive_cwe_policy.py: reproducible CWE deny-list derivation from the MITRE XML (zip or xml, in memory)"
  - "benchmark/cwe-policy.json: CWE 5.0 deny list (622 ids, 129 weaknesses) with provenance"
  - "benchmark/score.py --check-keys (29 key-level rules plus 6 key-set checks) and --check-alignment"
  - "benchmark/keys/key-set.json: the fixed provisional line tolerance (3), used by score.py as its default"
  - "benchmark/keys/key.schema.json: draft-07 documentation of the key shape, tied to score.py by a sync test"
  - "quick_scan_adapter.scan_hits and ScannerError: raw (line, pattern) hits for alignment"
affects: [12-05 dev fixtures A, 12-06 dev fixtures B, 12-07 holdout fixtures, 12-08 corpus test, phase-13, phase-14 tolerance freeze and key adjudication]

actuals:
  tokens: 31000
  tasks: 3
  commits: 3

tech-stack:
  added: []
  patterns:
    - "Validators return a sorted list of CheckResult(file, check, passed, message) and never raise on a bad input; _emit prints JSON or text ending in a RESULT line"
    - "One generated test method per rule (setattr on a TestCase), each built by mutating a valid temp key set, so Ran N reflects rule coverage"
    - "Documentation schemas are tied to the code by a sync test (required lists, enums and regex patterns), never interpreted at runtime"
    - "score.py loads the adapter by path inside a function (one-way dependency); the adapter never imports score.py"

key-files:
  created:
    - benchmark/tools/derive_cwe_policy.py
    - benchmark/cwe-policy.json
    - benchmark/keys/key.schema.json
    - benchmark/keys/key-set.json
    - tests/test_benchmark_keys.py
  modified:
    - benchmark/score.py
    - benchmark/quick_scan_adapter.py
    - tests/test_benchmark_adapter.py

key-decisions:
  - "W1: the tolerance lives in benchmark/keys/key-set.json (3, provisional); Phase 14 freezes it. score.py defaults to it and reports tolerance_source key-set"
  - "A9: the deny list covers every Deprecated, Prohibited and Discouraged weakness, grouping and view read from the XML (622 ids), not a hand-picked supplement"
  - "Discouraged CWEs fail for keys (keys are curated, a precise child always exists); the policy stays benchmark-private"
  - "Alignment is exact-span with no tolerance; a scanner-trippable hard negative may declare the hit"
  - "A split is examined when it exists under --keys or --fixtures and skipped only when absent from both, so a fixture-only split still reports fixture-without-key"

patterns-established:
  - "Check names are stable identifiers (cwe-denied, owasp-unknown, fixture-sha256, twin-of, counterpart, declared-pattern-silent, ...) that tests and later plans cite"

requirements-completed: [BENCH-02]

duration: 25min
completed: 2026-11-17
status: complete
plan_head_before: f39e47a62cca3513b0430ec92f73b1f73b118145
plan_head_after: 4606c80d108a0dc5ae2bb8b8f6701358c9a1aa23
commits: 3

coverage:
  - id: D1
    description: "The CWE deny list is derived by a committed script from the MITRE CWE 5.0 XML, records its provenance, and matches the research derivation (129 weaknesses, 622 ids in total)"
    requirement: BENCH-02
    verification:
      - kind: unit
        ref: "tests/test_benchmark_keys.py#DeriveTests"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_keys.py#ShippedPolicyTests"
        status: pass
    human_judgment: false
  - id: D2
    description: "--check-keys rejects every malformed, stale or mis-coded key with a named check: unknown OWASP code, deny-listed CWE, bad shape, span, hash drift, pairing, role and twin links, counterparts, scanner ids, canaries, basenames, needs_validation presence"
    requirement: BENCH-02
    verification:
      - kind: unit
        ref: "tests/test_benchmark_keys.py#RuleCase"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_keys.py#CheckKeysTracerTests"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_keys.py#KeySetWideTests"
        status: pass
    human_judgment: false
  - id: D3
    description: "key.schema.json is draft-07 and its required lists, enums and regex patterns equal the score.py constants"
    requirement: BENCH-02
    verification:
      - kind: unit
        ref: "tests/test_benchmark_keys.py#SchemaSyncTests"
        status: pass
    human_judgment: false
  - id: D4
    description: "key-set.json records the provisional tolerance 3; check-keys validates it and score.py defaults to it (key-set), with the CLI overriding (cli)"
    requirement: BENCH-02
    verification:
      - kind: unit
        ref: "tests/test_benchmark_keys.py#ToleranceDefaultTests"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_keys.py#ShippedKeySetTests"
        status: pass
    human_judgment: false
  - id: D5
    description: "--check-alignment fails on an undeclared scanner hit, a declared pattern that never fires, an out-of-span declaration and a scanner failure, and passes an aligned set; no adapter CWE is deny-listed"
    requirement: BENCH-02
    verification:
      - kind: unit
        ref: "tests/test_benchmark_keys.py#AlignmentTests"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_adapter.py#PatternTableDenyListTest.test_no_adapter_cwe_is_in_the_cwe_policy_deny_list"
        status: pass
      - kind: unit
        ref: "tests/test_benchmark_adapter.py#ScanHitsTest"
        status: pass
    human_judgment: false
  - id: D6
    description: "Whether the provisional tolerance of 3 and the strict discouraged-CWE rule suit the real fixtures; both are only testable once Plans 05-07 write keys and Phase 14 runs the sweep"
    verification: []
    human_judgment: true
    rationale: "3 is a starting point from fixture length (research A8), not from data; Phase 14 freezes it. A discouraged-CWE failure may push a key author toward a less natural child, which is only visible on real keys"
---

# Phase 12 Plan 03: CWE policy, answer-key schema, `--check-keys` and `--check-alignment` Summary

**CWE 5.0 deny list derived from the MITRE XML by a committed script (622 ids, 129 weaknesses), a `--check-keys` validator with 29 key-level rules plus 6 key-set checks, a draft-07 key schema tied to the code by a sync test, and `--check-alignment` that proves each key records exactly where the scanner fires.**

## Performance

- **Duration:** 25 min
- **Tasks:** 3 (one tracer, two expansion tasks)
- **Files:** 5 created, 3 modified

## Accomplishments

- Tracer: the policy was derived from the live MITRE catalog and `--check-keys` was run end to end before any rule was added. It exits 0 on a valid temp key set and exits 1 on CWE-377 (deprecated), CWE-20 (discouraged), OWASP `A11` and `API11:2023`.
- **Policy provenance:** source `https://cwe.mitre.org/data/xml/cwec_v5.0.xml.zip` (the versioned URL answered 200 and was used; the `cwec_latest` fallback was not needed). XML member `cwec_v5.0.xml`, `Version="5.0"`, `Date="2026-10-28"`, `source_sha256` `47165a9593def89c69b9ef50c34d99ac68db55df8373613e85e9cc9ceecefb1d` (hash of the XML bytes). Counts: 622 denied ids, 129 of them weaknesses, equal to the research derivation. 377, 391 and 613 are deprecated, 20 and 284 discouraged, 16 denied; 78, 79, 89, 798, 918, 1427, 916 and 639 (and the other 13 precise ids in the plan list) are allowed. The zip was kept in the session scratchpad and never committed.
- `--check-keys` rule count: 29 key-level checks (json-parse, required-fields, unknown-field, field-type, enum, id-format, duplicate-id, lines-span, empty-codes, cwe-format, cwe-denied, owasp-unknown, scanner-unknown, scanner-needs-span, path-mismatch, fixture-undecodable, fixture-sha256, fixture-without-key, key-without-fixture, vulnerable-expected, vulnerable-twin-of, twin-expected, twin-of, counterpart, canary-format, canary-missing, duplicate-basename, needs-validation, no-keys) and 6 key-set checks (key-set-missing, -parse, -fields, -version, -tolerance, -status). Every rule has a failing test, plus 11 passing-case tests (boundary spans, touching and overlapping spans, null lines, field order, canary present, frozen status).
- A split with no `needs_validation` item passes with a `warning:` message; zero across the whole key set fails.
- `score.py` defaults its tolerance to `key-set.json` and reports `tolerance_source` `key-set`; `--tolerance` still overrides (`cli`); a missing file outside `--check-keys` falls back to the old default (`default`).
- `--check-alignment` runs the scanner through the adapter's new `scan_hits` and enforces exact-span alignment in both directions. `--check-keys`, `--check-alignment`, `--runs` and `--echo-keys` are mutually exclusive (exit 2).
- Test suite: 298 tests (`python3 -B -m unittest discover -s tests`), up from 163. This plan added 130 tests in `test_benchmark_keys.py` and 5 in `test_benchmark_adapter.py`.

## Task Commits

1. **Task 1: Tracer, CWE 5.0 deny list derived from MITRE XML and `--check-keys`** - `e60af08` (feat)
2. **Task 2: Full check-keys rule set and draft-07 key schema with sync test** - `d2b15a4` (feat)
3. **Task 3: `--check-alignment` and the adapter deny-list test** - `4606c80` (feat)

**Plan metadata:** committed separately (docs: complete plan)

_TDD note: the plan is `type: execute` with `tdd="true"` tasks and one commit per task, so each task wrote its tests first and ran them RED before implementing. RED: Task 1 failed at import (the derivation script was absent); Task 2 failed 120 failures and 2 errors on 187 tests; Task 3 failed 9 failures and 9 errors on 158 tests (the deny-list test was already green, as expected, because the frozen table contains no denied CWE). `workflow.tdd_mode` is not enabled, so no RED-evidence classifier gate applied._

## Files Created/Modified

- `benchmark/tools/derive_cwe_policy.py` - `derive(source_path, expect_version)`, `main()`; iterparse over a zip member in memory
- `benchmark/cwe-policy.json` - the derived deny list with `cwe_version`, `cwe_date`, `source_file`, `source_sha256`, `rule`, `deny`, `reason`, `entry_type`
- `benchmark/keys/key-set.json` - `{"key_set_version": 1, "tolerance": 3, "tolerance_status": "provisional", "note": ...}`
- `benchmark/keys/key.schema.json` - draft-07 documentation, `additionalProperties: false` at every object level
- `benchmark/score.py` - `CheckResult`, `_emit`, `load_policy`, `load_owasp_codes`, `load_key_set`, `check_keys`, `check_alignment`, `KEY_OPTIONAL`, `NEGATIVE_OPTIONAL`, `KEY_SET_FIELDS`, `TOLERANCE_STATUSES`, `ID_RE`, `NEGATIVE_ID_RE`, `CANARY_RE`, new flags `--check-keys`, `--check-alignment`, `--fixtures`, `--cwe-policy`
- `benchmark/quick_scan_adapter.py` - `ScannerError`, `scan_hits`, and a shared `_run_scanner` used by `scan_fixture` too
- `tests/test_benchmark_keys.py` - derivation, policy, check-keys rules, key-set, schema sync and alignment tests
- `tests/test_benchmark_adapter.py` - deny-list test and `scan_hits` tests

## Decisions Made

- **Split scope for pairing and skipping.** The plan says `--check-keys` skips a split directory that does not exist under `--fixtures` or `--keys`. I skip a split only when it is absent from both, so a worktree holding one plan's dev fixtures and keys passes, while a split that has fixtures but no keys (or the reverse) still fails `fixture-without-key` or `key-without-fixture`. Skipping on either side would let unkeyed fixtures pass silently.
- **`source_sha256` hashes the XML bytes**, not the zip, so the value is the same whichever form is passed and it matches `source_file` (the member name). The plan said "the input file".
- **A clean key file yields one `key-valid` PASS result** instead of one PASS per rule (a 15-key corpus times 29 rules would bury the text output). Rules are named in the failing results.
- **Alignment skips entries whose span is malformed** (check-keys reports them) and reports a malformed or missing key as `key-unreadable` or `fixture-missing` rather than raising.
- **`scan_hits` raises `ScannerError`** with the `adapter:` reason; `scan_fixture` keeps returning an invalid record. Both share one subprocess helper.
- **New regexes use `fullmatch`**, so `CWE-89` followed by a newline fails the format rule (a test covers it). `CWE_RE` itself is unchanged for the scorer.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 1 - Bug] Test helper wrote key files by the key's own fields**
- **Found during:** Task 2 (three mutation tests failed because changing `fixture` or `split` moved the file the test wrote)
- **Issue:** the tree builder derived the file path from the mutated key, so the path-mismatch cases never produced a path mismatch. A second slip let the generated rule tests be inherited by a sibling test class, running each twice.
- **Fix:** the `Tree` helper records the on-disk slot when an item is added, and the generated tests live on a dedicated subclass.
- **Files modified:** `tests/test_benchmark_keys.py`
- **Verification:** all 130 tests pass; the path-mismatch and enum cases now assert on the intended check
- **Committed in:** `d2b15a4`

---

**Total deviations:** 1 auto-fixed (a test-harness bug, no production impact)
**Impact on plan:** none. Every contract name, file and flag matches the plan's artifact list.

## Issues Encountered

- `sed -i` on macOS needs a suffix argument, so one in-place rename attempt failed harmlessly; the edit was redone with Python.
- `--check-keys` on the real repository currently reports `no-keys` (the keys directory holds only `key-set.json` and the schema until Plans 05-07 write keys). That is the specified behaviour for an empty corpus.

## Known Stubs

None.

## Threat Flags

None. The only new surface is the one-off HTTPS download of the CWE catalog, covered by T-12-11 (version pin via `--expect-version`, counts cross-checked against the research derivation, hash recorded, zip read in memory and never extracted). Keys, fixtures and the scanner are read as data only; the scanner file is byte-identical after the tests (asserted).

## User Setup Required

None - no external service configuration required. The derivation needs the network only when a maintainer regenerates the policy; the unit suite never does.

## Next Phase Readiness

- Plans 05-07 can run `python3 -I benchmark/score.py --check-keys` and `--check-alignment` before committing each key. Authors must cite precise CWE children (not 20, 284, 345 and the other discouraged ids), write `fixture_sha256` after the fixture is final, and put the scanner pattern id in `scanner` for every span where `quick_scan.py` fires.
- Plan 08's corpus test owns corpus completeness (both splits present and non-empty, 15 keys).
- Phase 14 freezes the tolerance by editing `key-set.json` (`tolerance_status` to `frozen`) in a versioned commit.
- The maintainer should still confirm the adapter's pattern-to-CWE choices (12-01 coverage item D4) before keys are written against them.

## Self-Check: PASSED

- Files found: `benchmark/tools/derive_cwe_policy.py`, `benchmark/cwe-policy.json`, `benchmark/keys/key.schema.json`, `benchmark/keys/key-set.json`, `benchmark/score.py`, `benchmark/quick_scan_adapter.py`, `tests/test_benchmark_keys.py`, `tests/test_benchmark_adapter.py`.
- Commits found on HEAD: `e60af08`, `d2b15a4`, `4606c80`.
- `python3 -B -m unittest discover -s tests`: 298 tests, OK. The policy assertion command prints `policy OK`; the three repo guards print `RESULT: PASS`; `git status --porcelain -- skills` is empty.

---
*Phase: 12-benchmark-harness*
*Completed: 2026-11-17*
