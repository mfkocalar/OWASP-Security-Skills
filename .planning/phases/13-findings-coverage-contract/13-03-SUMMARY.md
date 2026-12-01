---
phase: 13-findings-coverage-contract
plan: "03"
subsystem: contract-compatibility
tags: [json-schema, benchmark-scorer, contract-drift, sarif-2.1.0]

requires:
  - phase: 13-01
    provides: closed report and coverage schemas with structural validation
  - phase: 13-02
    provides: semantic policy, evidence, and coverage-ledger validation
provides:
  - Proven five-field projection from validated audit findings to the shipped benchmark scorer
  - Deterministic schema, reference, and skill-severity drift detection
  - Complete documentation-only SARIF 2.1.0 field disposition table
affects: [15-audit-core-integration, benchmark-compatibility, sarif-export]

actuals:
  tokens: 11917
  tasks: 3
  commits: 6
commits: 6
plan_head_before: be293fbcf9076cc7d11e96407f28085768078ea2
plan_head_after: 20d44c359421f05cfe7fcc508fdc77d5780452bf

tech-stack:
  added: []
  patterns:
    - machine-readable declarations embedded once in the canonical contract reference
    - drift guards derive schema declarations instead of copying schema values
    - SARIF export guidance preserves contract semantics without claiming a converter

key-files:
  created:
    - scripts/check_output_contract.py
    - tests/test_output_contract.py
    - skills/owasp-security-audit/references/output-contract.md
    - skills/owasp-security-audit/references/sarif-mapping.md
  modified: []

key-decisions:
  - "Full reports retain rejected findings, while only confirmed and needs_validation findings project to the unchanged scorer's file, line, cwe, owasp, and status fields."
  - "The contract reference declaration is canonical for schema-to-prose synchronization; the skill declaration remains optional in Phase 13 and becomes enforceable through --require-skill-contract for Phase 15."
  - "SARIF guidance keeps needs_validation and rejected records from appearing as failures, preserves exact severity separately, and remains documentation rather than a converter."

patterns-established:
  - "Compatibility proof: validate the full report, project scoreable verdicts, then exercise the live benchmark extractor."
  - "Drift proof: mutate temporary copies of schemas, prose declarations, and skill guidance while leaving tracked inputs untouched."

requirements-completed: [CTR-05, CTR-06]

coverage:
  - id: D1
    description: "Validated full reports project directly to the shipped five-field scorer shape while rejected findings remain unscored."
    requirement: CTR-05
    verification:
      - kind: integration
        ref: "tests/test_output_contract.py#ProfileTests"
        status: pass
    human_judgment: false
  - id: D2
    description: "Schema and prose drift is rejected, and every schema field has one documented SARIF 2.1.0 disposition."
    requirement: CTR-06
    verification:
      - kind: unit
        ref: "tests/test_output_contract.py#SyncTests and SarifMappingTests"
        status: pass
      - kind: integration
        ref: "python3 -B scripts/check_output_contract.py --format text"
        status: pass
    human_judgment: false

duration: 14min
completed: 2026-12-01
status: complete
---

# Phase 13 Plan 03: Scorer Compatibility and SARIF Mapping Summary

**Validated audit reports now project safely to the unchanged benchmark scorer, fail deterministically on contract drift, and have a complete SARIF 2.1.0 field disposition.**

## Performance

- **Duration:** 14 min
- **Started:** 2026-12-01T13:45:45Z
- **Completed:** 2026-12-01T13:59:54Z
- **Tasks:** 3
- **Files modified:** 4

## Accomplishments

- Proved against `benchmark.score.FINDING_FIELDS`, `STATUSES`, and `extract_findings` that confirmed and needs-validation findings project intact while rejected findings are refused by the scorer.
- Added an offline guard that checks all schema enums, constants, required sets, forbidden fields, conditional requirements, reference declarations, and the skill's four severity labels.
- Documented exactly one SARIF disposition for all 47 report, finding, evidence, refutation, and coverage-ledger fields without adding runtime conversion behavior.
- Passed 11 output-contract tests, the 482-test offline suite, both skill lints, edition consistency, version drift, contract drift, protected-byte, and baseline-recording checks.

## Task Commits

Each TDD task used RED then GREEN commits:

1. **Prove the full report projects directly to the shipped scorer input** — `b685d2a`, `e5687bf`
2. **Reject drift between schemas, current skill guidance and the contract reference** — `53be9f7`, `de46e0a`
3. **Document SARIF field dispositions and verify release guards** — `8b44d77`, `20d44c3`

## Files Created/Modified

- `skills/owasp-security-audit/references/output-contract.md` — canonical usage, field semantics, scorer projection, diagnostics, evidence rules, and machine declarations.
- `scripts/check_output_contract.py` — deterministic stdlib-only schema, reference, and skill guidance drift guard.
- `skills/owasp-security-audit/references/sarif-mapping.md` — complete OASIS SARIF 2.1.0 disposition table and export cautions.
- `tests/test_output_contract.py` — live scorer compatibility, mutation, mapping-completeness, protected-byte, and baseline assertions.

## Decisions Made

- Severity measures demonstrated impact; detection confidence measures evidence strength and remains a separate SARIF property.
- Direct consumers apply the independent report and coverage schemas before semantic validation; no cross-file `$ref` is implied.
- The optional Phase 13 skill declaration has an explicit required mode so Phase 15 can activate the stronger gate without changing the guard interface.

## Deviations from Plan

None - plan executed exactly as written.

## Issues Encountered

- The first mapping-table parser also counted the verdict-summary table. It was scoped to the complete field-mapping section before the GREEN commit, and the completeness test now proves exactly 47 unique schema-derived rows.

## TDD Gate Compliance

- Task 1: RED `b685d2a` → GREEN `e5687bf`
- Task 2: RED `53be9f7` → GREEN `de46e0a`
- Task 3: RED `8b44d77` → GREEN `20d44c3`

## Protected Surface Verification

- Both `SKILL.md` files, `docs/SKILL-STRUCTURE.md`, `benchmark/score.py`, and `benchmark/prompts/harness-wrapper.md` are byte-identical to `9d17f98985fd6fca97976ff90f087c2af409f78d`.
- The Phase 11 baseline SHA `5c7f05e6b3f06269ab211364ac181c0ec7c38476` remains recorded in `.planning/STATE.md` and `benchmark/RESULTS.md`.
- The unchanged audit skill measures 427 physical lines; the skill lint reports 423 body lines.

## Known Stubs

None. The empty dictionary and result list in the guard are local accumulators, not placeholder output.

## User Setup Required

None - all checks are offline and use Python's standard library.

## Next Phase Readiness

- Phase 15 can require the skill contract declaration with the shipped `--require-skill-contract` gate.
- Phase 13's three plans are implementation-complete and ready for phase verification.
- No blockers remain.

## Self-Check: PASSED

- All four plan files exist and all six plan commits are reachable from `HEAD`.
- Output-contract tests, the 482-test suite, skill lint, edition consistency, version drift, and contract sync pass.
- Protected prompt, mirror, scorer, wrapper, and baseline records remain unchanged.

---
*Phase: 13-findings-coverage-contract*
*Completed: 2026-12-01*
