---
phase: 13-findings-coverage-contract
plan: "01"
subsystem: validation
tags: [json-schema-draft-07, stdlib, security-contract, unittest]

requires:
  - phase: 12-benchmark-harness
    provides: scorer-facing finding field names preserved by the full contract
provides:
  - Draft-07 findings schema with three closed verdict branches
  - Draft-07 coverage schema with six explicit ledger states
  - Bounded, fail-closed, dependency-free validation CLI
  - Hostile-input, branch-matrix, and standalone-install regression tests
affects: [13-02-semantic-validation, 13-03-contract-sync, 15-audit-core-integration]

actuals:
  tokens: 10996
  tasks: 3
  commits: 6
commits: 6
plan_head_before: 8644eadb3b95dfa22f107ac14c0af8b25bb48a5f
plan_head_after: 53a5f579762f693dee838d5d21a0544ffd47e89b

tech-stack:
  added: []
  patterns:
    - independent local schemas composed by one CLI without cross-file references
    - pre-parse byte and nesting bounds for untrusted JSON
    - complete schema-language inspection before instance validation

key-files:
  created:
    - skills/owasp-security-audit/assets/schemas/findings.schema.json
    - skills/owasp-security-audit/assets/schemas/coverage-ledger.schema.json
    - skills/owasp-security-audit/scripts/validate_findings.py
    - tests/test_validate_findings.py
  modified: []

key-decisions:
  - "The findings and coverage schemas remain independent; the CLI applies both before later semantic checks."
  - "run_status complete means all declared categories are accounted for, not that every unit was reviewed or secure; scoped runs cannot be complete."
  - "The interpreter accepts only the shipped Draft-07 keyword subset and rejects unsupported constructs anywhere in a schema, including unused definitions."

patterns-established:
  - "Stable diagnostics: JSON pointers plus machine-readable codes, with no report values echoed."
  - "Exit contract: 0 valid, 1 invalid report, 2 CLI/I/O/shipped-resource failure."

requirements-completed: [CTR-01, CTR-02]

coverage:
  - id: D1
    description: "Closed findings and coverage schemas enforce three verdicts, six ledger states, non-vacuous scope, and branch-specific evidence."
    requirement: CTR-01
    verification:
      - kind: unit
        ref: "tests/test_validate_findings.py#ContractBranchTests"
        status: pass
    human_judgment: false
  - id: D2
    description: "The standalone stdlib CLI bounds hostile JSON, fails closed on unsupported Draft-07 constructs, and implements exit codes 0/1/2."
    requirement: CTR-02
    verification:
      - kind: integration
        ref: "python3 -B -m unittest tests.test_validate_findings -v"
        status: pass
      - kind: integration
        ref: "python3 -B -m unittest discover (451 tests)"
        status: pass
    human_judgment: false

duration: 12min
completed: 2026-12-01
status: complete
---

# Phase 13 Plan 01: Structural Findings Contract Summary

**Two closed Draft-07 schemas and a bounded stdlib interpreter now validate audit reports identically in the checkout and a copied standalone skill.**

## Performance

- **Duration:** 12 minutes
- **Started:** 2026-12-01T13:18:09Z
- **Completed:** 2026-12-01T13:30:02Z
- **Tasks:** 3
- **Files modified:** 4

## Accomplishments

- Shipped a non-vacuous report envelope with `confirmed`, `needs_validation`, and `rejected` branches plus verdict-specific required and forbidden fields.
- Shipped an independent coverage ledger with `reviewed`, `candidate`, `blocked`, `not_reviewed`, `out_of_scope`, and `not_applicable` states and mandatory explanations for exclusions.
- Added a standalone Python 3.9+ CLI that caps reports at 2 MiB and 48 nesting levels, rejects duplicate keys, invalid UTF-8, booleans-as-integers and non-finite numbers, and validates every schema branch before use.
- Added 18 focused tests; the full offline suite passes 451 tests.

## Supported Draft-07 Subset

The interpreter recognizes `$schema`, `$id`, `$ref`, `title`, `description`, `type`, `const`, `enum`, `properties`, `required`, `additionalProperties`, `definitions`, `items`, `minItems`, `uniqueItems`, `minLength`, `pattern`, `minimum`, `minProperties`, `oneOf`, `anyOf`, `allOf`, `not`, `if`, `then`, and `else`. References are limited to local `#/definitions/...` targets with no assertion siblings; external, unresolved, escaping, and circular references fail as shipped-resource errors.

## Task Commits

Each task followed RED then GREEN:

1. **Task 1: Validate one static audit report through the public CLI** — `33476d9` (RED), `b1f38d2` (GREEN)
2. **Task 2: Enforce three finding branches and six ledger states** — `f7110c7` (RED), `3f96969` (GREEN)
3. **Task 3: Reject malformed input and unsupported schema changes** — `74cd872` (RED), `53a5f57` (GREEN)

## Files Created/Modified

- `skills/owasp-security-audit/assets/schemas/findings.schema.json` — report envelope and closed verdict branches.
- `skills/owasp-security-audit/assets/schemas/coverage-ledger.schema.json` — six-state coverage ledger contract.
- `skills/owasp-security-audit/scripts/validate_findings.py` — bounded loader, fail-closed Draft-07 subset interpreter, and CLI.
- `tests/test_validate_findings.py` — tracer, branch matrix, hostile-input, schema mutation, and exit-code tests.

## Decisions Made

- Direct schema consumers must apply both schema files; the CLI does this automatically and no cross-file `$ref` is used.
- A zero-findings report is valid only with a real declared standard and nonempty accounted coverage; an empty scope is invalid.
- Diagnostics identify paths and rules but never include attacker-controlled report or source values.

## TDD Evidence

- Task 1 RED: the public CLI test failed because the validator did not yet exist; `RED_EVIDENCE_OK` confirmed the target assertion.
- Task 2 RED: the needs-validation branch test failed against the confirmed-only tracer schema; `RED_EVIDENCE_OK` confirmed the target assertion.
- Task 3 RED: an unsupported keyword in an unused definition was silently accepted; `RED_EVIDENCE_OK` confirmed the fail-closed target assertion.

## Deviations from Plan

None - plan executed exactly as written.

## Issues Encountered

None.

## User Setup Required

None - no external services or dependencies were added.

## Next Phase Readiness

Plan 13-02 can layer OWASP/CWE membership, category cardinality, cross-record links, and rooted evidence checks on the validated structural contract.

## Self-Check: PASSED

- All four declared files exist.
- Six plan commits are reachable from `HEAD` after the recorded plan base.
- `python3 -B -m unittest tests.test_validate_findings -v`: 18 passed.
- `python3 -B -m unittest discover`: 451 passed.
- Skill lint, edition consistency, and version drift guards pass.
- `SKILL.md`, `benchmark/score.py`, and `benchmark/prompts/harness-wrapper.md` are byte-identical to plan start.

---
*Phase: 13-findings-coverage-contract*
*Completed: 2026-12-01*
