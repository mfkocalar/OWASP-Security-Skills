---
phase: 13-findings-coverage-contract
plan: "02"
subsystem: validation
tags: [owasp, asvs, cwe-5.0, coverage-ledger, safe-file-io]

requires:
  - phase: 13-01
    provides: closed report schemas and bounded structural validator
provides:
  - Pinned local OWASP, ASVS, and CWE semantic validation
  - Exact per-standard category accounting and cross-record link checks
  - Root-confined no-follow evidence verification with bounded reads
affects: [13-03-contract-sync, 15-audit-core-integration]

actuals:
  tokens: 12986
  tasks: 3
  commits: 6
commits: 6
plan_head_before: 36b6f8fb69f30812540144a363b191d299613c20
plan_head_after: f1701fe09c8edac81a4ba66371f18b93fb37a262

tech-stack:
  added: []
  patterns:
    - shipped policy resources resolved relative to the installed skill
    - component-wise path containment and no-follow dir-fd evidence reads
    - semantic diagnostics use stable codes without echoing report content

key-files:
  created:
    - skills/owasp-security-audit/assets/cwe-policy.json
    - tests/test_validate_findings_semantics.py
  modified:
    - skills/owasp-security-audit/scripts/validate_findings.py
    - tests/test_validate_findings.py

key-decisions:
  - "The skill ships only CWE 5.0 policy metadata and the complete denied/discouraged reason map; unknown well-formed CWE IDs remain usable."
  - "Coverage completeness is exact for every declared family, with ASVS reduced to chapters V1 through V17 while findings retain requirement-level IDs."
  - "Evidence reads open every path component relative to an opened root with no-follow flags and never expose source values in diagnostics."

patterns-established:
  - "Semantic order: policy membership, lexical path safety, ledger consistency, then optional rooted evidence reads."
  - "Filesystem failures caused by report references are validation errors; an unusable explicit root is an operational exit-2 error."

requirements-completed: [CTR-03, CTR-04]

coverage:
  - id: D1
    description: "Findings are checked offline against pinned OWASP/ASVS membership and CWE 5.0 policy, with confined optional source-line verification."
    requirement: CTR-03
    verification:
      - kind: integration
        ref: "python3 -B -m unittest tests.test_validate_findings_semantics.PolicyTests tests.test_validate_findings_semantics.EvidenceTests -v"
        status: pass
    human_judgment: false
  - id: D2
    description: "Each declared standard has exactly one ledger unit per category, with valid paths and finding links."
    requirement: CTR-04
    verification:
      - kind: unit
        ref: "tests/test_validate_findings_semantics.py#LedgerTests"
        status: pass
    human_judgment: false

duration: 9min
completed: 2026-12-01
status: complete
---

# Phase 13 Plan 02: Semantic Validation Summary

**Offline policy, complete-ledger, and root-confined evidence checks now make structurally valid audit reports semantically trustworthy.**

## Performance

- **Duration:** 9 min
- **Started:** 2026-12-01T13:33:33Z
- **Completed:** 2026-12-01T13:41:55Z
- **Tasks:** 3
- **Files modified:** 4

## Accomplishments

- Shipped a standalone CWE 5.0 policy asset and exact OWASP/ASVS membership checks without runtime network access.
- Enforced exact standard-category ledgers, unique identifiers, path-scoped findings, and consistent finding references.
- Added bounded no-follow source reads that reject traversal, symlinks, special files, oversized files, wrong lines, and fabricated quotes.
- Passed 38 validator tests, the 471-test offline suite, and all repository guards.

## Task Commits

Each task used RED then GREEN commits:

1. **Validate one audit against shipped OWASP and CWE resources** — `ac2c090`, `7e888b4`
2. **Enforce complete ledger categories and consistent finding references** — `db2f732`, `d5f4ef6`
3. **Verify cited evidence without allowing filesystem escape** — `bdf4370`, `f1701fe`

## Files Created/Modified

- `skills/owasp-security-audit/assets/cwe-policy.json` — compact pinned CWE 5.0 reason mapping.
- `skills/owasp-security-audit/scripts/validate_findings.py` — semantic, ledger, path, and evidence validation.
- `tests/test_validate_findings_semantics.py` — policy, standalone-install, ledger, and filesystem attack vectors.
- `tests/test_validate_findings.py` — keeps the six structural state vectors fully category-accounted under semantic validation.

## Decisions Made

- Discouraged CWE IDs warn but remain valid; deprecated and prohibited IDs fail.
- `--root` reads are optional, but the safe repo-relative lexical policy applies even without a root.
- A null finding line may cite a concrete supporting evidence line without inventing a finding location.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 1 - Regression] Kept structural ledger-state vectors semantically complete**
- **Found during:** Task 2 full validator regression run
- **Issue:** The existing six-state structural test replaced the full ledger with one unit, contradicting Plan 13-01's stated forward-compatible fixture design once exact semantic accounting became active.
- **Fix:** Replaced only the A01 unit in the already complete ten-category vector.
- **Files modified:** `tests/test_validate_findings.py`
- **Verification:** All 38 validator tests and 471 repository tests pass.
- **Committed in:** `d5f4ef6`

---

**Total deviations:** 1 auto-fixed regression.
**Impact on plan:** The correction is test-only and preserves the Phase 13 contract; no product scope was added.

## Issues Encountered

- A first ASVS chapter reduction split the versioned ID at the wrong hyphen boundary; fixed before the Task 2 GREEN commit and covered by the multi-standard golden vector.

## TDD Gate Compliance

- Task 1: RED `ac2c090` → GREEN `7e888b4`
- Task 2: RED `db2f732` → GREEN `d5f4ef6`
- Task 3: RED `bdf4370` → GREEN `f1701fe`

## User Setup Required

None — all resources ship inside the standalone skill and validation is offline.

## Next Phase Readiness

- Plan 13-03 can now project validated scoreable findings into the unchanged Phase 12 scorer and lock contract/reference drift.
- No blockers remain.

## Self-Check: PASSED

- Created policy and semantic-test files exist.
- Six plan commits are reachable from `HEAD`.
- Validator tests, full suite, skill lint, edition consistency, and version drift all pass.
- Benchmark policy, both skill prompts, scorer, and wrapper are unchanged.

---
*Phase: 13-findings-coverage-contract*
*Completed: 2026-12-01*
