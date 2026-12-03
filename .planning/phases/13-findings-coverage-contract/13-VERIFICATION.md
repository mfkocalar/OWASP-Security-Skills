---
phase: 13-findings-coverage-contract
verified: 2026-12-01T14:28:08Z
status: passed
score: 5/5 must-haves verified
covered_files:
  - .planning/phases/13-findings-coverage-contract/13-01-PLAN.md
  - .planning/phases/13-findings-coverage-contract/13-01-SUMMARY.md
  - .planning/phases/13-findings-coverage-contract/13-02-PLAN.md
  - .planning/phases/13-findings-coverage-contract/13-02-SUMMARY.md
  - .planning/phases/13-findings-coverage-contract/13-03-PLAN.md
  - .planning/phases/13-findings-coverage-contract/13-03-SUMMARY.md
  - benchmark/cwe-policy.json
  - benchmark/score.py
  - scripts/check_output_contract.py
  - skills/owasp-security-audit/SKILL.md
  - skills/owasp-security-audit/assets/cwe-policy.json
  - skills/owasp-security-audit/assets/schemas/coverage-ledger.schema.json
  - skills/owasp-security-audit/assets/schemas/findings.schema.json
  - skills/owasp-security-audit/references/asvs.md
  - skills/owasp-security-audit/references/output-contract.md
  - skills/owasp-security-audit/references/owasp-urls.json
  - skills/owasp-security-audit/references/sarif-mapping.md
  - skills/owasp-security-audit/scripts/validate_findings.py
  - tests/test_output_contract.py
  - tests/test_validate_findings.py
  - tests/test_validate_findings_semantics.py
covered_digest: "v4:sha256:ebfa8a8d32d269f7443ac543be6db0889254426af215fb324470d6660ffd75ba"
behavior_unverified: 0
overrides_applied: 0
decision_coverage:
  honored: 0
  total: 0
  not_honored: []
---

# Phase 13: Findings & Coverage Contract Verification Report

**Phase Goal:** Any auditor's output can be checked mechanically. A findings document either passes the stdlib validator against the shipped draft-07 schemas and the repo's own OWASP and CWE policy, or fails with a specific reason.
**Verified:** 2026-12-01T14:28:08Z
**Status:** passed
**Re-verification:** No — initial goal-backward verification

## Goal Achievement

### Observable Truths

| # | Truth | Status | Evidence |
|---|---|---|---|
| 1 | Both shipped schemas are draft-07, define three closed finding branches and six ledger states, and golden/negative documents receive the expected verdict. | ✓ VERIFIED | The schemas declare draft-07 and close their objects. `ContractBranchTests`, `TracerTests`, and the standalone-copy test exercise all three finding branches, all six ledger states, independent coverage-schema application, and required/forbidden fields. The focused run passed all 52 tests. |
| 2 | The stdlib CLI fails closed on malformed or excessive JSON, unsupported schema constructs, strict numeric edge cases, and exposes exit codes 0/1/2. | ✓ VERIFIED | `validate_findings.py` bounds input to 2 MiB and depth 48, rejects duplicate keys, non-finite numbers, booleans as integers, unsupported keywords and unsafe refs before instance validation. `LoaderAndSchemaTests` passed, including explicit 0/1/2 exit assertions. |
| 3 | OWASP/ASVS/CWE policy, path safety, candidate links, and optional rooted evidence are enforced with specific diagnostics. | ✓ VERIFIED | `PolicyTests`, `LedgerTests`, and `EvidenceTests` passed. They cover unknown OWASP, malformed/unknown ASVS, deprecated/prohibited and discouraged CWE behavior, duplicate IDs, traversal/absolute paths, dangling links, exact-line quote failures, symlink/special-file rejection, and operational root errors. |
| 4 | Every declared standard has exactly one ledger unit per category, ASVS is accounted by V1–V17, and non-contract statuses such as secure/pass/clean are rejected. | ✓ VERIFIED | `validate_ledger_semantics` derives the expected pair set from shipped OWASP data (ASVS V1–V17) and compares it exactly with ledger pairs. Missing, surplus, duplicate, multi-standard, and unsupported-state vectors passed their expected assertions. |
| 5 | Validated scoreable findings project to the live five-field scorer, contract drift is rejected, and every schema field has one honest SARIF disposition. | ✓ VERIFIED | `ProfileTests` loads `benchmark/score.py` and exercises its live `FINDING_FIELDS`, `STATUSES`, extractor and rejected-record refusal. `SyncTests` mutate schema enums/required fields, reference declarations and skill severity prose. `SarifMappingTests` proves one row for each of 47 schema-derived fields and checks verdict-safe dispositions. The independent guard returned `RESULT: PASS`. |

**Score:** 5/5 truths verified (0 present but behavior-unverified)

### Post-review Fix Verification

| Fix | Verified implementation | Regression evidence | Status |
|---|---|---|---|
| `c8bee52` — warning saturation | `validate_policy_semantics` maintains independent 50-item budgets for errors and warnings. | `test_warning_saturation_cannot_hide_a_later_error` fills 50 warning slots, then proves a later malformed CWE still returns exit 1 with `semantic.cwe`. | ✓ VERIFIED |
| `6c89ac6` — candidate linkage | Only category/path-valid links from `candidate` units populate `candidate_linked_ids`; every finding is then required in that set. | `test_every_finding_requires_a_matching_candidate_link` rejects an unlinked finding and a link from the wrong unit; prose and fixtures match the rule. | ✓ VERIFIED |
| `91685aa` — portable exact ID regex | The public schema uses `^F-[0-9]{3,}$(?![\\s\\S])`; semantic validation also applies `re.fullmatch`. | The Node/ECMAScript compatibility test ran (not skipped) and accepted only `F-001`, rejecting embedded, prefixed/suffixed, LF and CR variants. | ✓ VERIFIED |

### Required Artifacts

| Artifact | Expected | Status | Details |
|---|---|---|---|
| `skills/owasp-security-audit/assets/schemas/findings.schema.json` | Draft-07 envelope and three verdict branches | ✓ VERIFIED | Exists, substantive, closed, consumed by the validator and guard. |
| `skills/owasp-security-audit/assets/schemas/coverage-ledger.schema.json` | Draft-07 ledger and six state rules | ✓ VERIFIED | Exists, substantive, separately applied by the CLI, and drift-guarded. |
| `skills/owasp-security-audit/scripts/validate_findings.py` | Bounded stdlib structural and semantic CLI | ✓ VERIFIED | 823-line implementation; resolves shipped resources relative to `__file__`; exercised through subprocess tests and standalone copies. |
| `skills/owasp-security-audit/assets/cwe-policy.json` | Installed CWE 5.0 policy | ✓ VERIFIED | Loaded by the CLI; equality with the pinned benchmark policy is tested. |
| `tests/test_validate_findings_semantics.py` | Policy, ledger and evidence vectors | ✓ VERIFIED | Active behavior-level assertions; both platform-conditional tests ran in this environment. |
| `scripts/check_output_contract.py` | Bidirectional schema/reference/skill drift guard | ✓ VERIFIED | Derives contract-bearing declarations from schemas; baseline and mutation tests pass. |
| `skills/owasp-security-audit/references/output-contract.md` | Canonical usage and field semantics | ✓ VERIFIED | Contains machine-readable declarations, CLI/exit contract, candidate-link rule and scorer projection guidance. |
| `skills/owasp-security-audit/references/sarif-mapping.md` | Complete SARIF 2.1.0 disposition | ✓ VERIFIED | Documentation-only mapping has one tested row per schema-derived field and keeps unconfirmed/rejected records from appearing as failures. |

The GSD artifact query passed all 8 declared artifacts. No artifact is stubbed or orphaned.

### Key Link Verification

| From | To | Via | Status | Details |
|---|---|---|---|---|
| `validate_findings.py` | `assets/schemas/findings.schema.json` and `coverage-ledger.schema.json` | `SKILL_ROOT`/`SCHEMA_DIR`, `_read_bounded_json`, `inspect_schema`, then `validate_report` | ✓ WIRED | The generic key-link query cannot see the composed path because the full target string is not a source literal; manual trace and subprocess behavior prove both schemas are loaded and applied independently. |
| `validate_findings.py` | `references/owasp-urls.json`, `references/asvs.md`, `assets/cwe-policy.json` | `_load_semantic_resources` → policy, ledger and evidence semantic checks | ✓ WIRED | The resources feed exact edition/category membership and CWE dispositions; standalone-copy and policy-equality tests pass. The generic query has the same composed-path false negative. |
| `tests/test_output_contract.py` | `benchmark/score.py` | Dynamic import plus live `FINDING_FIELDS`, `STATUSES`, `extract_findings` and `validate_findings` | ✓ WIRED | GSD key-link query verified this link; behavior tests exercise both accepted projections and rejected exclusion. |

### Data-Flow Trace (Level 4)

| Artifact | Data variable | Source | Produces real data | Status |
|---|---|---|---|---|
| Validator CLI | `report` | Bounded bytes from the user-supplied JSON file | Yes — structural, semantic, ledger, path and evidence diagnostics drive `valid` and exit 0/1/2. | ✓ FLOWING |
| Semantic policy | `index`, `reasons`, `asvs_ids` | Shipped OWASP index, ASVS reference and CWE policy | Yes — exact membership/category sets and warning/error dispositions feed validation. | ✓ FLOWING |
| Rooted evidence | `lines` | Bounded no-follow reads below the opened `--root` directory | Yes — cited line existence and verbatim quote checks feed specific evidence diagnostics. | ✓ FLOWING |
| Scorer projection | `projected` | Confirmed and needs-validation findings from a CLI-validated full report | Yes — the actual scorer extractor returns the five-field records; rejected input is refused. | ✓ FLOWING |
| Contract guard | `actual` / `declared` | Live schemas, canonical declaration block and current skill severity prose | Yes — first-difference output and exit 1 expose mutations; baseline exits 0. | ✓ FLOWING |

### Behavioral Spot-Checks

| Behavior | Command | Result | Status |
|---|---|---|---|
| Full Phase 13 structural, semantic, scorer, drift and SARIF behavior | `python3 -B -m unittest tests.test_validate_findings tests.test_validate_findings_semantics tests.test_output_contract -v` | 52 tests passed in 3.812s; no skips. | ✓ PASS |
| Schema/reference/skill contract sync | `python3 -B scripts/check_output_contract.py --format text` | Three checks passed; `RESULT: PASS`. | ✓ PASS |
| Repository packaging and standard/version guards | `lint_skill_md.py`, `check_edition_consistency.py`, `check_version_drift.py` | All checks passed. | ✓ PASS |

### Probe Execution

N/A — no probe script is declared or implied for this schema/validator phase. The public CLI is exercised through subprocess behavior tests instead.

### Requirements Coverage

| Requirement | Source plan | Description | Status | Evidence |
|---|---|---|---|---|
| CTR-01 | 13-01 | Three closed finding branches, six ledger states, separate severity/confidence | ✓ SATISFIED | Draft-07 schemas plus branch/state matrix tests. |
| CTR-02 | 13-01 | Bounded, fail-closed stdlib validator with exit 0/1/2 | ✓ SATISFIED | Loader/schema tests and standalone CLI trace. |
| CTR-03 | 13-02 | OWASP/ASVS/CWE semantics, safe paths and rooted evidence checks | ✓ SATISFIED | Policy and evidence behavior tests against shipped resources. |
| CTR-04 | 13-02 | Exact category ledger and restricted status vocabulary | ✓ SATISFIED | Exact set comparison and missing/surplus/unsupported vectors. |
| CTR-05 | 13-03 | Drift guard and five-field live scorer projection | ✓ SATISFIED | Mutation tests, live scorer import, and independent guard pass. |
| CTR-06 | 13-03 | Field-by-field SARIF 2.1.0 mapping | ✓ SATISFIED | Schema-derived 47-row completeness test and direct semantic review. |

All six Phase 13 requirements appear in plan frontmatter and in `.planning/REQUIREMENTS.md`; no Phase 13 requirement is orphaned.

### Decision Coverage

No `13-CONTEXT.md` exists, so the non-blocking decision-coverage gate skipped with “nothing to check” (0/0).

### Test Quality Audit

| Test file | Linked requirements | Active | Skipped in run | Circular | Assertion level | Verdict |
|---|---|---:|---:|---|---|---|
| `tests/test_validate_findings.py` | CTR-01, CTR-02 | 19 | 0 | No | Behavioral subprocess + exact diagnostic/exit values | ✓ STRONG |
| `tests/test_validate_findings_semantics.py` | CTR-03, CTR-04 | 22 | 0 | No | Behavioral subprocess, policy equality, filesystem attack vectors | ✓ STRONG |
| `tests/test_output_contract.py` | CTR-05, CTR-06 | 11 | 0 | No | Live consumer integration, mutation failure, exact field-set equality | ✓ STRONG |

Temporary writes create test reports, copied schemas, evidence fixtures and deliberate mutations. They do not generate committed expected outputs from the system under test, so they are not circular fixtures.

### Anti-Patterns Found

| File | Line | Pattern | Severity | Impact |
|---|---:|---|---|---|
| — | — | No unreferenced `TBD`/`FIXME`/`XXX`, placeholder implementations, console-only handlers or user-visible hardcoded empty data in the Phase 13 scope. | — | None |

The empty containers found by the mechanical scan are local accumulators or deliberate negative-test fixtures, not production stubs. `git diff --check` is clean for the phase implementation files.

### Human Verification Required

N/A — infrastructure/foundation phase with no user-facing UI or external service. Every acceptance criterion is exercised programmatically, including runtime behavior and the two documentation semantics called out in `13-VALIDATION.md`.

### Gaps Summary

No gaps. The three prior critical review findings are closed in code and covered by active regression tests. No later-phase deferral is needed for Phase 13's own goal; Phase 15 consumes this contract but does not supply a missing Phase 13 behavior.

---

_Verified: 2026-12-01T14:28:08Z_
_Verifier: Codex (gsd-verifier)_
