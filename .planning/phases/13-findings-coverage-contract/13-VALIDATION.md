---
phase: "13"
slug: "findings-coverage-contract"
# status lifecycle: draft (seeded by plan-phase) → validated (set by validate-phase)
status: validated
nyquist_compliant: true
wave_0_complete: true
created: "2026-12-01"
---

# Phase 13 — Validation Strategy

> Per-phase validation contract for feedback sampling during execution.

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | Python 3.9+ stdlib `unittest` plus repository guard scripts |
| **Config file** | none — discovery from the repository root |
| **Quick run command** | `python3 -B -m unittest tests.test_validate_findings tests.test_validate_findings_semantics tests.test_output_contract -v` |
| **Full suite command** | `python3 -B -m unittest discover` |
| **Estimated runtime** | under 30 seconds |

## Sampling Rate

- **After every task:** Run the named unittest class in that task's `<verify>` block.
- **After every plan:** Run all Phase 13 test modules plus the contract guard once it exists.
- **Before `/gsd-verify-work`:** Run the full unittest suite, both skill lints, edition/version guards, contract sync guard, and byte comparisons for the protected baseline-facing files.
- **Max feedback latency:** 30 seconds.

## Per-Task Verification Map

| Requirement | Behavior | Test Type | Automated Command | Status |
|-------------|----------|-----------|-------------------|--------|
| CTR-01 | Three verdict branches, non-vacuous scope, nonempty citations and six explained coverage states | schema + subprocess unit | `python3 -B -m unittest tests.test_validate_findings.ContractBranchTests -v` | ✅ green |
| CTR-02 | Bounded JSON, strict numerics, supported Draft-07 subset and exit codes 0/1/2 | subprocess unit | `python3 -B -m unittest tests.test_validate_findings -v` | ✅ green |
| CTR-03 | Pinned OWASP/ASVS/CWE semantics, cross-record references and safe optional evidence reads | semantic unit | `python3 -B -m unittest tests.test_validate_findings_semantics -v` | ✅ green |
| CTR-04 | Every category exactly once for each declared standard; missing/surplus/unknown units fail | semantic unit | `python3 -B -m unittest tests.test_validate_findings_semantics.LedgerTests -v` | ✅ green |
| CTR-05 | Live scorer projection and bidirectional contract drift detection | integration unit + guard | `python3 -B -m unittest tests.test_output_contract -v` and `python3 -B scripts/check_output_contract.py --format text` | ✅ green |
| CTR-06 | Every schema finding field has exactly one documented SARIF disposition | documentation completeness unit | `python3 -B -m unittest tests.test_output_contract -v` | ✅ green |

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky*

## Wave 0 Requirements

- [x] `tests/test_validate_findings.py` — structural, loader and CLI vectors.
- [x] `tests/test_validate_findings_semantics.py` — policy, ledger and evidence-root vectors.
- [x] `tests/test_output_contract.py` — scorer projection, drift mutations and SARIF completeness.

The execution plans create these tests before or alongside their implementations; no external service or package is required.

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| SARIF prose does not overstate rejected or needs-validation candidates | CTR-06 | semantic documentation judgment | Read each status row against SARIF `level`/`kind` guidance and confirm only confirmed findings can be presented as failures |
| Contract wording distinguishes category accounting from a security claim | CTR-01, CTR-04 | semantic documentation judgment | Confirm `complete` means the declared categories are all accounted for and does not imply every unit was reviewed or secure |

## Validation Sign-Off

- [x] Every planned task has an automated verify command.
- [x] No three consecutive tasks lack automated verification.
- [x] No watch-mode command is used.
- [x] Planned feedback latency is under 30 seconds.
- [x] Wave 0 test files exist and pass.
- [x] `nyquist_compliant: true` set after 49 Phase 13 tests and the 482-test repository suite passed.

**Approval:** validated 2026-12-01

## Validation Audit

| Metric | Count |
|---|---:|
| Gaps found | 0 |
| Resolved | 0 |
| Escalated | 0 |
