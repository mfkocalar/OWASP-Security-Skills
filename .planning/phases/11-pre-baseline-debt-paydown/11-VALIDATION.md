---
phase: "11"
slug: "pre-baseline-debt-paydown"
# status lifecycle: draft (seeded by plan-phase) → validated (set by validate-phase §6)
# audit-milestone §5.5 distinguishes NOT-VALIDATED (draft) from PARTIAL (validated + nyquist_compliant: false) (#2117)
status: validated
nyquist_compliant: true
wave_0_complete: true
created: "2026-11-14"
---

# Phase 11 — Validation Strategy

> Per-phase validation contract for feedback sampling during execution.

---

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | stdlib `unittest` (Python 3.x) plus repo guard scripts |
| **Config file** | none (discovery from repo root; `tests/__init__.py` present) |
| **Quick run command** | `python3 -B -m unittest discover` |
| **Full suite command** | `python3 -B scripts/lint_skill_md.py skills --format text && python3 -B scripts/check_edition_consistency.py --format text && python3 -B scripts/check_version_drift.py --format text && python3 -B -m unittest discover` |
| **Estimated runtime** | ~5 seconds |

---

## Sampling Rate

- **After every task commit:** Run `python3 -B -m unittest discover` plus the guard closest to the edited file (`check_edition_consistency.py` for asvs/README/masvs/llm/k8s/SKILL edits, `lint_skill_md.py skills` for SKILL.md edits)
- **After every plan wave:** Run the full suite command, plus the DEBT-01 ASVS count script after Plan 01
- **Before `/gsd-verify-work`:** Full suite must be green at the closing commit, clean-clone unittest green, baseline SHA recorded
- **Max feedback latency:** 10 seconds

---

## Per-Task Verification Map

Filled in by the planner/executor per task; requirement-level map from RESEARCH.md:

| Requirement | Behavior | Test Type | Automated Command | Status |
|-------------|----------|-----------|-------------------|--------|
| DEBT-01 | 345 `v5.0.0-` IDs; per-chapter counts equal pinned CSV; correct level headings | script + unit | ASVS verify script (scratch) / `python3 -B -m unittest discover` | ✅ green (345 IDs; `tests/test_asvs_chapters.py` 3/3) |
| DEBT-01 | CC BY-SA 4.0 header kept | grep | `sed -n 3p skills/owasp-security-audit/references/asvs.md \| grep -F 'CC BY-SA 4.0'` | ✅ green |
| DEBT-01 | edition/date coherence | guard | `python3 -B scripts/check_edition_consistency.py --format text` | ✅ green |
| DEBT-02 | no end-to-end ASVS instruction; chapter mapping present | grep | `! grep -n "end-to-end" skills/owasp-security-audit/SKILL.md` | ✅ green (no match; chapter-scoped text at SKILL.md:43) |
| DEBT-02 | lint passes, description unchanged | guard | `python3 -B scripts/lint_skill_md.py skills --format text` | ✅ green |
| DEBT-03 | 9 nits each have a disposition | doc check | disposition table rows with resolvable SHA or reason | ✅ green (9/9 rows; all 9 cited SHAs resolve) |
| DEBT-04 | README tree, CONTRIBUTING, recipe pathspec list `tests/` | grep | `grep -n "tests/" README.md`; `grep -n "python3 -B -m unittest discover" CONTRIBUTING.md`; recipe pathspec in v1.1 10-03-SUMMARY lists `tests` | ✅ green |
| DEBT-04 / SC5 | suite passes from clean clone; baseline SHA recorded | clone + grep | clean-clone unittest; `grep -n "Baseline SHA: [0-9a-f]\{40\}" .planning/STATE.md` | ✅ green (fresh clone at 5c7f05e: unittest OK, 0 `__pycache__`) |

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky*

---

## Wave 0 Requirements

- [x] `tests/test_asvs_chapters.py` — optional offline per-chapter count guard for DEBT-01
- [x] ASVS verification script re-created in the scratch dir from RESEARCH.md (not committed)

*Existing infrastructure otherwise covers all phase requirements.*

---

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| Nit disposition wording is accurate | DEBT-03 | prose judgement | read the disposition table against the four v1.1 REVIEW.md files |
| V10/V17 paraphrases keep their CSV meaning | DEBT-01 | prose judgement | done: 11-UAT.md test 1 passed 2026-11-14 |

---

## Validation Sign-Off

- [x] All tasks have `<automated>` verify or Wave 0 dependencies
- [x] Sampling continuity: no 3 consecutive tasks without automated verify
- [x] Wave 0 covers all MISSING references
- [x] No watch-mode flags
- [x] Feedback latency < 10s
- [x] `nyquist_compliant: true` set in frontmatter

**Approval:** validated 2026-11-14

## Validation Audit 2026-11-14

| Metric | Count |
|---|---|
| Gaps found | 0 |
| Resolved | 0 |
| Escalated | 0 |
