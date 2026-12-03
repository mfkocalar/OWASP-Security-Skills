---
phase: "09"
slug: "maswe-companion-addition"
# status lifecycle: draft (seeded by plan-phase) → validated (set by validate-phase §6)
# audit-milestone §5.5 distinguishes NOT-VALIDATED (draft) from PARTIAL (validated + nyquist_compliant: false) (#2117)
status: draft
nyquist_compliant: false
wave_0_complete: false
created: "2026-10-31"
---

# Phase 09 — Validation Strategy

> Per-phase validation contract for feedback sampling during execution.

---

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | grep + `python3 -I` + existing `scripts/lint_skill_md.py` and `scripts/check_version_drift.py` |
| **Config file** | none |
| **Quick run command** | grep recipes from `09-RESEARCH.md` § Validation Architecture for the file the task touched |
| **Full suite command** | all grep recipes + `python3 -I scripts/lint_skill_md.py --format text skills/owasp-security-audit/SKILL.md` + `python3 -I scripts/check_version_drift.py --format text` |
| **Estimated runtime** | ~5 seconds |

---

## Sampling Rate

- **After every task commit:** Run the grep rows for the file touched by that task
- **After every plan wave:** Run the full suite
- **Before `/gsd-verify-work`:** Full suite must be green
- **Max feedback latency:** 5 seconds

---

## Per-Task Verification Map

Filled in by the planner/executor from the PLAN.md `<verify>` blocks. Source-of-truth commands
(with expected outputs) live in `09-RESEARCH.md` § "Phase Requirements -> Test Map":

| Requirement | Behavior | Test Type | Automated Command (abridged) | File Exists | Status |
|-------------|----------|-----------|------------------------------|-------------|--------|
| MASVS-01 | `## Related: MASWE` between Structure and How to apply, own Edition-verification banner, pipeline, 2026-08-17, v1.0.0, 78 weaknesses, 8 groups, URL, retrieval date | grep | `grep -c '^## Related: MASWE$' $M`; `grep -c '^\*\*Edition verification:\*\*' $M` (=2) | ✅ | ⬜ pending |
| MASVS-02 | 2-row `MASWE ID` table: MASWE-0001 → MASVS-STORAGE, MASWE-0026 → MASVS-NETWORK, exact titles | grep | `grep -c '^\| MASWE-00' $M` (=2) | ✅ | ⬜ pending |
| SC3 | MASVS 2.1.0 banner and eight `## MASVS-*` headers unchanged | grep/diff | `awk '/^## Structure/{exit} {print}' $M \| grep -ci MASWE` (=0); header diff vs baseline | ✅ | ⬜ pending |
| D-08 | owasp-urls.json valid with MASWE, MASWE-0001, MASWE-0026 (verified) | python | `python3 -I -c "import json; ..."` → `ok` | ✅ | ⬜ pending |
| D-09/D-10/D-11 | SKILL.md index + README row mention MASWE; frontmatter, SKILL-STRUCTURE.md, secure-coding-practices untouched | grep/git | see RESEARCH rows | ✅ | ⬜ pending |
| D-12 | "L3" gone from Structure intro only; four `**L3**` subheadings remain | grep | `grep -c '^\*\*L3\*\*' $M` (=4) | ✅ | ⬜ pending |

`M=skills/owasp-security-audit/references/masvs.md`

**Plan task map (09-01-PLAN.md).** The exact commands live in each task's `<verify>` block. All were rehearsed at planning time in a scratch clone: red at be25b3b where expected, green after the plan's edits.

| Task | Gates (in order) | Covers |
|------|------------------|--------|
| 09-01 T1 (tracer) | tracer gate, live gate, scope gate, lint/drift | MASVS-01, SC1, D-01..D-11 (MASWE-0001 path) |
| 09-01 T2 | ID gate, live gate, scope gate | MASVS-02, SC2, D-04, D-05, D-08 |
| 09-01 T3 (phase gate) | masvs.md byte-identity/intro gate, tracer, ID, live, scope, lint/drift | SC3, D-12, plus re-run of all of the above |

The manual-only row below is automated by the live gate, which re-fetches each per-ID page title and the latest MASWE release tag.

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky*

---

## Wave 0 Requirements

Existing infrastructure covers all phase requirements. Executor captures `grep '^## MASVS-' $M`
and the pre-`## Structure` banner region to the scratchpad before editing, as the diff baseline.

---

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| MASWE ID titles still match OWASP on commit day | MASVS-02 | Depends on live external pages | `curl -sL` each per-ID URL and confirm the `<title>` matches the cited title |

---

## Validation Sign-Off

- [ ] All tasks have `<automated>` verify or Wave 0 dependencies
- [ ] Sampling continuity: no 3 consecutive tasks without automated verify
- [ ] Wave 0 covers all MISSING references
- [ ] No watch-mode flags
- [ ] Feedback latency < 5s
- [ ] `nyquist_compliant: true` set in frontmatter

**Approval:** pending
