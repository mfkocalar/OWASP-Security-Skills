---
phase: 08-asvs-5-0-0-v-series-remap
plan: 03
subsystem: docs
tags: [asvs, owasp, skill-description, readme, owasp-urls]

requires:
  - phase: 08-asvs-5-0-0-v-series-remap
    provides: asvs.md rebuilt on ASVS 5.0.0 V1-V17 with banner Retrieved 2026-10-04 and pinned commit (plan 08-01)
provides:
  - SKILL.md description and reference-index entry describing ASVS 5.0.0 V1-V17 numbering
  - Byte-identical docs/SKILL-STRUCTURE.md mirror of the description
  - README ASVS coverage row re-stamped and rewritten
  - owasp-urls.json _meta.asvs_5_0_0_source provenance note and re-stamped ASVS retrieval_date
affects: [phase-10-cross-edition-sweep]

actuals:
  tokens: 1200
  tasks: 2
  commits: 2

tech-stack:
  added: []
  patterns: ["two-sync-chain rule: value-citing chain (owasp-urls.json) and prose-restating chain (SKILL.md -> mirror -> index -> README) updated together"]

key-files:
  created: []
  modified:
    - skills/owasp-security-audit/SKILL.md
    - docs/SKILL-STRUCTURE.md
    - README.md
    - skills/owasp-security-audit/references/owasp-urls.json

key-decisions:
  - "README ASVS row describes the official mapping file without naming it, because its file name contains the previous edition's number and README.md must have zero hits for it; the file is named in asvs.md and owasp-urls.json"
  - "Retrieval date 2026-10-04 copied from the asvs.md banner, never typed independently"

requirements-completed: [ASVS-02]
plan_head_before: bfa9042175a0da214846fc39ada50eec4b212fcb
plan_head_after: 07c61346caf313a7fdb60b1333e274764fa500ce
commits: 2

coverage:
  - id: D1
    description: "SKILL.md description says ASVS 5.0.0 (V1-V17 chapter numbering); docs/SKILL-STRUCTURE.md quote is byte-identical"
    requirement: ASVS-02
    verification:
      - kind: other
        ref: "description gate python one-liner (task 1 verify) -> description OK, 767 chars; lint_skill_md.py and check_version_drift.py RESULT: PASS"
        status: pass
    human_judgment: false
  - id: D2
    description: "SKILL.md asvs.md index entry, README ASVS row and owasp-urls.json provenance note describe ASVS 5.0.0 numbering with zero previous-edition hits in the three prose files"
    requirement: ASVS-02
    verification:
      - kind: other
        ref: "task 2 gates: negative grep, prose sync (retrieval date 2026-10-04), scope gate, structure gate, ID gate"
        status: pass
    human_judgment: false

duration: 8min
completed: 2026-10-04
status: complete
---

# Phase 8 Plan 03: Prose sync to ASVS 5.0.0 Summary

**SKILL.md description and index, the byte-identical SKILL-STRUCTURE mirror, README's ASVS row and owasp-urls.json provenance all re-synced to the rebuilt ASVS 5.0.0 V1-V17 reference, with zero previous-edition hits in the three prose files.**

## Performance

- **Duration:** 8 min
- **Completed:** 2026-10-04T15:29:17Z
- **Tasks:** 2
- **Files modified:** 4

## Accomplishments
- Task 1 (tracer): the SKILL.md frontmatter description now reads `ASVS 5.0.0 (V1-V17 chapter numbering)`. The final description length is 767 characters (limit 1024, no angle brackets). docs/SKILL-STRUCTURE.md line 41 is byte-identical to it. Both linters print `RESULT: PASS`.
- Task 2: the SKILL.md `references/asvs.md` index entry names V1-V17 numbering, V6/V7/V8/V11/V13 anchors and the `v5.0.0-X.Y.Z` citation form, and no longer points at a disclosure note. README's ASVS row carries `retrieved 2026-10-04` and the new caveat. owasp-urls.json has `_meta.asvs_5_0_0_source` and ASVS `retrieval_date` 2026-10-04.
- Banner date D copied from the asvs.md banner: **2026-10-04**.
- Scope-gate output relative to 77daf9d: `scope OK {SKILL.md: 2 hunks, docs/SKILL-STRUCTURE.md: 1, README.md: 1, owasp-urls.json: 2}`. All changes sit on the allowed ASVS lines.
- The README row describes the official mapping file without naming it. The file name contains the previous edition's number, and README.md must keep zero hits for it (SC4); the file is named in asvs.md and owasp-urls.json.

## Task Commits

1. **Task 1: tracer, description clause and mirror** - `f6e1daf` (docs)
2. **Task 2: index entry, README row, owasp-urls.json, gate suite** - `07c6134` (docs)

**Plan metadata:** committed separately (docs: complete plan)

## Files Created/Modified
- `skills/owasp-security-audit/SKILL.md` - description clause (line 3) and asvs.md index bullet
- `docs/SKILL-STRUCTURE.md` - line 41 mirror of the description
- `README.md` - ASVS coverage row (line 41)
- `skills/owasp-security-audit/references/owasp-urls.json` - `_meta.asvs_5_0_0_source` and ASVS retrieval_date

## Decisions Made
- README names no mapping file (zero-hit rule, see above).
- Dates copied from the banner, not retyped.

## Deviations from Plan

None - plan executed exactly as written.

## Issues Encountered

None. The gate suite (negative greps, header diff, prose sync, scope, linters, structure, ID gate) was green on the first run after the edits.

## Known Stubs

None.

## User Setup Required

None - no external service configuration required.

## Next Phase Readiness
- Phase 8 prose surfaces are in sync with asvs.md. The `OWASP LLM Top 10 (2025)` wording and all other edition strings were left untouched for Phase 10.
- Requirements ASVS-01..03 and the phase itself are left for the orchestrator to mark after verification.

## Self-Check: PASSED

- Modified files exist; commits `f6e1daf` and `07c6134` exist in git log.
- All research V1-V10 gates re-run green after the final commit state.

---
*Phase: 08-asvs-5-0-0-v-series-remap*
*Completed: 2026-10-04*
