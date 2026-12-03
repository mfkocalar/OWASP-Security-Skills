---
phase: 09-maswe-companion-addition
plan: 01
subsystem: owasp-reference-content
tags: [owasp, maswe, masvs, mastg, citation-chain, mobile]

requires:
  - phase: 08-asvs-5-0-0-remap
    provides: edition-banner style and live-gate verification pattern for OWASP reference files
provides:
  - "`## Related: MASWE` section in masvs.md (MASVS -> MASWE -> MASTG pipeline, own MASWE v1.0.0 Edition-verification banner, 2-row ID table)"
  - "MASWE, MASWE-0001 and MASWE-0026 verified citation entries in owasp-urls.json"
  - "SKILL.md reference-index see-also and README MASVS-row companion note for MASWE v1.0.0"
  - "Structure intro reworded so verification levels point to the MAS Testing Profiles (MAS-L1, MAS-L2, MAS-R, MAS-P)"
affects: [10-final-drift-sweep]

actuals:
  tokens: 1800
  tasks: 3
  commits: 3
plan_head_before: e2b3a631a0e54c8f017fdf77745d0fdcf7b9f59d
commits: 3
plan_head_after: fd7935854eb53a268a3a2e5a78a8e5965616b999

tech-stack:
  added: []
  patterns:
    - "Companion project cited under its own banner and version, never folded into the MASVS edition"
    - "Every OWASP factual claim in new prose has a live source check in the verify gate"

key-files:
  created: []
  modified:
    - skills/owasp-security-audit/references/masvs.md
    - skills/owasp-security-audit/references/owasp-urls.json
    - skills/owasp-security-audit/SKILL.md
    - README.md

key-decisions:
  - "RUN_DATE is 2026-11-09 (the date Task 1's precondition fetched every cited fact), used in all five places instead of the plan's research-time 2026-10-31 examples"
  - "MASWE kept out of the MASVS banner, headers and anything above ## Structure; MASVS stays 2.1.0 (2024-01-18)"
  - "Renumbering sentence (beta-era IDs no longer apply), MASTG landing-page autolink and the tier-subheading clause were all kept as planned"

patterns-established:
  - "Plan gates extracted verbatim from the PLAN.md into scripts and run unchanged, so no transcription drift"

requirements-completed: [MASVS-01, MASVS-02]

duration: 9min
completed: 2026-11-09
status: complete
---

# Phase 9 Plan 01: MASWE Companion Addition Summary

**MASWE v1.0.0 added as a native-looking `## Related: MASWE` section in masvs.md (pipeline, own banner, MASWE-0001/MASWE-0026 table) and carried through owasp-urls.json, the SKILL.md index and the README MASVS row, with MASVS still cited at 2.1.0 and the Structure intro repointed from MASVS-native levels to the MAS Testing Profiles.**

## Performance

- **Duration:** about 9 min
- **Started:** 2026-11-09T16:10Z
- **Completed:** 2026-11-09T16:13Z
- **Tasks:** 3
- **Files modified:** 4

## Accomplishments

- masvs.md has one `## Related: MASWE` heading between `## Structure` and `## How to apply`. It explains MASVS -> MASWE -> MASTG, links the MASTG landing page, qualifies that MASTG does not yet test every weakness, and says MASWE is a separate project and not a MASVS edition.
- The section carries its own banner: MASWE v1.0.0, first stable release, tag `v1.0.0`, published 2026-08-17, 78 weaknesses (MASWE-0001 to MASWE-0078) across the same 8 MASVS groups, Retrieved 2026-11-09, closing with the one-time renumbering sentence.
- Fixed-width 85-column table with exactly two rows: MASWE-0001 / Sensitive Data Stored Unencrypted in Private Storage / MASVS-STORAGE, and MASWE-0026 / Network Traffic Not Encrypted / MASVS-NETWORK. Both titles were confirmed on each ID's own live OWASP page.
- owasp-urls.json gained `MASWE` (edition 1.0.0) plus `MASWE-0001` and `MASWE-0026` as the last three keys, all `verified`, with per-ID URLs and retrieval_date 2026-11-09.
- SKILL.md `references/masvs.md` index bullet keeps `OWASP MASVS v2.1.0` and adds a see-also for the Related: MASWE section. README MASVS row keeps column 2 byte-identical and adds a MASWE v1.0.0 companion note in the Scope cell.
- The `## Structure` intro no longer says MASVS has L1/L2/L3 levels. It says that since v2.0.0 the levels live in the MAS Testing Profiles (MAS-L1 Essential Security, MAS-L2 Advanced Security, MAS-R Resilient Security, MAS-P Baseline Privacy), and calls the per-group tier subheadings this skill's own checklist. Banner, headers, tier subheadings and group table are untouched.

## Task Commits

1. **Task 1: Tracer, MASWE-0001 end to end through masvs.md, owasp-urls.json, SKILL.md index, README row** - `d8f985f` (docs)
2. **Task 2: Add MASWE-0026 (MASVS-NETWORK) to table and owasp-urls.json** - `2a58767` (docs)
3. **Task 3: Reword Structure intro to MAS Testing Profiles (D-12)** - `fd79358` (docs)

**Plan metadata:** committed separately after this file (docs: complete plan).

## Precondition and live re-check (execution date 2026-11-09)

Task 1 precondition, run before any edit:

```
sources OK v1.0.0 2026-08-17 weaknesses 78 groups 8 fetched 2026-11-09
```

Seen live: MASWE-0001 title `Sensitive Data Stored Unencrypted in Private Storage`, MASWE-0026 title `Network Traffic Not Encrypted`, MASTG landing page title `OWASP MASTG`, latest MASWE release tag `v1.0.0`, published_at 2026-08-17, neither prerelease nor draft, notes say `first stable release`, 78 weaknesses across 8 MASVS group rows. **No D-07 discrepancy was found; no task was halted.**

## Phase gate output (Task 3, final state, all green)

| Gate | Output |
|------|--------|
| masvs.md structure gate | `masvs.md structure OK` |
| Tracer gate | `tracer OK, rows ['MASWE-0001', 'MASWE-0026'] date 2026-11-09` |
| ID gate | `IDs OK ['MASWE-0001', 'MASWE-0026'] date 2026-11-09` |
| Live gate | `live OK ['MASWE-0001', 'MASWE-0026'] v1.0.0 2026-08-17 weaknesses 78 groups 8 links 4 claims 9 profiles 4 retrieved 2026-11-09` |
| Scope gate | `scope OK, changed ['README.md', 'skills/owasp-security-audit/SKILL.md', 'skills/owasp-security-audit/references/masvs.md', 'skills/owasp-security-audit/references/owasp-urls.json']` |
| Linters | `RESULT: PASS` (lint_skill_md.py) and `RESULT: PASS` (check_version_drift.py) |

After Task 1 the live gate printed `links 3 claims 7 profiles 0`; after Task 2 the same with both IDs; after Task 3 `links 4 claims 9 profiles 4`, as the plan predicted.

## Files Created/Modified

- `skills/owasp-security-audit/references/masvs.md` - new `## Related: MASWE` section; reworded `## Structure` intro
- `skills/owasp-security-audit/references/owasp-urls.json` - three appended MASWE keys
- `skills/owasp-security-audit/SKILL.md` - see-also sentence in the masvs.md index bullet (now four lines)
- `README.md` - MASWE companion note in the OWASP MASVS row's Scope cell

## Decisions Made

- **Retrieval date 2026-11-09, not 2026-10-31.** The plan's checker revision 3 defines RUN_DATE as the date Task 1's precondition prints after `fetched`; the 2026-10-31 values in the plan text are research-time examples. RUN_DATE appears identically in the MASWE banner, the three owasp-urls.json retrieval_date fields and the README note, and the live gate accepted it as today's local date. No midnight rollover occurred, so no re-stamp was needed.
- The three plan-time discretionary items were kept as written, so the user can still strike any of them: the renumbering sentence ("IDs were renumbered once at v1.0.0 ... beta-era IDs no longer apply"), the tier-subheading clause in the Structure intro, and the MASTG landing-page autolink in the pipeline paragraph (checker revision 1). Striking the renumbering sentence also requires dropping it from the Task 3 gate's banner-closing check.
- OWASP-side inconsistency recorded from research: the v1.0.0 release notes also link a 2026-08-04 announcement URL that returns 404, so it is not cited anywhere.

## Deviations from Plan

None - plan executed exactly as written. (The retrieval-date substitution above is the plan's own RUN_DATE mechanism, not a deviation.)

## Issues Encountered

None. The tracer feedback gate was satisfied by re-running the tracer verify block after Task 1 (all four automated checks green) before starting Task 2.

## Known Stubs

None. No placeholder, empty-value or TODO content was added.

## Threat Flags

None. The phase adds only documentation and static JSON citation entries; no new network endpoints, auth paths or runtime surface.

## User Setup Required

None - no external service configuration required.

## Next Phase Readiness

- Phase 9 deliverables are in place and gate-verified; the orchestrator owns phase verification and completion writes.
- Phase 10 owns the remaining stale wording in other README rows, the SKILL.md frontmatter description and docs/SKILL-STRUCTURE.md mirror, and the deferred relabelling of the per-group L1/L2/L3 tier subheadings and the `MASVS-RESILIENCE (L3 / R)` header. Phase 10 must keep MASWE as a companion row, not a MASVS edition.

---
*Phase: 09-maswe-companion-addition*
*Completed: 2026-11-09*

## Self-Check: PASSED
