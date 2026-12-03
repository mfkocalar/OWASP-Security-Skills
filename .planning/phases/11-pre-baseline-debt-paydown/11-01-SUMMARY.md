---
phase: 11-pre-baseline-debt-paydown
plan: 01
subsystem: asvs-reference
tags: [asvs, owasp, oauth, oidc, webrtc, unittest, reference-content]
status: complete

requires:
  - phase: 08-asvs-5-0-0-v-series-remap
    provides: asvs.md with V1-V9 and V11-V16 enumerated and V10/V17 left compact
provides:
  - asvs.md with all 345 ASVS 5.0.0 requirements as versioned bullets at their CSV levels
  - tests/test_asvs_chapters.py offline per-chapter, per-level count test
  - ASVS retrieval date 2026-11-14 in asvs.md, README.md and owasp-urls.json
  - Phase 8 IN-01 and IN-02 fixed in named commits
affects: [11-02, 11-03, 12-benchmark-harness, 14-baseline-measurement]

actuals:
  tokens: 3790
  tasks: 3
  commits: 5

plan_head_before: 8f44d10978646426b1005d2dc6282923f85befdd
plan_head_after: d19e8b737083da4f3fdb019b2a67a0025c444936

tech-stack:
  added: []
  patterns:
    - "Named-value gate: every acronym, quoted literal, number and attack class a CSV row states must appear in its bullet"
    - "Untrusted-source handling: pinned sha256, fresh directory, python3 -I parsing"

key-files:
  created:
    - tests/test_asvs_chapters.py
  modified:
    - skills/owasp-security-audit/references/asvs.md
    - skills/owasp-security-audit/references/owasp-urls.json
    - README.md

key-decisions:
  - "V10 and V17 bullets are paraphrases, not copies; 12-word verbatim runs were reworded until the gate was clean"
  - "Retrieval date 2026-11-14 equals the execution date, so no date substitution was needed"

requirements-completed: [DEBT-01, DEBT-03]

duration: 8 min
completed: 2026-11-14
---

# Phase 11 Plan 01: ASVS V10 and V17 enumeration (DEBT-01) plus the two asvs.md nits Summary

All 48 ASVS 5.0.0 V10 (OAuth and OIDC) and V17 (WebRTC) requirements are now versioned `v5.0.0-X.Y.Z` bullets at their pinned-CSV levels, so asvs.md cites 345 of 345 requirements, guarded by a new offline unittest and two Phase 8 wording nits fixed.

## Performance

- **Duration:** 8 min
- **Tasks:** 3 (tracer, auto, auto tdd)
- **Files:** 4 (1 created, 3 modified)

## Accomplishments

- V17 (12 requirements: 7 L2, 5 L3, no L1 heading) enumerated by the tracer task, with the step-3 reminder in "Using this chapter-by-chapter" now naming both V16 and V17 as having no L1 requirements.
- V10 (36 requirements: 5 L1, 24 L2, 7 L3) enumerated in numeric order, with 10.4.10 and 10.4.11 after 10.4.9.
- ASVS retrieval date moved to 2026-11-14 in exactly three places (asvs.md banner, README `OWASP ASVS` row, owasp-urls.json `ASVS.retrieval_date`); the ten LLM entries and the README LLM row stay at 2026-10-04.
- `tests/test_asvs_chapters.py` pins the L1/L2/L3 counts of all 17 chapters and the 345 total, checks IDs are unique and in their own chapter, and fails on a copy of asvs.md with the 17.2.8 bullet removed.
- Phase 8 IN-01 (L1+L2 share now "about three quarters (253 of 345)") and IN-02 (11.2.2 and 14.3.1 re-wrapped to 80 columns, words unchanged) fixed.

## Commits

| Task | SHA | Subject |
|------|-----|---------|
| 1 | 12e0d4166f244040a1735a725101e3f1c119a9ed | feat(11-01): enumerate ASVS V17 WebRTC and re-date the ASVS retrieval (v1.1 Phase 8 WR-01) |
| 2 | d46b2ca5b60c57823677880285e1d71266074e2d | feat(11-01): enumerate ASVS V10 OAuth and OIDC requirements (v1.1 Phase 8 WR-01) |
| 3 | bcea8b46cef982187ddbc73224a48c3ac65d2233 | test(11-01): add offline ASVS chapter and level count test |
| 3 | 38476b8775b06a67e9ecd9addc89f4ab31a82700 | fix(11-01): state the ASVS L1+L2 share as three quarters (Phase 8 IN-01) |
| 3 | d19e8b737083da4f3fdb019b2a67a0025c444936 | fix(11-01): re-wrap two overlong ASVS bullets (Phase 8 IN-02) |

Plan 02's nit-disposition table cites `38476b8775b06a67e9ecd9addc89f4ab31a82700` for Phase 8 IN-01 and `d19e8b737083da4f3fdb019b2a67a0025c444936` for Phase 8 IN-02.

## Verified sources

Retrieval date used: 2026-11-14 (same as the plan). Pinned commit `2b300716ebbef654788d0a14d6c878cecc70c2e9`. All four sha256 values matched on download (`shasum -a 256 -c` printed OK for each):

- `docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv`: `98c8fe911b9edb403af8ee05d3ce8201ecac2659e313b053890a62847cdcf680`
- `en/0x19-V10-OAuth-and-OIDC.md`: `2da443986ba40987bd0908bbd7da2372ab0d777701cc590f4eb0fdad6ae804ed`
- `en/0x26-V17-WebRTC.md`: `29a55aed304efc92f6bf827aeee3323671d0521ddab823f8e6265018ce0ff2c0`
- `mappings/mapping_v5.0.0_to_v4.0.3.yml`: `d92aafd2410526f6e62666cbb12bb4ae170c54de5021fd48bf0f481af955207f`

The files were downloaded into a fresh directory, parsed only with `python3 -I -c`, and never executed or imported.

## Gate results

- ASVS gate (empty skip argument): `asvs gate OK`. With skip `"10"` at Task 1: `asvs gate OK`.
- Order check on `10,17`: `order OK`. Named-value check on `10,17`: `named values OK` (223 tokens across 48 rows).
- `check_edition_consistency.py`, `lint_skill_md.py`, `check_version_drift.py`: `RESULT: PASS`. `python3 -B -m unittest discover`: `OK` (5 tests).
- Bullet lines over 80 columns: 2 after Task 1 (the two Phase 8 IN-02 lines), 0 after Task 3. Line 3 still carries `CC BY-SA 4.0`. Format-character scan over asvs.md, README.md, owasp-urls.json and the new test: none.
- Mutation check: the test exits non-zero on a copy of asvs.md without the `v5.0.0-17.2.8` bullet.
- Task 1 diff of asvs.md removed only the banner `Retrieved` line, the two-line V17 closing paragraph and the one step-3 line.

## Paraphrases reworded to pass the verbatim check

The first V10 draft tripped the 12-word verbatim check on three bullets (five runs); the gate printed `verbatim 12-word run` lines for them and they were reworded to a different clause order or different verbs:

- `v5.0.0-10.5.1` (relying-party and ID Token replay sentence)
- `v5.0.0-10.4.14` (sender-constrained Proof-of-Possession sentence)
- `v5.0.0-10.5.5` (logout token claims sentence)

Before the first gate run, about a dozen other drafts were reworded while writing, after a manual 12-word comparison, among them 10.4.1, 10.4.2, 10.4.6, 10.4.7, 10.4.10, 10.4.15, 10.4.16, 10.6.1 and 10.7.2. No bullet needed rewording for the shared-content-word check. The end-of-phase human check still has to read 10.4.1 to 10.4.5, 10.3.5, 10.5.5 and 17.2.1 for meaning.

## Deviations from Plan

None - plan executed exactly as written. Task 3 was committed GREEN directly because the RED state (test failing on chapters 10 and 17) was proven at planning time against HEAD and cannot be reproduced after Tasks 1-2 by design. The Task 1 bullet-width check expects a count of 2, which was true at that commit and is 0 after Task 3 by design.

## Known Stubs

None.

## Threat Flags

None. No new network endpoint, auth path or trust boundary was added; the work edits reference text and one stdlib test.

## Issues Encountered

None. REQUIREMENTS.md and the phase row in ROADMAP.md were deliberately left untouched (DEBT-01 and DEBT-03 are reconciled by hand after phase verification).

## Next Phase Readiness

Ready for 11-02. The tree is clean at the planning-only commit that follows this summary, which is Plan 02's precondition.

## Self-Check: PASSED

- All five commit SHAs above are ancestors of HEAD.
- `tests/test_asvs_chapters.py` exists; asvs.md, README.md and owasp-urls.json carry the 2026-11-14 date.
