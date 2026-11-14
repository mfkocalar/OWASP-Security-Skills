---
phase: 11-pre-baseline-debt-paydown
plan: 02
subsystem: audit-skill-reading-guidance
tags: [asvs, skill-md, masvs, maswe, review-debt, owasp, reference-content]
status: complete

requires:
  - phase: 11-pre-baseline-debt-paydown
    provides: Plan 01 asvs.md enumeration and the Phase 8 IN-01 and IN-02 fixes
provides:
  - Audit SKILL.md compliance-review passage that maps code to ASVS V-chapters and reads only those
  - Four reference and wording nits fixed (Phase 6 IN-01, Phase 7 IN-03, Phase 9 IN-01, Phase 9 IN-02) plus Phase 9 IN-03 in SKILL.md and README.md
  - Nine-row DEBT-03 nit disposition table
affects: [11-03, 14-baseline-measurement]

actuals:
  tokens: 1900
  tasks: 3
  commits: 7

plan_head_before: 2583b20656bdefbdcd30837807ebb534c59d8988
plan_head_after: 1a3665f571623dee927334b1bf6381036efe33a7

tech-stack:
  added: []
  patterns:
    - "Nit-naming commits scoped to the nit's target file so a planning-only commit cannot satisfy the gate"

key-files:
  created: []
  modified:
    - skills/owasp-security-audit/SKILL.md
    - skills/owasp-security-audit/references/kubernetes-top10.md
    - skills/owasp-security-audit/references/llm.md
    - skills/owasp-security-audit/references/masvs.md
    - README.md
    - .planning/STATE.md

key-decisions:
  - "Phase 9 IN-01 attribution half closed with the reviewer's full conclusion quoted, not rewritten"
  - "Phase 7 IN-02 closed with a reason rather than realigning the vulnerable-patterns.md table"

requirements-completed: []

duration: 12 min
completed: 2026-11-14
---

# Phase 11 Plan 02: Chapter-scoped ASVS reading (DEBT-02) and the deferred wording nits (DEBT-03) Summary

The audit SKILL.md now tells the auditor to map code to ASVS V-chapters and read only those chapters instead of the whole 1,400-line asvs.md, with the frontmatter and docs mirror byte-identical, and all nine deferred v1.1 nits have a checkable disposition.

## Performance

- **Duration:** 12 min
- **Tasks:** 3 (tracer, auto, auto)
- **Files:** 6 modified (SKILL.md, three reference files, README.md, STATE.md), plus this SUMMARY

## Accomplishments

- The compliance-review passage (old lines 39-42) is an eight-line passage in a single hunk `@@ -39,4 +39,8 @@`. `end-to-end` count is 0 (was 1). Non-ASVS standards keep "read the whole reference file".
- SKILL.md lines 1-4 equal commit 37e457e and docs/SKILL-STRUCTURE.md has no diff against it. Lint reports the audit body at 423 lines (limit 500), and both `mirror-byte-identical` checks PASS.
- kubernetes-top10.md says K06 and K08 are net-new and described in the "New in 2025" table. llm.md's first LLM01 snippet carries the ASCII role-separation caveat.
- masvs.md presents MAS-L1, MAS-L2, MAS-R and MAS-P as the default profiles and names MAS-EUDIW as a specialized one, and a note under the MASWE table says MASWE-0001 also maps to MASVS-CRYPTO-2. Both facts were re-fetched from mas.owasp.org before writing.
- SKILL.md and README.md call MASWE a weakness enumeration and say the skill cites two of its 78 IDs. The README row keeps `retrieved 2026-11-09`.
- STATE.md Deferred Items rows for Phase 8 WR-01/02 and the wording nits point to Phase 11 Plans 01 and 02 and to this SUMMARY, marked pending phase verification.

## Commits

| Task | SHA | Subject |
|------|-----|---------|
| 1 | 4ec81515461190b14608887b36c788f573131120 | fix(11-02): scope ASVS reading in the audit skill to mapped V-chapters (v1.1 Phase 8 WR-02) |
| 2 | e56d792aced206a2162266f786ccac8d61f19910 | fix(11-02): note where 2025 K06 and K08 are described (Phase 6 IN-01) |
| 2 | e4b00b78492f3ca8fe5b7c295d22705014189a5d | fix(11-02): caveat the role-separated messages snippet (Phase 7 IN-03) |
| 2 | 840afdde85a24076e40ecb2fd2641c4af900ac4c | fix(11-02): present MAS default profiles as non-exhaustive (Phase 9 IN-01) |
| 2 | 65a717df1cc488500cb418a2ed0d3e4a7ddd6d92 | fix(11-02): note MASWE-0001's second MASVS group (Phase 9 IN-02) |
| 3 | 11469c4e64b49a05f6213057231d42aad5f0e183 | fix(11-02): call MASWE a weakness enumeration in SKILL.md and README (Phase 9 IN-03) |
| 3 | 1a3665f571623dee927334b1bf6381036efe33a7 | docs(11-02): record DEBT-03 nit dispositions |

`actuals.commits` is measured from the ledger base to `plan_head_after`, the last task commit. The separate `docs(11-02): complete plan summary` commit follows it.

## Nit dispositions (DEBT-03)

| Nit | Review finding | Disposition | Evidence |
|-----|----------------|-------------|----------|
| Phase 6 IN-01 | The "2025 category descriptions" table silently omits K06 and K08 without saying so | Fixed | e56d792: kubernetes-top10.md now says K06 and K08 are net-new in 2025 and described in the "New in 2025" table |
| Phase 7 IN-02 | LLM09 overlong unwrapped line, and the vulnerable-patterns.md index row is wider than the table and its codes are out of numeric order | Closed | LLM09 line wrap fixed in 1716d77 and index-row code order made numeric in 3d5d59c; the remaining row-width mismatch is cosmetic, already present in 8 of the table's 9 data rows, and renders identically |
| Phase 7 IN-03 | The first LLM01 messages snippet states "never string concatenation" without the "does not solve injection" caveat | Fixed | e4b00b7: two ASCII comment lines under the snippet's first comment say role separation reduces non-adaptive attacks only |
| Phase 7 IN-04 | prompt-injection.txt sections ran LLM01, LLM10, LLM03, LLM06, in no numeric order | Closed | fixed in 3d5d59c: relabelling the data-leakage example to LLM02:2026 made the section order LLM01, LLM02, LLM03, LLM06 |
| Phase 8 IN-01 | "About 70%" understates the ASVS L1+L2 share (253 of 345 is 73.3%) | Fixed | 38476b8: asvs.md now says about three quarters (253 of 345) |
| Phase 8 IN-02 | Two asvs.md list items break the file's 80-column wrap | Fixed | d19e8b7: the two bullets (11.2.2 and 14.3.1) re-wrapped, words unchanged |
| Phase 9 IN-01 | "namely" reads as an exhaustive MAS profile list (MAS-EUDIW omitted), and "moved them to the MAS Testing Profiles" differs from OWASP's wording | Fixed (exhaustiveness); closed (attribution) | 840afdd: fixes the exhaustiveness half. Attribution half closed: the reviewer judged "moved them to the MAS Testing Profiles" defensible but not OWASP's phrasing, since the v2.0.0 announcement says "We are moving the levels to the MASTG tests" and presents MAS Profiles as the way to select them, and proposed rewording; kept because the Profiles page supports the L1/L2/R/P mapping the sentence states (the reviewer's basis for "defensible") and the v1.1 Phase 9 research grounded it in the v2.0.0 release body |
| Phase 9 IN-02 | MASWE-0001's single group cell hides its second MASVS mapping (MASVS-CRYPTO-2) | Fixed | 65a717d: a note under the MASWE table says MASWE-0001 also maps to MASVS-CRYPTO-2; no table cell changed |
| Phase 9 IN-03 | "weakness catalogue" overstates what the skill ships (two of 78 MASWE IDs) | Fixed | 11469c4: SKILL.md and README.md now say weakness enumeration and that the skill cites two of its 78 IDs |

## Gate results

- Task 1: `DEBT-02 wording OK, frontmatter and mirror untouched`; `lint, mirror and suite OK`; `single hunk at line 39 in a SKILL.md-only commit`.
- Task 2: `MAS facts confirmed` (MAS-EUDIW, `specialized profiles` and MASVS-CRYPTO-2 found on the official pages); `four reference nits OK`; each nit has a commit that names it and changes its target file; checker `RESULT: PASS`, unittest `OK`, `no format characters`.
- Task 3: `Phase 9 IN-03 OK`; `dispositions OK`; `Phase 9 IN-01 closure quotes the reviewer in full`; `STATE rows updated, nothing ticked, tree clean`. `git cat-file -e` resolved 1716d77 and 3d5d59c, and prompt-injection.txt shows the section order LLM01, LLM02, LLM03, LLM06.
- Plan-end: lint, `check_edition_consistency.py` and `check_version_drift.py` each print `RESULT: PASS`; `python3 -B -m unittest discover` prints `OK`.

## Deviations from Plan

None - plan executed exactly as written.

## Known Stubs

None.

## Threat Flags

None. The work edits reference prose, one SKILL.md passage and tracking files; no new endpoint, auth path or trust boundary.

## Issues Encountered

None. REQUIREMENTS.md and the ROADMAP phase row were left untouched on purpose (DEBT-02 and DEBT-03 are reconciled by hand after phase verification). The out-of-scope whole-file wording in `skills/secure-coding-practices/SKILL.md` line 73 and masvs.md's `No newer tag found.` sentence were left as planned.

## Next Phase Readiness

Ready for 11-03. The tree is clean at the planning-only commit `docs(11-02): complete plan summary`.

## Self-Check: PASSED

- All seven commit SHAs above are ancestors of HEAD.
- The disposition section is byte-identical to the one committed in `docs(11-02): record DEBT-03 nit dispositions`.
