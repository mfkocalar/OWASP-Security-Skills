---
phase: 08-asvs-5-0-0-v-series-remap
plan: 01
subsystem: reference-content
tags: [owasp, asvs, asvs-5.0.0, requirement-ids, v-series, mapping]

requires:
  - phase: 07-owasp-llm-top-10-2026
    provides: pinned-commit banner pattern (llm.md) reused for the ASVS banner
provides:
  - asvs.md rebuilt on the real ASVS 5.0.0 V1-V17 structure, banner pinned to OWASP/ASVS commit 2b30071
  - V1, V2, V6, V7, V8 with every official requirement cited once at its CSV level (122 versioned IDs)
  - V10 and V17 compact entries; V3, V4, V5, V9, V11-V16 headers with pinned Source and Sections lines
  - 17-chapter table with CSV-exact counts, cumulative-level section, Translating 4.0.3 IDs section
affects: [08-02, 08-03, phase-10-sweep]

actuals:
  tokens: 9000
  tasks: 2
  commits: 2

tech-stack:
  added: []
  patterns:
    - "Versioned IDs everywhere: v5.0.0-X.Y.Z, each a key of the pinned mapping file"
    - "Per-chapter section: scope sentence, pinned Source line, Sections line, then **L1**/**L2**/**L3** bullet groups"
    - "Previous edition named only in one Translating section"

key-files:
  created: []
  modified:
    - skills/owasp-security-audit/references/asvs.md

key-decisions:
  - "Banner Retrieved date is 2026-10-04 (plan 08-03 copies it into README.md and owasp-urls.json)"
  - "Reworded the plan's 'new chapters with no predecessor' structural note: 0x05 says V3 and V9 gather material from other chapters (token material was part of session management) and V15 groups general practices, so only V10 and V17 are wholly new"
  - "Requirement paraphrases reworded wherever the 12-word verbatim gate matched OWASP text (CC BY-SA)"

patterns-established:
  - "Content gate drives paraphrase: any 12-word run shared with the CSV, 0x03, 0x05 or the chapter files fails, so thresholds are restated in own words"

requirements-completed: [ASVS-01, ASVS-02, ASVS-03]

coverage:
  - id: D1
    description: "asvs.md has exactly the 17 official V-series headers V1-V17 and no old-numbered Chapter N headers"
    requirement: ASVS-01
    verification:
      - kind: other
        ref: "scratchpad gate_grep.sh header diff + negative greps (plan Task 1 verify 1-2)"
        status: pass
    human_judgment: false
  - id: D2
    description: "Banner pins OWASP/ASVS commit and mapping sha256, drops the old numbering disclosure, and the 17-chapter table matches the pinned CSV counts"
    requirement: ASVS-02
    verification:
      - kind: other
        ref: "structure gate (plan Task 1 verify 3) prints 'structure OK'"
        status: pass
    human_judgment: false
  - id: D3
    description: "Every cited ID is a mapping key at its official CSV level, no bare IDs; V1, V2, V6, V7, V8 cite each official requirement exactly once"
    requirement: ASVS-03
    verification:
      - kind: other
        ref: "ID gate prints 'ID gate OK'; content gate with D=[1,2,6,7,8] prints 'content gate OK'"
        status: pass
    human_judgment: false
  - id: D4
    description: "Paraphrases are faithful in meaning to their official requirement text (same scope, thresholds, no added control)"
    verification: []
    human_judgment: true
    rationale: "ID and content gates prove existence, level and a shared content word, not faithfulness of meaning (plan human-check)"

duration: 8min
completed: 2026-10-04
status: complete
---

# Phase 8 Plan 01: ASVS 5.0.0 V-Series Rebuild of asvs.md Summary

**asvs.md now follows the real ASVS 5.0.0 V1-V17 structure: pinned to OWASP/ASVS 2b30071, with V1, V2, V6, V7 and V8 citing all 122 of their official requirements as versioned `v5.0.0-X.Y.Z` IDs at their CSV levels**

## Performance

- **Duration:** 8 min
- **Started:** 2026-10-04T15:14Z
- **Completed:** 2026-10-04T15:22Z
- **Tasks:** 2
- **Files modified:** 1 (`skills/owasp-security-audit/references/asvs.md`)

## Accomplishments

- Replaced the 4.0.3-numbered body, its disclosure paragraph, the sector-tier level framing and the mislabeled exemplar with the 5.0.0 structure: banner (project URL, repo pin `2b300716ebbef654788d0a14d6c878cecc70c2e9`, mapping file sha256 `d92aafd2...`, CC BY-SA 4.0 attribution, Retrieved 2026-10-04), cumulative levels (345 = 70 / 183 / 92), and a 17-row chapter table whose counts equal the pinned CSV.
- Seventeen chapter sections each carry a scope sentence, the exact pinned Source line and a Sections line of the official section names. V6 (47), V7 (19), V8 (13), V1 (30) and V2 (13) are complete; V10 and V17 are compact pointer entries (V10 names `v5.0.0-10.4.1` to `v5.0.0-10.4.5`).
- New audit procedure with the correct exemplar `V7 L3 — v5.0.0-7.5.3 (further authentication before highly sensitive operations)`, and a single `Translating 4.0.3 IDs` section linking both official mapping files with mapping-verified examples (`v4.0.3-3.2.1` to `v5.0.0-7.2.4`, `v4.0.3-10.3.2` to `v5.0.0-15.2.4`).

## Task Commits

1. **Task 1 (tracer): rebuild asvs.md on the 5.0.0 structure end to end, V6 complete** - `a2bbafa` (feat)
2. **Task 2: complete V7, V8, V1, V2 from the pinned CSV** - `7d80205` (feat)

**Plan metadata:** committed separately (docs: complete plan). `plan_head_before: 77daf9d3e36fc18e7d0312cb2636685c534b6298`, `plan_head_after (task commits): 7d80205a13548a0e3c86329e25e580e73602977b`, measured commits: 2.

## Files Created/Modified

- `skills/owasp-security-audit/references/asvs.md` - rewritten on the ASVS 5.0.0 V-series (718 lines)

## Precondition Results (Task 1)

- Tag check: `gh api repos/OWASP/ASVS/tags | grep -E '^v5\.([1-9]|0\.[1-9])'` printed nothing (grep exit 1). Latest tags are `v5.0.0_release`, `v4.0.3_release`; no edition newer than 5.0.0.
- Mapping sha256 of `mapping_v5.0.0_to_v4.0.3.yml` at the pin: `d92aafd2410526f6e62666cbb12bb4ae170c54de5021fd48bf0f481af955207f`, as expected.
- `git diff --quiet 77daf9d -- asvs.md` exited 0: file unchanged since planning.
- Also confirmed during the run: the `v5.0.0_release` tag's `v5.0.0-6.2.10` row lacks the later `SPLIT FROM v4.0.3-2.1.7` correction present at the pin (so the banner's pin-not-tag sentence is true), and the OWASP project page lists "Latest Version 5.0.0".

## Disclosure Requested by Research Open Question 1

The v1.0 exemplar cited `V2.1.5` as "MFA for sensitive operations". In ASVS 4.0.3 that ID is the password-change requirement (ability to change one's own password), not MFA. The v1.0 body mislabeled it. It is deleted; the exemplar is now the V7 L3 `v5.0.0-7.5.3` (further authentication before highly sensitive operations).

## Decisions Made

- Retrieval date stamped in the banner: **2026-10-04**.
- Applied the plan's working decisions (versioned IDs everywhere; exemplar `v5.0.0-7.5.3`; unsupported legacy bullets dropped; previous edition only in the Translating section).
- V3/V9 structural note reworded for accuracy (see deviation below).

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 1 - Bug] Structural note "V3, V9, V10, V15 and V17 are new chapters with no predecessor" was inaccurate**
- **Found during:** Task 1 (writing the Translating section)
- **Issue:** OWASP's own guide (0x05) says the token material was formerly part of session management (V9) and frontend requirements were separated out (V3), so "no predecessor" overstated it, against the repo's accuracy constraint.
- **Fix:** Reworded to: V10 and V17 hold wholly new content; V3 and V9 gather material from other chapters; V15 groups general practices that fitted no existing chapter. The structure gate does not check this sentence.
- **Files modified:** `skills/owasp-security-audit/references/asvs.md`
- **Committed in:** `a2bbafa`

**2. [Rule 1 - Bug] Gate failures fixed by rewording (not plan changes)**
- **Found during:** Tasks 1 and 2
- **Issue:** The structure gate flagged "4.0.3" in the banner's pointer to the Translating section title; the content gate flagged 12-word verbatim runs in V6 (`6.5.2`, `6.5.4`, `6.7.2`), V7 (`7.5.1`), V8 (`8.1.1`, `8.3.3`), V2 (`2.1.2`, `2.4.1`, `2.4.2`) and V1 (`1.3.6`).
- **Fix:** The banner now says "the final section of this file" instead of naming it; the flagged bullets were reworded in my own words with thresholds preserved.
- **Verification:** All gates green after each fix; a triple-blank-line cosmetic issue was also collapsed.
- **Committed in:** `a2bbafa`, `7d80205`

---

**Total deviations:** 2 auto-fixed (both Rule 1)
**Impact on plan:** No scope change. The first protects accuracy; the second is the intended gate loop.

## Issues Encountered

None blocking. Gate-driven rewording is described above.

## Known Stubs

V3, V4, V5, V9, V11, V12, V13, V14, V15 and V16 chapter sections currently have header, scope sentence, Source line and Sections line but no `**Ln**` requirement bullets. This is by plan: plan 08-02 fills them. V10 and V17 are intentionally compact pointer entries. Not recorded in the WINDOWS ledger because the next plan in the same phase resolves them.

## Verification Results

All five plan gates green after both tasks (run from repo root against the pinned commit):

1. Header diff: clean (exactly V1-V17, ascending)
2. Negative greps: clean (no `Chapter N`, `Ch.`, `V2.1.5`, disclosure wording, or non-V15 Architecture/Malicious header)
3. Structure gate: `structure OK`
4. ID gate: `ID gate OK`
5. Content gate with `D=[1,2,6,7,8]`: `content gate OK`

Human faithfulness spot-check (plan Task 2 `human-check`) is left for `/gsd-verify-work`: candidate bullets include `v5.0.0-6.2.4`, `6.5.5`, `6.6.1`, `6.8.4`, `7.4.1`, `7.5.3`, `8.2.2`, `8.3.2`, `1.2.2`, `2.2.1`.

## Threat Flags

None. Text-only change to one Markdown reference file; no new network endpoints, auth paths or schema.

## User Setup Required

None - no external service configuration required.

## Next Phase Readiness

- Ready for plan 08-02 (V3, V4, V5, V9, V11-V16 requirement groups). Its precondition counts rely on bullet lines (`- \`v5.0.0-...\``) appearing only inside chapter sections: that holds (122 bullets now).
- Plan 08-03 should copy the banner retrieval date `2026-10-04` and the same pin into README.md and `owasp-urls.json`.

## Self-Check: PASSED

- `skills/owasp-security-audit/references/asvs.md` exists; commits `a2bbafa` and `7d80205` found in `git log`.
- All five plan gates re-run green after the final commit.

---
*Phase: 08-asvs-5-0-0-v-series-remap*
*Completed: 2026-10-04*
