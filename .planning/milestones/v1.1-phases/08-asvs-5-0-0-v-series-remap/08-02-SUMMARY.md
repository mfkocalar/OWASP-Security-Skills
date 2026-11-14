---
phase: 08-asvs-5-0-0-v-series-remap
plan: 02
subsystem: reference-content
tags: [owasp, asvs, asvs-5.0.0, requirement-ids, v-series, paraphrase]

requires:
  - phase: 08-asvs-5-0-0-v-series-remap
    provides: "08-01 structure: banner, levels, chapter table, V1/V2/V6/V7/V8 complete, headers with Source and Sections lines for the other chapters"
provides:
  - "V3, V4, V5, V9, V11, V12, V13, V14, V15 and V16 each cite every official requirement once, as versioned v5.0.0-X.Y.Z IDs at their CSV levels (175 bullets)"
  - "Fifteen of seventeen chapters complete (297 requirement bullets); V10 and V17 remain compact pointer entries"
affects: [08-03, phase-10-sweep]

actuals:
  tokens: 4500
  tasks: 3
  commits: 3

tech-stack:
  added: []
  patterns:
    - "Append-only expansion: groups added below each chapter's Sections line, nothing above it touched (skeleton gate)"
    - "In-text level escalations stated inline under the CSV level (12.1.2, 13.3.1, 16.3.2, 3.4.1, 3.4.3, 5.2.2)"

key-files:
  created: []
  modified:
    - skills/owasp-security-audit/references/asvs.md

key-decisions:
  - "Skeleton gate compared against 08-01 commit 7d80205 (newest commit whose message starts feat(08-01)); it printed 'skeleton unchanged since 08-01 commit 7d80205' after every task, so the banner Retrieved date (2026-10-04) that 08-03 copies is untouched"
  - "Documentation requirements (each chapter's first section, e.g. 3.1.1, 11.1.1, 13.1.x, 14.1.x, 15.1.x, 16.1.1) are marked '(a documentation check)' inline"
  - "V11 names only algorithms and parameters its requirements name (ECB, PKCS#1 v1.5, AES-GCM, MD5, 128/256-bit thresholds); 11.4.2 and 11.4.4 state no algorithm, cost or iteration value"

patterns-established:
  - "Rewording loop: the 12-word verbatim gate only prints the first five hits, so re-run after each fix until it prints 'content gate OK'"

requirements-completed: [ASVS-01, ASVS-03]

coverage:
  - id: D1
    description: "V3, V4, V5, V9, V11-V16 each cite every official requirement exactly once (31, 16, 13, 7, 24, 12, 21, 13, 21, 17), 297 bullets across fifteen chapters"
    requirement: ASVS-01
    verification:
      - kind: other
        ref: "content gate with D=[1,2,3,4,5,6,7,8,9,11,12,13,14,15,16] prints 'content gate OK'; grep -cE '^- .v5\\.0\\.0-[0-9]' prints 297"
        status: pass
    human_judgment: false
  - id: D2
    description: "Every new bullet is a key of the pinned mapping file and sits under the level equal to its CSV level (V9 has no L3, V16 has no L1)"
    requirement: ASVS-03
    verification:
      - kind: other
        ref: "ID gate prints 'ID gate OK'"
        status: pass
    human_judgment: false
  - id: D3
    description: "Nothing 08-01 wrote outside the requirement groups changed, including the banner Retrieved date, V10/V17 compact entries and the Using and Translating sections; header contract and negative greps stay clean"
    requirement: ASVS-01
    verification:
      - kind: other
        ref: "skeleton gate, header diff + negative greps, structure gate ('structure OK')"
        status: pass
    human_judgment: false
  - id: D4
    description: "Paraphrases are faithful in meaning to their official requirement text (same scope and thresholds, no added algorithm, cost value or control)"
    verification: []
    human_judgment: true
    rationale: "Gates prove existence, level, coverage and a shared content word, not faithfulness of meaning (plan human-check: 8 bullets from V3, V11, V13, V16)"

duration: 4min
completed: 2026-10-04
status: complete
---

# Phase 8 Plan 02: ASVS 5.0.0 Remaining Full-Coverage Chapters Summary

**asvs.md now cites all 297 official requirements of fifteen ASVS 5.0.0 chapters (V1-V9 and V11-V16) as versioned `v5.0.0-X.Y.Z` bullets at their CSV levels, with cookies in V3, crypto in V11, logging and error hygiene in V16 at L2, and everything 08-01 built left byte-identical**

## Performance

- **Duration:** 4 min
- **Started:** 2026-10-04T15:22Z
- **Completed:** 2026-10-04T15:27Z
- **Tasks:** 3
- **Files modified:** 1 (`skills/owasp-security-audit/references/asvs.md`, 718 to 1288 lines)

## Accomplishments

- V3 Web Frontend Security (31 bullets, 8 / 11 / 12): `Secure` cookie attribute and HSTS at L1, SameSite and HttpOnly at L2 (`v5.0.0-3.3.2`, `v5.0.0-3.3.4`), CSP at L2 with the L3 per-response-nonce clause inline.
- V4 (16), V5 (13), V9 (7, no L3), V11 (24) and V12 (12): V12's forward-secrecy L3 clause is stated inline under `v5.0.0-12.1.2`; V11's password-hashing requirements state no algorithm or cost value.
- V13 (21), V14 (13), V15 (21) and V16 (17, no L1): `v5.0.0-16.3.2` carries its L3 "log every authorization decision" clause inline; V15 carries the SBOM inventory under `v5.0.0-15.1.2` and dependency confusion under `v5.0.0-15.2.4`.
- Final bullet count: **297** (122 from 08-01 plus 175 here).

## Task Commits

1. **Task 1 (tracer): V3 Web Frontend Security** - `18cc5b2` (feat)
2. **Task 2: V4, V5, V9, V11, V12** - `0f68e58` (feat)
3. **Task 3: V13, V14, V15, V16 and full gate suite** - `bfa9042` (feat)

**Plan metadata:** committed separately (docs: complete plan). `plan_head_before: 7d80205a13548a0e3c86329e25e580e73602977b`, `plan_head_after (task commits): bfa9042175a0da214846fc39ada50eec4b212fcb`, measured commits: 3.

Skeleton gate base: 08-01 commit `7d80205`.

## Files Created/Modified

- `skills/owasp-security-audit/references/asvs.md` - 175 requirement bullets appended under ten chapter sections (V3, V4, V5, V9, V11, V12, V13, V14, V15, V16)

## Paraphrases Reworded to Pass the 12-Word Verbatim Gate

| ID | Reason |
|---|---|
| `v5.0.0-3.6.1` | Lead-in sentence matched OWASP text; recast around scripts, stylesheets and fonts |
| `v5.0.0-11.2.2` | "ciphers and modes can be reconfigured, upgraded or swapped at any time" matched; recast as "stay replaceable through configuration or upgrade" |
| `v5.0.0-13.2.2`, `v5.0.0-13.4.5` | Enumerations of components and endpoints matched; reordered and reworded |
| `v5.0.0-14.2.7`, `v5.0.0-14.3.1` | Retention and client-storage sentences matched; restated |
| `v5.0.0-15.3.6` | Prototype pollution example matched; restated |

No requirement needed a change in substance; thresholds (for example 128/256-bit hash lengths in `v5.0.0-11.4.3`, 4096 bytes in `v5.0.0-3.3.5`, one-year HSTS max-age in `v5.0.0-3.4.1`) were kept.

## Decisions Made

- See `key-decisions` in the frontmatter. No new architectural decisions.

## Deviations from Plan

None - plan executed exactly as written. The gate-driven rewording above is the plan's intended gate loop, not a deviation.

## Issues Encountered

- Two helper scripts first named `csv.py` and `struct.py` in the scratchpad shadowed Python stdlib modules and crashed on import; renamed (`rows.py`, `structure_gate.py`). Scratch only, nothing in the repo.

## Known Stubs

None added. V10 and V17 stay intentionally compact pointer entries per the plan.

## Verification Results

All six plan-level checks green after Task 3 (run from repo root against the pinned commit):

1. Content gate with fifteen chapters: `content gate OK`
2. ID gate: `ID gate OK`
3. Skeleton gate: `skeleton unchanged since 08-01 commit 7d80205`
4. Header diff and negative greps: no output, exit 0
5. Structure gate: `structure OK`
6. `grep -cE '^- .v5\.0\.0-[0-9]'` prints 297

Human faithfulness spot-check (plan Task 3 `human-check`) is left for `/gsd-verify-work`: candidate bullets include `v5.0.0-3.3.2`, `3.3.4`, `11.4.2`, `11.2.2`, `13.3.1`, `13.4.1`, `16.3.2`, `16.5.1`, `12.1.2`.

## Threat Flags

None. Text-only change to one Markdown reference file.

## User Setup Required

None - no external service configuration required.

## Next Phase Readiness

- Plan 08-03 can copy the banner Retrieved date `2026-10-04` and the pin `2b300716ebbef654788d0a14d6c878cecc70c2e9`; the banner is unchanged since 08-01.
- ASVS-01/ASVS-03 requirement completion is left to the orchestrator after phase verification.

## Self-Check: PASSED

- `skills/owasp-security-audit/references/asvs.md` exists; commits `18cc5b2`, `0f68e58` and `bfa9042` found in `git log`.
- All six plan-level checks re-run green after the final task commit.

---
*Phase: 08-asvs-5-0-0-v-series-remap*
*Completed: 2026-10-04*
