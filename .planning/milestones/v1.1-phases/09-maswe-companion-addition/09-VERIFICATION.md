---
phase: 09-maswe-companion-addition
verified: 2026-11-09T17:00:00Z
status: passed
score: 14/14 must-haves verified
covered_files:
  - ".planning/phases/09-maswe-companion-addition/09-01-PLAN.md"
  - ".planning/phases/09-maswe-companion-addition/09-01-SUMMARY.md"
  - "README.md"
  - "skills/owasp-security-audit/SKILL.md"
  - "skills/owasp-security-audit/references/masvs.md"
  - "skills/owasp-security-audit/references/owasp-urls.json"
covered_digest: "v4:sha256:db47626016b3a5065e00a53b9fca1c52b6295bef22dea8fe80700a7120d8dcfb"
behavior_unverified: 0
overrides_applied: 0
human_verification: []
human_disposition:
  date: "2026-11-09"
  prohibitions: "User accepted: none of the 5 flagged prohibitions violated (P5 holds: local main not pushed; Phase 9 ships via a clean release branch from origin/main)."
  WR-01: "Deferred to Phase 10 (SWEEP-02): L1/L2/L3 tier labels and (L3 / R) header vs reworded Structure intro."
  WR-02: "Fixed in fffd3b2: mapping note added under the MASWE banner, verified against the OWASP v1.0.0 release notes."
  WR-03: "Deferred to Phase 10: add _indexes.maswe to owasp-urls.json."
---

# Phase 9: MASWE Companion Addition Verification Report

**Phase Goal:** A mobile-app auditor using the skill learns that MASWE exists, what it contains, and how it bridges MASVS requirements to MASTG tests
**Verified:** 2026-11-09T17:00:00Z
**Status:** passed (human items dispositioned 2026-11-09; see frontmatter `human_disposition`)
**Re-verification:** No. Initial verification.

All must-haves are verified against the actual files. The status is `human_needed` only because the plan's prohibitions carry no wired enforcement and are flagged per policy. No gap was found.

## Goal Achievement

### Observable Truths (ROADMAP success criteria first, then plan truths)

| # | Truth | Status | Evidence |
|---|-------|--------|----------|
| SC1 | masvs.md has a "Related: MASWE" section naming MASVS➡MASWE➡MASTG, v1.0.0's release date and its 78-weakness / 8-domain structure, with the `mas.owasp.org/MASWE/` URL and a retrieval date in the existing banner style | ✓ VERIFIED | masvs.md:39 `## Related: MASWE`. Pipeline text "MASVS ➡ MASWE ➡ MASTG" is at lines 42-43. Banner at lines 51-57 gives published 2026-08-17, 78 weaknesses (`MASWE-0001` to `MASWE-0078`) across 8 MASVS groups, `<https://mas.owasp.org/MASWE/>`, and `Retrieved 2026-11-09.` |
| SC2 | 1-2 concrete MASWE IDs are cross-linked to MASVS groups in the file's table shape | ✓ VERIFIED | masvs.md:59-62: fixed-width `\| MASWE ID \| Title \| MASVS group \|` table. Rows are MASWE-0001 / MASVS-STORAGE and MASWE-0026 / MASVS-NETWORK, in ascending order. Both titles match owasp-urls.json, and the URL path groups match the group cells. |
| SC3 | MASVS still reads v2.1.0 (2024-01-18). No MASWE version string displaces the MASVS banner, and all eight `MASVS-*` headers are unchanged | ✓ VERIFIED | `git diff be25b3b HEAD` shows the MASVS banner (lines 11-15) is untouched. The only deletions in masvs.md are the 4 Structure-intro lines. All 8 `## MASVS-*` headers are present at lines 74, 136, 163, 204, 245, 275, 301, 335. No MASWE text sits above `## Structure`. `MASVS` in owasp-urls.json still has edition 2.1.0 / 2026-07-22. |
| 4 | Exactly one `## Related: MASWE` heading, positioned between `## Structure` and `## How to apply` | ✓ VERIFIED | Heading order is Structure (17), Related: MASWE (39), How to apply (64). |
| 5 | Pipeline paragraph content: abstract by design, platform-agnostic flaw, platform-specific check, inline MASTG link, MASTG coverage caveat, MASWE not a MASVS edition | ✓ VERIFIED | masvs.md:41-49 contains every clause. |
| 6 | Own `**Edition verification:**` paragraph (tag v1.0.0, 2026-08-17, 78, 8, sources, Retrieved, renumbering sentence); exactly two such paragraphs, the MASVS one first | ✓ VERIFIED | `grep -c` returns 2. The MASWE paragraph is inside the new section and closes with the renumbering sentence. I confirmed the release record live: tag v1.0.0, published_at 2026-08-17T10:02:28Z, prerelease false, draft false, notes contain "first stable release". |
| 7 | Outside the Structure intro and the new section, masvs.md is byte-identical to be25b3b | ✓ VERIFIED | The full diff shows only the intro replacement (4 deleted lines) and the new section. |
| 8 | Structure intro: keeps `**8 control groups**`, says levels moved to the MAS Testing Profiles (MAS-L1/L2/R/P), calls the tier subheadings the skill's own checklist, adds no third numbered level | ✓ VERIFIED | masvs.md:19-26. The reviewer confirmed the profile titles live. |
| 9 | owasp-urls.json is valid, with MASWE (1.0.0), MASWE-0001 and MASWE-0026 appended as the last 3 keys in order, `verified`, dated 2026-11-09. MASVS is unchanged | ✓ VERIFIED | `json.load` succeeds. The last keys are `[..., MASVS-PRIVACY, MASWE, MASWE-0001, MASWE-0026]`. The diff shows only appended lines. |
| 10 | SKILL.md index bullet keeps "OWASP MASVS v2.1.0" and adds a MASWE see-also. The rest of SKILL.md is unchanged and `lint_skill_md.py` passes | ✓ VERIFIED | The diff is a 2-line addition inside the bullet, with no frontmatter change. `lint_skill_md.py` returns `passed: true`. |
| 11 | README MASVS row keeps column 2 exactly, and the Scope cell adds the MASWE v1.0.0 companion note with source and retrieval date | ✓ VERIFIED | The one-line README diff keeps `2.1.0 — [source](...), retrieved 2026-07-22`. The Scope cell adds the companion note with retrieved 2026-11-09. |
| 12 | Retrieval date is consistent in all five places | ✓ VERIFIED | The masvs.md banner, the three owasp-urls.json entries and the README note all say 2026-11-09. |
| 13 | Only the four phase files differ from be25b3b outside `.planning/` | ✓ VERIFIED | `git diff --stat be25b3b HEAD -- . ':!.planning'` lists exactly README.md, SKILL.md, masvs.md and owasp-urls.json. |
| 14 | Edge truths: MASWE-0001 group cell is STORAGE only. The table has exactly 2 rows. Rows and keys are in ascending order. Each row's key, title, URL group and date agree | ✓ VERIFIED | Confirmed by the diff and the JSON read. |

**Score:** 14/14 truths verified (0 present, behavior-unverified). No truth is behavior-dependent, since this is a docs/JSON-only phase.

### Required Artifacts

| Artifact | Expected | Status | Details |
|----------|----------|--------|---------|
| masvs.md | MASWE section and reworded intro | ✓ VERIFIED | Substantive and in place. It is the content itself. |
| owasp-urls.json | 3 MASWE entries | ✓ VERIFIED | Valid JSON. |
| SKILL.md | See-also clause | ✓ VERIFIED | Present at lines 391-392. |
| README.md | Companion note | ✓ VERIFIED | Present at line 42. |

### Key Link Verification

| From | To | Status | Details |
|------|----|--------|---------|
| masvs.md table rows | owasp-urls.json keys | WIRED | Titles, URL group paths and dates all match. |
| SKILL.md index bullet | masvs.md section | WIRED | The bullet says "Related: MASWE section". |
| README row and JSON `MASWE` entry | masvs.md banner | WIRED | Same v1.0.0, same URL, same date. |

### Data-Flow Trace (Level 4)

Not applicable. The artifacts are static Markdown and JSON.

### Behavioral Spot-Checks

| Behavior | Command | Result | Status |
|----------|---------|--------|--------|
| SKILL.md lint | `python3 scripts/lint_skill_md.py skills/owasp-security-audit/SKILL.md` | passed: true | ✓ PASS |
| Version drift | `python3 scripts/check_version_drift.py` | passed: true | ✓ PASS |
| JSON validity and key order | python json load | OK | ✓ PASS |
| Live release record | `curl api.github.com/repos/OWASP/maswe/releases/latest` | v1.0.0, 2026-08-17T10:02:28Z, not prerelease, not draft, "first stable release" present | ✓ PASS |

### Probe Execution

Step 7c: SKIPPED. The plan declares no probe scripts and the phase is not a migration or tooling phase.

### Requirements Coverage

| Requirement | Source Plan | Description | Status | Evidence |
|-------------|-------------|-------------|--------|----------|
| MASVS-01 | 09-01 | "Related: MASWE" section naming the pipeline, release date and 78/8 structure, with MASVS at 2.1.0 | ✓ SATISFIED | SC1 and SC3 above. |
| MASVS-02 | 09-01 | 1-2 illustrative MASWE IDs cross-linked to MASVS groups in the group-table shape | ✓ SATISFIED | SC2 above. |

REQUIREMENTS.md maps only MASVS-01 and MASVS-02 to Phase 9, and the plan claims both. There are no orphaned requirements.

### Prohibitions (ADR-550 D3/D4)

| # | Prohibition | Tier | Disposition | Verifier observation (non-authoritative) |
|---|-------------|------|-------------|------------------------------------------|
| P1 | MUST NOT present MASWE as a MASVS edition, or put MASWE text above `## Structure` or in a `## MASVS-*` header | test | UNVERIFIED, flagged (no wired enforcement) | No violation found. The diff is clean and MASVS is still 2.1.0. |
| P2 | MUST NOT cite an unconfirmed MASWE ID, title or URL | test | UNVERIFIED, flagged | No violation found. Only MASWE-0001 and MASWE-0026 are cited. The reviewer fetched both pages live and the titles match. |
| P3 | MUST NOT overstate OWASP (use only the word "stable", qualify the pipeline, no vendor sources) | judgment | unverified-prohibition, human review recommended | LLM judge: no violation. The text says "first stable release" and carries the MASTG caveat. No non-OWASP URLs are cited. |
| P4 | MUST NOT exceed the D-02/D-11 scope | judgment | unverified-prohibition, human review recommended | LLM judge: no violation. Only the four planned files changed, and SKILL.md frontmatter, docs/SKILL-STRUCTURE.md and secure-coding-practices are untouched. |
| P5 | MUST NOT push, tag, or create or switch branches | judgment | unverified-prohibition, human review recommended | LLM judge: no violation seen. HEAD is on `main`, the only tag is `v1.0`, and the three phase commits are all on main. A push cannot be ruled out from local state alone. |

### Anti-Patterns Found

None. No TBD, FIXME or XXX markers were added, and there are no stubs. The phase edits only docs and JSON.

### Review Warnings Considered (09-REVIEW.md: 0 critical, 3 warning, 4 info)

None defeats a ROADMAP success criterion, so none is a BLOCKER.

- **WR-01** (L1/L2/L3 tier labels and the `(L3 / R)` header vs. the reworded intro): SC3 requires the `MASVS-*` headers to stay unchanged, so retaining the header is mandated. The intro discloses the tier labels as the skill's own. The reviewer confirmed the defect pre-exists the phase and was knowingly deferred. This is a real accuracy-adjacent residual. It is not named in Phase 10's ROADMAP success criteria, so it is worth carrying explicitly.
- **WR-02** (beta-era ID migration mapping not mentioned): the banner sentence is accurate. It omits OWASP's `maswe-beta` mapping route.
- **WR-03** (no `_indexes.maswe` key): this is an edge of the citation contract. D-08 deliberately scoped it out. SC1 requires only the official URL in the file, and that is met.

### Human Verification Required

1. **Disposition the flagged prohibitions P1-P5.**
   - **Test:** Confirm none was violated. The verifier's own evidence found none.
   - **Expected:** All five are accepted.
   - **Why human:** The test-tier items have no wired enforcement and fail closed. The judgment-tier verdicts are non-authoritative.

2. **Decide on review warnings WR-01 to WR-03.**
   - **Test:** Accept, defer to Phase 10, or fix.
   - **Expected:** An explicit disposition for each. I suggest carrying WR-01 into Phase 10 SWEEP-02.
   - **Why human:** This is a scope decision. No success criterion is affected.

### Gaps Summary

No gaps. The phase goal is achieved in the codebase. All three ROADMAP success criteria and all plan truths are verified against the files, git diff and live OWASP release data. The `human_needed` status is the policy outcome of flagged, unenforced prohibitions plus three advisory review warnings.

---

_Verified: 2026-11-09T17:00:00Z_
_Verifier: Claude (gsd-verifier)_
