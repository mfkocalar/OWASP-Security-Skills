---
phase: 09-maswe-companion-addition
reviewed: 2026-11-09T16:19:30Z
depth: standard
files_reviewed: 4
files_reviewed_list:
  - skills/owasp-security-audit/references/masvs.md
  - skills/owasp-security-audit/references/owasp-urls.json
  - skills/owasp-security-audit/SKILL.md
  - README.md
findings:
  critical: 0
  warning: 3
  info: 4
  total: 7
status: issues_found
---

# Phase 9: Code Review Report

**Reviewed:** 2026-11-09T16:19:30Z
**Depth:** standard
**Files Reviewed:** 4
**Status:** issues_found

## Summary

Docs and JSON only. Scope is the phase-9 diff (`git diff e2b3a63..HEAD`) in the four files above. Relative to baseline `be25b3b`, only these four tracked files differ outside `.planning/`. The SKILL.md frontmatter is byte-identical to the baseline, and `docs/SKILL-STRUCTURE.md` and `skills/secure-coding-practices/` are untouched, as the plan requires.

Checked against OWASP sources live on 2026-11-09 (mas.owasp.org and api.github.com):

- **Per-ID pages.** MASWE-0001 and MASWE-0026 return HTTP 200 with titles that match the table and `owasp-urls.json`. Their URL path groups (`MASVS-STORAGE`, `MASVS-NETWORK`) match the table's group cells.
- **Release record.** MASWE tag `v1.0.0`, `published_at` 2026-08-17T10:02:28Z, `prerelease: false`, `draft: false`. The body says "The first stable release". The category table sums to 78 across 8 groups (6+11+8+3+12+10+15+13). The release's `OWASP_MASWE.yaml` has 78 weakness keys. The tag list contains only `v1.0.0`.
- **Pipeline and qualifiers.** The MASWE landing page says the MASTG "does not yet provide dedicated tests for every MASWE" and that MASWE "acts as the bridge between the MASVS and the MASTG". The 2026-08-17 announcement says a MASVS control "is abstract by design" and that MASWE is "the platform-agnostic weakness that explains why the listed tests exist". The MASTG landing page (HTTP 200, title `OWASP MASTG`) matches the cited link.
- **Profiles.** `/Profiles/` and the four profile pages match the intro: MAS-L1 "Essential Security", MAS-L2 "Advanced Security", MAS-R "Resilient Security", MAS-P "Baseline Privacy".
- **v2.0.0 announcement.** It contains "Why are there no levels in the new MASVS controls?" and the "Enter MAS Profiles" answer.
- **MASVS banner.** The latest MASVS tag is `v2.1.0`, published 2024-01-18, with no newer tag, so "No newer tag found." holds. Release notes confirm that 2.1.0 introduced MASVS-PRIVACY.
- **Dates.** The MASWE banner `Retrieved 2026-11-09` (masvs.md:55), the `retrieval_date` of `MASWE`, `MASWE-0001` and `MASWE-0026` (owasp-urls.json:85-87) and the README note (README.md:42) all agree.
- **JSON and tooling.** `owasp-urls.json` parses. The three MASWE keys are last, in order, and no existing entry changed. `scripts/lint_skill_md.py` (run on SKILL.md) and `scripts/check_version_drift.py` both pass.
- **Formatting.** Table lines are 85 characters. There are no tabs and no trailing whitespace. Non-ASCII is limited to the U+27A1 arrow and U+2014 em dashes that the plan specifies. No beta-era MASWE ID appears in any tracked file outside `.planning/`.

No BLOCKER-level defect was found. Nothing in the new section is contradicted by an OWASP source. The three warnings are an accuracy-adjacent label conflict that the plan deferred, an incomplete migration statement, and a citation-lookup gap. WR-01 is not a BLOCKER because the new text does not repeat the error, and the intro discloses the tier labels as this skill's own.

Observation outside this repo's control: the v1.0.0 release body links an announcement at `https://mas.owasp.org/news/2026/08/04/maswe-v100-release/`, which returns HTTP 404. The repo correctly does not cite that URL.

## Warnings

### WR-01: Per-group L1/L2/L3 labels and the "(L3 / R)" header contradict the reworded Structure intro

**File:** `skills/owasp-security-audit/references/masvs.md:19-26` (intro), `:150`, `:214`, `:285`, `:345` (`**L3**` tier subheadings), `:301` (`## MASVS-RESILIENCE — Anti-Tamper (L3 / R)`), `:36` (group table row)
**Issue:** The reworded intro says that since v2.0.0 MASVS defines no verification levels of its own, and that the tier subheadings are this skill's own review-depth checklist. The body still labels per-group tiers `L1`, `L2` and `L3`. The `L3` tier has no source. The MAS Testing Profiles list MAS-L1, MAS-L2, MAS-R and MAS-P, plus the specialized MAS-EUDIW, and nothing called L3. The `MASVS-RESILIENCE` header still reads "(L3 / R)", which attributes a level to a MASVS group heading. The intro never says that `L1` and `L2` in the body are not MAS-L1 and MAS-L2. A reader who trusts the intro still meets an L3 tier under a MASVS header. The plan deferred this to Phase 10 (`09-01-SUMMARY.md`, Next Phase Readiness), so it is a schedule decision, and the defect ships in this diff.
**Fix:** The lightest fix is a sentence in the intro that does not touch the byte-identical regions: "The L1, L2 and L3 labels below are this skill's own tiers. L3 has no MAS profile counterpart, and L1 and L2 are not the MAS-L1 and MAS-L2 profiles." A stronger fix relabels the four `**L3**` subheadings and changes the header to `## MASVS-RESILIENCE — Anti-Tamper (R)`. That breaks the plan's byte-identity gate, so it needs an explicit decision, not a silent edit.

### WR-02: "beta-era IDs no longer apply" omits OWASP's beta-to-v1.0.0 migration mapping

**File:** `skills/owasp-security-audit/references/masvs.md:56-57`
**Issue:** The banner says "IDs were renumbered once at v1.0.0 and are stable from there on; beta-era IDs no longer apply." OWASP's v1.0.0 release body says: "If you reference MASWE IDs please use the following mappings for any migrations (see `maswe-beta` key)", and links `OWASP_MASWE.yaml`. That asset returns HTTP 200. Each v1.0.0 weakness lists its absorbed beta IDs under `maswe-beta`, with 72 such keys in the file. A beta-era ID therefore has a documented migration target. The sentence is accurate that the beta IDs are not current, but as written it presents them as dead. A reader holding legacy references gets no route, which departs from the source.
**Fix:** Replace lines 56-57 with: "IDs were renumbered once at v1.0.0 and are stable from there on. OWASP maps each beta-era ID to its v1.0.0 weakness in the release's `OWASP_MASWE.yaml` (`maswe-beta` key)." Keep the closing order the plan's Task 3 gate checks: the renumbering sentence stays last in the banner.

### WR-03: `_indexes` has no MASWE key, so the citation rule cannot be followed for 76 of 78 IDs

**File:** `skills/owasp-security-audit/references/owasp-urls.json:5` (`fallback`), `:6-14` (`_indexes`), `:85-87`; `skills/owasp-security-audit/SKILL.md:185-191`
**Issue:** SKILL.md says that any code missing from the map must be resolved by fetching "the project index URL listed under `_indexes`", and that unlinked codes are a missing-citation finding against the auditor. `_indexes` has no MASWE entry, so an auditor who needs a link for any MASWE ID other than MASWE-0001 or MASWE-0026 has no index to follow. The only index listed is the MASVS page, which does not give per-ID URLs. The section tells readers that MASWE is the bridge to 78 weaknesses, but the citation contract can be met for only two. The plan chose not to add the key (D-08). The probe below shows this is a real gap, not a hypothetical one. The per-ID pattern resolves for the sampled IDs: MASWE-0002 (`MASVS-STORAGE`), MASWE-0029 (`MASVS-PLATFORM`, "Insecure Deep Links"), MASWE-0051 (`MASVS-RESILIENCE`) and MASWE-0078 (`MASVS-PRIVACY`), each with a title that matches its ID.
**Fix:** Add `"maswe": "https://mas.owasp.org/MASWE/"` to `_meta._indexes` (after line 13, adding the comma to the `masvs` line). The fallback then has a target. Optionally, record the per-ID pattern in `_meta` with `"confidence": "pattern"` per the file's own policy, so auditors can link MASWE IDs without a per-ID map entry. Verify each entry before marking it "verified".

## Info

### IN-01: "namely" reads as an exhaustive profile list, and the intro's attribution differs from OWASP's wording

**File:** `skills/owasp-security-audit/references/masvs.md:19-26`
**Issue:** Two precision points. (a) "namely the security profiles MAS-L1 … MAS-L2 … MAS-R … and the privacy profile MAS-P" reads as the complete set. The Profiles page also lists MAS-EUDIW as a specialized profile. (b) The intro says OWASP "moved them to the MAS Testing Profiles". The v2.0.0 announcement says "We are moving the levels to the MASTG tests", and presents MAS Profiles as the way to select them. The Profiles page does support the L1/L2/R/P mapping, so the claim is defensible but not OWASP's phrasing.
**Fix:** "…OWASP moved them into the MASTG tests, which the default MAS Testing Profiles select: MAS-L1, MAS-L2, MAS-R and MAS-P. Specialized profiles such as MAS-EUDIW also exist."

### IN-02: MASWE-0001's single group cell hides its second MASVS mapping

**File:** `skills/owasp-security-audit/references/masvs.md:61`
**Issue:** The "MASVS group" cell lists only `MASVS-STORAGE`. The MASWE-0001 page maps to `MASVS-STORAGE-1`, `MASVS-STORAGE-2` and `MASVS-CRYPTO-2` ("MASVS V2" mapping line). The plan chose the URL-path group deliberately, but the column header implies one group per weakness. A reader searching for crypto-control weaknesses will not find MASWE-0001 in this table.
**Fix:** Keep the cell, and add one sentence under the table: "The group column gives the group in each weakness's URL. A weakness can also map to controls in other groups; MASWE-0001 also maps to MASVS-CRYPTO-2."

### IN-03: "companion weakness catalogue" overstates what the skill ships

**File:** `skills/owasp-security-audit/SKILL.md:391-392`; `README.md:42`
**Issue:** The SKILL.md index and the README both describe MASWE v1.0.0 as a "weakness catalogue". The skill carries two of 78 IDs, which is an intentional D-02 limit. An auditor who reads "catalogue" may expect coverage the references do not provide. The section itself is labelled accurately.
**Fix:** In SKILL.md, change to "…the companion MASWE v1.0.0 weakness catalogue (two IDs are listed in that section)." In the README, consider "Companion: OWASP MASWE v1.0.0 weakness catalogue (external; two IDs cited in the skill)."

### IN-04: Out-of-diff MASVS reference in the secure-coding-practices map still points to the legacy project page

**File:** `skills/secure-coding-practices/references/owasp-urls.json:39-43`
**Issue:** The `masvs` entry points to `https://owasp.org/www-project-mobile-app-security/`, which returns HTTP 200 but is the legacy project page. It carries no edition, and it differs from the canonical `https://mas.owasp.org/MASVS/` in `owasp-urls.json:76`. This file is outside the phase-9 diff, so it is noted here for the Phase 10 drift sweep.
**Fix:** Point the entry to `https://mas.owasp.org/MASVS/` and add `"edition": "2.1.0"`, matching the owasp-security-audit map.

---

## Not covered

- The plan's live gate scripts were not re-executed. Their target claims were checked by fetching the sources directly.
- MASTG cross-links were spot-checked, not enumerated. The MASWE-0001 page lists MASTG-TEST-0302 under Tests, which matches the plan's example.
- `.planning/` artifacts were read only for plan intent. Their wording was not reviewed.

_Reviewed: 2026-11-09T16:19:30Z_
_Reviewer: Claude (gsd-code-reviewer)_
_Depth: standard_
