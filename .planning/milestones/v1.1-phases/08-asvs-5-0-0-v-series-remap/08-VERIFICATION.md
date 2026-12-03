---
phase: 08-asvs-5-0-0-v-series-remap
verified: 2026-10-04T18:30:00Z
status: passed
score: 4/4 must-haves verified
covered_files:
  - README.md
  - docs/SKILL-STRUCTURE.md
  - skills/owasp-security-audit/SKILL.md
  - skills/owasp-security-audit/references/asvs.md
  - skills/owasp-security-audit/references/owasp-urls.json
  - .planning/phases/08-asvs-5-0-0-v-series-remap/08-01-PLAN.md
  - .planning/phases/08-asvs-5-0-0-v-series-remap/08-01-SUMMARY.md
  - .planning/phases/08-asvs-5-0-0-v-series-remap/08-02-PLAN.md
  - .planning/phases/08-asvs-5-0-0-v-series-remap/08-02-SUMMARY.md
  - .planning/phases/08-asvs-5-0-0-v-series-remap/08-03-PLAN.md
  - .planning/phases/08-asvs-5-0-0-v-series-remap/08-03-SUMMARY.md
covered_digest: "v2:sha256:328dc87035af8c5fc3eaeef7038cf1d0d17f79dee5bc8140008cdbbb8205162e"
behavior_unverified: 0
overrides_applied: 0
re_verification: false
advisory:
  - finding: "WR-01 (08-REVIEW): V10 (36 reqs) and V17 (12 reqs) are compact pointer entries; 48 of 345 requirements are not enumerated. This was a deliberate plan decision (08-01 tier plan), not a roadmap SC."
    category: other
    reason: "An ASVS L2 review of OAuth/OIDC code has no offline requirement list; the file does not say to report V10/V17 as 'not assessed' if the Source chapter cannot be fetched."
    evidence_status: "reviewer finding, confirmed by this verifier (asvs.md:784-796, 1214-1224; V10 and V17 are the only chapters with missing IDs)"
  - finding: "WR-02 (08-REVIEW): SKILL.md:39-41 still says to read the reference 'end-to-end' for compliance reviews; asvs.md is now 1,288 lines and its own 'Using this chapter-by-chapter' says to walk only the applicable chapters."
    category: other
    reason: "Instruction conflict and context-budget regression; confirmed present in SKILL.md."
    evidence_status: "confirmed by direct read"
  - finding: "WR-03 (08-REVIEW): translation-section structural note says V10 holds 'wholly new content' and V9 'gathers' older material."
    category: other
    reason: "Mapping file shows v5.0.0-10.4.9 MOVED FROM v4.0.3-3.5.1 and v5.0.0-9.1.1 MOVED FROM v4.0.3-3.5.3 (confirmed by this verifier); the other V9/V10 rows are ADDED. Narrative imprecision only; no cited ID is affected."
    evidence_status: "confirmed against pinned mapping"
---

# Phase 8: ASVS 5.0.0 V-Series Remap Verification Report

**Phase Goal:** Close v1.0's deferred remap: 4.0.3 chapter numbering to the confirmed 17-chapter ASVS 5.0.0 V-series, with requirement IDs checked against the official mapping YAML. Goal-statement: an auditor reading `asvs.md` gets real 5.0.0 chapter structure, and the "5.0.0 banner over a 4.0.3 body" disclosure is gone because the contradiction is gone.
**Verified:** 2026-10-04
**Status:** passed
**Re-verification:** No, initial verification

All evidence below was gathered by running commands against the working tree and the pinned upstream files (OWASP/ASVS commit `2b300716...`), not from SUMMARY.md.

## Goal Achievement

### Observable Truths (ROADMAP success criteria)

| # | Truth | Status | Evidence |
|---|-------|--------|----------|
| 1 | `grep -n '^## Chapter [0-9]' asvs.md` returns zero hits; headers are 5.0.0 V-series (Authentication V6, Session V7, Authorization V8, Cryptography V11, Configuration V13, old V5 split into V1/V2, no standalone Architecture) | VERIFIED | grep exit 1, no output. `grep '^## '` shows exactly `## V1: Encoding and Sanitization` through `## V17: WebRTC` ascending (lines 97-1214). Script compared all 17 header names to the pinned CSV `chapter_name` column: zero mismatches. V6 Authentication (l.478), V7 Session Management (616), V8 Authorization (685), V11 Cryptography (800), V13 Configuration (936), V1/V2 split from old validation chapter. `grep -E '^## .*(Architecture\|Malicious)'` hits only `## V15: Secure Coding and Architecture`, an official chapter name, not a standalone Architecture chapter; no Malicious Code chapter exists. |
| 2 | File describes the 17-chapter structure and carries no v1.0 "4.0.3-numbered body / remap deferred" disclosure | VERIFIED | Banner (l.8-26) names 5.0.0 released 2025-05-30, pinned commit, mapping file, sha256. "The 17 chapters at a glance" table (l.58-79): 17 rows; independent script confirmed name, total, and L1/L2/L3 counts equal the pinned CSV for all 17 chapters (345 total = 70/183/92). `grep -niE 'deferred\|4\.0\.3-numbered\|known, documented limitation\|re-?mapping\|numbering disclosure'` returns nothing. Only "4.0.3" hits are inside the single "Translating 4.0.3 IDs" section (l.1256+) and the mapping filename in the banner. |
| 3 | Every inline requirement ID is traceable to the official `mapping_v5.0.0_to_v4.0.3.yml`, named as the source; unconfirmable IDs dropped or marked | VERIFIED | Mapping file named at asvs.md:22 and :1269 with sha256 `d92aafd2...207f`; I recomputed the sha256 of the pinned raw file and it matches. Research V5 script re-run by me (network): every cited `v5.0.0-X.Y.Z` is a key of the 5.0.0 mapping, every `v4.0.3-X.Y.Z` is a key of the 4.0.3 mapping, no bare unversioned IDs, every bullet sits under the CSV-correct `**Ln**` group: output `OK`, exit 0. 297 distinct IDs enumerated; the 48 missing are exactly V10 (36) and V17 (12), intentionally compact. Old `V2.1.5` exemplar gone (grep empty); replaced by V7 L3 `v5.0.0-7.5.3`, which the CSV confirms is L3 "requires further authentication ... before highly sensitive transactions". Manual faithfulness spot-check of 8 bullets (6.2.1, 6.3.8, 7.2.1, 7.4.1, 8.2.1, 8.3.1, 11.4.1, 13.4.1) against CSV text: all accurate paraphrases at correct levels. Translation worked example `v4.0.3-3.2.1` to `v5.0.0-7.2.4` confirmed in mapping. |
| 4 | SKILL.md frontmatter description, SKILL.md reference index, `docs/SKILL-STRUCTURE.md` mirror, and README matrix all describe ASVS as 5.0.0-numbered; "4.0.3" in those four files only historical | VERIFIED | `grep -n '4\.0\.3'` over SKILL.md, SKILL-STRUCTURE.md, README.md: zero hits. SKILL.md:3 description says "ASVS 5.0.0 (V1-V17 chapter numbering)"; reference index l.402-407 describes V1-V17 with `v5.0.0-X.Y.Z`; README l.41 row says 5.0.0, V1-V17, retrieved 2026-10-04. Description in SKILL-STRUCTURE.md is byte-identical to SKILL.md (python check `True`, 767 chars < 1024). `owasp-urls.json` valid JSON, `ASVS.edition == 5.0.0`, `retrieval_date 2026-10-04`, `_meta.asvs_5_0_0_source` present. `lint_skill_md.py` PASS, `check_version_drift.py` PASS. |

**Score:** 4/4 truths verified (0 behavior-unverified; the phase is documentation-only, with no state-transition truths).

### Required Artifacts

| Artifact | Expected | Status | Details |
|----------|----------|--------|---------|
| `skills/owasp-security-audit/references/asvs.md` | Rebuilt on 5.0.0 V1-V17, 1,288 lines | VERIFIED | Substantive (297 real requirement bullets, 17 sections), referenced from SKILL.md routing table and index |
| `skills/owasp-security-audit/SKILL.md` | 5.0.0 description + index entry | VERIFIED | Lines 3, 402-407 |
| `docs/SKILL-STRUCTURE.md` | Byte-identical description mirror | VERIFIED | Line 41 identical |
| `README.md` | Coverage matrix row | VERIFIED | Line 41 |
| `skills/owasp-security-audit/references/owasp-urls.json` | Edition, date, provenance | VERIFIED | Parses; fields correct |

### Key Link Verification

| From | To | Via | Status | Details |
|------|----|----|--------|---------|
| asvs.md banner | pinned mapping + CSV | commit `2b300716...` URLs, sha256 | WIRED | sha256 recomputed and matches; all 17 `Source:` lines use the pinned commit (HTTP 200 confirmed by reviewer) |
| SKILL.md description | SKILL-STRUCTURE.md | byte-identical line | WIRED | python check True |
| asvs.md banner | owasp-urls.json / README | edition, date, pin | WIRED | all say 5.0.0 / 2026-10-04 |

### Data-Flow Trace (Level 4)

Not applicable: markdown/JSON reference content, no rendered dynamic data.

### Behavioral Spot-Checks

| Behavior | Command | Result | Status |
|----------|---------|--------|--------|
| No `## Chapter N` headers | `grep -n '^## Chapter [0-9]' asvs.md` | empty | PASS |
| IDs, mapping keys, levels vs pinned CSV/mapping | research V5 script (network) | `OK`, exit 0 | PASS |
| Chapter names + counts + levels vs CSV | custom script | 0 mismatches, 17 rows, 345 total | PASS |
| Frontmatter lint | `python3 scripts/lint_skill_md.py skills --format text` | RESULT: PASS | PASS |
| Version drift | `python3 scripts/check_version_drift.py --format text` | RESULT: PASS | PASS |
| Description mirror | python byte-identity check | True | PASS |
| urls.json | json load + asserts | OK | PASS |

### Probe Execution

Step 7c: SKIPPED. No probe scripts are declared by the phase plans.

### Requirements Coverage

| Requirement | Source Plan | Description | Status | Evidence |
|-------------|-------------|-------------|--------|----------|
| ASVS-01 | 08-01, 08-02 | `asvs.md` chapter headers re-anchored to the 5.0.0 V-series (14 to 17 chapters; V1 Architecture removed; the named remaps) | SATISFIED | Truth 1 and 2; 17 V headers match CSV |
| ASVS-02 | 08-01, 08-03 | SKILL.md frontmatter/index, SKILL-STRUCTURE mirror, README describe the closed remap rather than the "4.0.3-numbered, deferred" gap | SATISFIED | Truth 2 and 4; disclosure grep empty; zero 4.0.3 hits in prose files |
| ASVS-03 | 08-01, 08-02 | Inline requirement IDs spot-checked against the official raw mapping YAML | SATISFIED | Truth 3; every ID is a mapping key, mapping named and hashed |

Plan frontmatter `requirements` across 08-01/02/03 collectively cover ASVS-01, ASVS-02 and ASVS-03. REQUIREMENTS.md maps exactly these three IDs to Phase 8. No orphaned requirements. (REQUIREMENTS.md checkboxes still show Pending; the orchestrator owns those.)

### Anti-Patterns Found

None blocking. Debt-marker scan (`TBD|FIXME|XXX|TODO|HACK|PLACEHOLDER`) over the five modified files: zero hits. No stub content: the only compact sections are V10 and V17, which are intentional per plan and disclosed in the file.

### Review Findings (08-REVIEW.md) vs Success Criteria

| Finding | Bears on a roadmap SC? | Disposition |
|---------|------------------------|-------------|
| WR-01 V10/V17 not enumerated | No. SC1-4 require chapter structure, no stale disclosure, ID traceability, and prose sync; none require every requirement to be listed. Every ID that is cited is verified. It does weaken the file's practical usefulness for OAuth/OIDC compliance reviews. | Advisory (WARNING). Recommend a follow-up: enumerate V10 and V17, or add "report as not assessed if the Source chapter cannot be fetched" to asvs.md and SKILL.md. |
| WR-02 SKILL.md "read end-to-end" | Not in SC4 (which concerns edition labelling), but it sits in the same SKILL.md index zone and contradicts asvs.md's own guidance, and the file grew roughly 4.5x. | Advisory (WARNING). Small SKILL.md:39-41 edit recommended. |
| WR-03 translation structural note | Does not touch SC3: the claim concerns chapter provenance, not any cited ID. It is a factual imprecision confirmed against the mapping (10.4.9 and 9.1.1 are moved, not added). | Advisory (WARNING). One-sentence rewording recommended; project Accuracy constraint applies. |
| IN-01 "about 70%" (actual 73.3%) | No | Info |
| IN-02 two over-wide lines (832, 1028) | No | Info, cosmetic |

None of the five findings falsifies a success criterion. They are follow-up quality items and should not block phase closure; they may be bundled into Phase 10's consistency sweep or a quick fix.

### Human Verification Required

None. The two manual-only items in 08-VALIDATION.md (paraphrase faithfulness, banner free of 4.0.x framing) were performed here: 8 bullets checked against the CSV and the first 96 lines of asvs.md read. Neither shows a defect.

Note: 08-VALIDATION.md still shows `status: draft` / `nyquist_compliant: false`; this is a tracking artifact, not a goal gap.

### Gaps Summary

No gaps. The phase goal is achieved in the codebase: `asvs.md` now has genuine 17-chapter 5.0.0 structure, the contradictory v1.0 disclosure is removed (not reworded), all cited IDs are verified against the official pinned mapping and CSV, and the four prose surfaces plus `owasp-urls.json` are in sync. Three review warnings remain as non-blocking advisories.

---

_Verified: 2026-10-04_
_Verifier: Claude (gsd-verifier)_
