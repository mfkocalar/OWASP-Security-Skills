---
phase: 08-asvs-5-0-0-v-series-remap
reviewed: 2026-10-04T17:45:00Z
depth: standard
files_reviewed: 5
files_reviewed_list:
  - skills/owasp-security-audit/references/asvs.md
  - skills/owasp-security-audit/SKILL.md
  - docs/SKILL-STRUCTURE.md
  - README.md
  - skills/owasp-security-audit/references/owasp-urls.json
findings:
  critical: 0
  warning: 3
  info: 2
  total: 5
status: issues_found
---

# Phase 8: Code Review Report

**Reviewed:** 2026-10-04T17:45:00Z
**Depth:** standard
**Files Reviewed:** 5
**Status:** issues_found

## Summary

Docs/JSON only. The reviewer fetched the pinned sources from
`OWASP/ASVS` commit `2b300716ebbef654788d0a14d6c878cecc70c2e9` (the CSV and the
`mapping_v5.0.0_to_v4.0.3.yml`, whose sha256 matches the banner) and checked
`asvs.md` against them programmatically.

Verified correct, no defects:

- All 17 chapter names and all section lists (including V10 and V17) match the CSV exactly.
- All 17 per-chapter totals and L1/L2/L3 splits in the chapter table match the CSV. The grand total is 345 (70/183/92), as stated.
- All 297 enumerated requirement IDs are real CSV rows, each filed under the correct chapter and the correct level heading. There are no duplicates and none missing (V10 and V17 are intentionally summarised).
- Every cited ID is a key of the pinned `v5.0.0 -> v4.0.3` mapping file.
- Spot-checked numeric and threshold claims against the CSV text: 6.2.1, 6.2.4, 6.5.2, 6.5.4, 6.5.5, 6.7.2, 3.3.5, 3.4.1, 11.2.3, 11.4.3, 11.5.1 and others. All are accurate. A script comparing every number in each `asvs.md` entry with its CSV row found no unexplained differences.
- All 17 `Source:` blob URLs resolve (HTTP 200).
- The translation examples hold: `v4.0.3-3.2.1` maps to `v5.0.0-7.2.4`, `v4.0.3-10.3.2` maps to `v5.0.0-15.2.4`, and `v4.0.3-2.1.1` was the 12-character rule.
- The claim that `v5.0.0-6.2.10` was corrected after the release tag holds. The tag's mapping row lacks `SPLIT FROM v4.0.3-2.1.7`, while the pinned commit has it. The CSV is byte-identical between the tag and the pin.
- `owasp-urls.json` parses as valid JSON.
- `SKILL.md` description is 767 characters, below the 1024 limit, and `lint_skill_md.py` passes.
- README, SKILL.md, SKILL-STRUCTURE.md, owasp-urls.json and the asvs.md banner agree on the edition (5.0.0), the V1-V17 numbering and the retrieval date (2026-10-04).
- No leftover 4.0.3 numbering exists anywhere in tracked files outside the asvs.md translation section. Every remaining `4.0.3` mention is a versioned `v4.0.3-` ID or file name.

No blockers. The three warnings concern coverage and workflow fit, plus one inaccurate narrative claim in the translation notes.

## Warnings

### WR-01: V10 (OAuth and OIDC) and V17 (WebRTC) requirements are not enumerated, so an "ASVS L2" review cannot be completed from the file

**File:** `skills/owasp-security-audit/references/asvs.md:784-796` (V10) and `:1214-1224` (V17)
**Issue:** 48 of 345 requirements (14%) are not listed. V10 alone holds 36 requirements, 24 of them L2, and is the chapter most likely to be hit when a user pastes OAuth or OIDC auth code. The file defers to "open the Source chapter", which means a network fetch of the pinned GitHub file. The skill's own workflow (SKILL.md:39-41) tells the model to walk through each relevant requirement for compliance questions. For V10 and V17 the model has no requirement IDs or text to cite and no offline fallback. It will either skip them silently, so the L2 verdict is incomplete, or invent IDs, which the "Accuracy" constraint forbids. Only the five L1 IDs (`10.4.1` to `10.4.5`) are named, with no per-requirement summary.
**Fix:** Either enumerate V10 (at least the L1 and L2 items) and V17 in the same L1/L2/L3 bullet format as the other chapters, or state explicitly in the file and in SKILL.md that these two chapters must be fetched. Add an instruction to report them as "not assessed (reference not loaded)" if the fetch is impossible, instead of treating the chapter as passed. Example SKILL.md addition: "For V10/V17, fetch the Source chapter; if unavailable, mark the chapter 'not assessed'."

### WR-02: SKILL.md instructs reading the (now 1,288-line) reference "end-to-end" for compliance questions

**File:** `skills/owasp-security-audit/SKILL.md:39-41` (with `skills/owasp-security-audit/references/asvs.md`, 1,288 lines)
**Issue:** The routing text reads: "For a standard-by-standard compliance review ... read the reference file end-to-end and walk through each relevant requirement." Before Phase 8, `asvs.md` was roughly 270 lines. It is now 1,288 lines (about 37k tokens by sampling). `asvs.md` itself (lines 1230-1247) says to identify applicable chapters and then walk only those. The two instructions conflict. Following SKILL.md literally loads the whole file into a context that already holds the audited code, which defeats the progressive-disclosure design the project's Format constraint calls for.
**Fix:** Update SKILL.md:39-41, for example: "For an ASVS compliance review, read the chapter table and 'Using this chapter-by-chapter' first, then open only the chapter sections the code touches. For other standards, read the reference end-to-end." Consider a note that `asvs.md` is the one large reference.

### WR-03: Translation-section structural notes overstate how "new" V9, V10 and V3 are

**File:** `skills/owasp-security-audit/references/asvs.md:1283-1286`
**Issue:** The text says "V3, V9, V10, V15 and V17 are new chapters. V10 and V17 hold wholly new content; V3 and V9 gather material that used to sit in other chapters (the token material was part of session management)". Checked against the pinned mapping:
- V10 is not "wholly new". `v5.0.0-10.4.9` is `MODIFIED, MOVED FROM v4.0.3-3.5.1`, and the other 35 requirements are ADDED.
- V9 does not "gather" much existing material. Only `v5.0.0-9.1.1` is moved (from `v4.0.3-3.5.3`). The other six requirements (`9.1.2`, `9.1.3`, `9.2.1` to `9.2.4`) are ADDED.
- V3 and V15 are not new numbers. `V3` was Session Management in 4.0.3, and the same file says every V-number means a 5.0.0 chapter. The sentence only works if "new" means "new by name".

For a skill whose Accuracy constraint says a public security reference loses credibility if it is wrong, these are checkable factual statements that the mapping file contradicts. Reviewers will read them as guidance on which old IDs to expect in V9 and V10.
**Fix:** Reword to match the mapping, for example: "V9 and V10 are almost entirely new (V9 carries one requirement over from the old session-management chapter, V10 one; V17 none). V3 and V15 are new chapters under numbers the old edition used for different topics (V3 was session management)."

## Info

### IN-01: "About 70%" understates the L1+L2 share

**File:** `skills/owasp-security-audit/references/asvs.md:42-43`
**Issue:** L1 plus L2 is 70 + 183 = 253 of 345 requirements, which is 73.3%. The wording "about 70%" is loosely acceptable but is stated next to exact counts (70/183/92) two lines earlier, so the imprecision stands out. "About a fifth" for L1 (20.3%) is correct.
**Fix:** Use "about three quarters (253 of 345)" or "about 73%".

### IN-02: Two list items break the file's 80-column wrap

**File:** `skills/owasp-security-audit/references/asvs.md:832` and `:1028`
**Issue:** Line 832 ("cryptographic break can be answered. Replacing keys and passwords and re-encrypting data must") and line 1028 ("authenticated is wiped from client storage such as the browser DOM. The `Clear-Site-Data` response") are about 95 to 100 characters, while the surrounding prose wraps at about 80. The cause is apparent hand-editing after generation. Cosmetic only, but it shows up in diffs.
**Fix:** Re-wrap those two paragraphs to match the rest of the file.

---

_Reviewed: 2026-10-04T17:45:00Z_
_Reviewer: Claude (gsd-code-reviewer)_
_Depth: standard_
