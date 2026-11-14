---
phase: 11-pre-baseline-debt-paydown
reviewed: 2026-11-14T00:00:00Z
depth: standard
files_reviewed: 9
files_reviewed_list:
  - CONTRIBUTING.md
  - README.md
  - skills/owasp-security-audit/SKILL.md
  - skills/owasp-security-audit/references/asvs.md
  - skills/owasp-security-audit/references/kubernetes-top10.md
  - skills/owasp-security-audit/references/llm.md
  - skills/owasp-security-audit/references/masvs.md
  - skills/owasp-security-audit/references/owasp-urls.json
  - tests/test_asvs_chapters.py
findings:
  critical: 0
  warning: 1
  info: 3
  total: 4
status: issues_found
---

# Phase 11: Code Review Report

**Reviewed:** 2026-11-14
**Depth:** standard
**Files Reviewed:** 9
**Status:** issues_found

## Summary

Reviewed the diff `8f44d10..HEAD` for the nine scoped files. Because this is a security reference, I checked the new content against primary sources instead of reading it for plausibility:

- **ASVS V10 and V17 enumeration:** I downloaded the ASVS 5.0.0 CSV at the pinned commit `2b30071...` and compared it with `asvs.md` by script. All 345 requirement IDs match. The set difference is empty in both directions, and every requirement sits under the correct level heading. The 36 V10 and 12 V17 paraphrases are faithful to the CSV text. I found no dropped qualifiers, such as the 10.4.3 L3 one-minute limit or the 10.4.5 rotation caveat, and no level inversions.
- **Test sums:** The `EXPECTED` table in `test_asvs_chapters.py` sums to 70 / 183 / 92 = 345, which matches the prose in `asvs.md` lines 37-38. The "three quarters (253 of 345)" wording is arithmetically right (73.3%).
- **Test run:** `python3 -B -m unittest discover` passes (5 tests). `check_edition_consistency.py`, `lint_skill_md.py` and `check_version_drift.py` all PASS.
- **MASVS and MASWE claims:** I confirmed live that `MAS-EUDIW` exists as a MAS profile, that MASWE-0001 maps to both MASVS-STORAGE-1 and MASVS-CRYPTO-2, and that MASWE v1.0.0 lists 78 weaknesses. The skill cites exactly two MASWE IDs (0001 and 0026), so "two of its 78 IDs" is correct in `README.md`, `SKILL.md` and `masvs.md`.
- **Date consistency:** The ASVS retrieval date is `2026-11-14` in all three places: `asvs.md:26`, `README.md:72` and `owasp-urls.json:76`.
- **Cross-references:** The `SKILL.md` pointer to the section "Using this chapter-by-chapter" resolves (`asvs.md:1397`). The "V16 and V17 have no L1" claim is consistent with the chapter table. The K06/K08 note in `kubernetes-top10.md` points to the real "New in 2025" table.
- **Markdown:** The re-wrapped bullets (`11.2.2`, `14.3.1`) keep valid list structure.

There are no correctness or security defects. The one warning is that the new regression test is weaker than its docstring claims. The info items are minor.

Necessity review: not performed. No necessity findings are reported, so `necessity:` is omitted.

## Warnings

### WR-01: ASVS regression test pins only counts, so wrong or misplaced IDs pass

**File:** `tests/test_asvs_chapters.py:22-40, 78-99`
**Issue:** The module docstring says pinning the counts means `asvs.md` "cannot silently lose a requirement, file one under the wrong level or the wrong chapter". The test only counts bullets per (chapter, level) and checks that IDs are unique and that each ID's first number equals its chapter. These errors all pass:

- A typo to an ID that does not exist. `v5.0.0-10.4.99` is unique and in chapter 10, so it passes.
- A swap of IDs between two requirements at the same level and chapter, for example swapping the descriptions or IDs of 10.3.1 and 10.3.2.
- Exchanging one L2 bullet and one L3 bullet inside a chapter. The per-level counts stay the same only if the two moves cancel. Within a single chapter this is rare, but nothing detects the wrong ID being attached to a bullet.

The prose table in `asvs.md` (lines 60-79, the "Requirements" and "L1 / L2 / L3" columns) is also not cross-checked against `EXPECTED` or the bullets. The table and the bullets can drift apart and the test stays green. In a reference whose value is accurate IDs, this is the gap that could mislead an auditor, because a mis-cited ID passes silently.
**Fix:** Keep the test offline but pin the actual ID-to-level map for at least the chapters that were hand-enumerated (V10 and V17). The simplest form is a per-chapter ID-to-level dict:

```python
EXPECTED_IDS = {
    17: {1: ["17.1.1", "17.2.1", ...], 2: [...], 3: [...]},
}
```

Or compare against a committed, checksummed snapshot of `(id, level)` pairs from the pinned CSV. Also add a check that the chapter-table row for each chapter (parsed from the `| V<n> |` rows) equals `EXPECTED[n]`. Alternatively, soften the docstring to say it guards counts only.

## Info

### IN-01: Test sets `sys.dont_write_bytecode` after imports, so it is partly ineffective

**File:** `tests/test_asvs_chapters.py:17-19`
**Issue:** `sys.dont_write_bytecode = True` runs after the module has already been compiled and imported by unittest. Other modules imported later benefit, but this module's own `.pyc` has already been written when the flag is set. It is harmless, since `__pycache__/` and `*.pyc` are in `.gitignore`, and `CONTRIBUTING.md` correctly relies on `-B`. The line is nearly dead code and implies a guarantee it does not provide.
**Fix:** Remove the line and rely on `-B` as documented. If it is kept, add a comment saying it is best-effort.

### IN-02: `SKILL.md` sends the reader to a section at the end of a 1,400-line file without saying so

**File:** `skills/owasp-security-audit/SKILL.md:39-46`
**Issue:** The new instruction says to map code to V-chapters "with that file's chapter table, then read only those chapters, following its section 'Using this chapter-by-chapter'". The chapter table is at `asvs.md:60`, but "Using this chapter-by-chapter" is at line 1397. An agent told not to read the file start to finish must grep to find that section, and the wording does not hint that it is near the end. This is a small usability gap in the scoping fix, not a correctness error.
**Fix:** Add a locator, for example: "(the chapter table is near the top; the section 'Using this chapter-by-chapter' is near the end; grep for either heading)".

### IN-03: Hard-coded "78 IDs" count has no drift check

**File:** `README.md:73`, `skills/owasp-security-audit/SKILL.md:396-397`, `skills/owasp-security-audit/references/masvs.md:56-57`
**Issue:** "two of its 78 IDs" and "78 weaknesses" are duplicated prose. I verified that both numbers are correct today. `check_edition_consistency.py` does not cover them. If a MASWE point release changes the count, or a third MASWE ID is added to `masvs.md`, the three copies can drift independently. The phrase "the skill cites two" is also sensitive to the `masvs.md` table gaining a row.
**Fix:** Either state the count once (in `masvs.md`) and have the other two places refer to it without a number, or extend `check_edition_consistency.py` to assert that the number of `MASWE-` rows in `masvs.md` matches the "two" claim.

---

_Reviewed: 2026-11-14_
_Reviewer: Claude (gsd-code-reviewer)_
_Depth: standard_
