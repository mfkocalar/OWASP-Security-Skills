---
phase: 11-pre-baseline-debt-paydown
verified: 2026-11-14T22:00:00Z
status: human_needed
score: 10/10 must-haves verified
covered_files:
  - ".planning/phases/11-pre-baseline-debt-paydown/11-01-PLAN.md"
  - ".planning/phases/11-pre-baseline-debt-paydown/11-01-SUMMARY.md"
  - ".planning/phases/11-pre-baseline-debt-paydown/11-02-PLAN.md"
  - ".planning/phases/11-pre-baseline-debt-paydown/11-02-SUMMARY.md"
  - ".planning/phases/11-pre-baseline-debt-paydown/11-03-PLAN.md"
  - ".planning/phases/11-pre-baseline-debt-paydown/11-03-SUMMARY.md"
  - "CONTRIBUTING.md"
  - "README.md"
  - "skills/owasp-security-audit/SKILL.md"
  - "skills/owasp-security-audit/references/asvs.md"
  - "skills/owasp-security-audit/references/kubernetes-top10.md"
  - "skills/owasp-security-audit/references/llm.md"
  - "skills/owasp-security-audit/references/masvs.md"
  - "skills/owasp-security-audit/references/owasp-urls.json"
  - "tests/test_asvs_chapters.py"
covered_digest: "v4:sha256:8530c26bf342b3cfe1fc70a89b28dc441484214f82455f80ef2c8e5b1726483e"
behavior_unverified: 0
overrides_applied: 0
human_verification:
  - test: "Open skills/owasp-security-audit/references/asvs.md next to the pinned CSV (OWASP/ASVS commit 2b300716ebbef654788d0a14d6c878cecc70c2e9, 5.0/docs_en/..._5.0.0_en.csv) and compare the V10/V17 paraphrases for 10.4.1-10.4.5, 10.3.5, 10.5.5 and 17.2.1 (the plan-designated meaning check). Skim a few others if desired."
    expected: "Each bullet keeps every qualifier, number, protocol and condition its CSV row states, adds none, and sits under the CSV's level heading. This verifier's own side-by-side read of those eight rows found no discrepancy, so a clean confirm is the expected outcome."
    why_human: "Prohibition 'MUST NOT add to or drop from asvs.md anything the pinned CSV row states' is judgment-tier (verification: judgment). Mechanical gates cover IDs, levels, counts, verbatim-copy and named tokens, but whether a paraphrase preserves meaning is a semantic call. The checks done so far (reviewer and verifier) are both LLM reads, so the result is recorded as a non-authoritative LLM-judge verdict and flagged for human confirmation. It does not block Phase 12/13 from starting if you accept it."
---

# Phase 11: Pre-Baseline Debt Paydown Verification Report

**Phase Goal:** The skill the baseline measures is the fixed one. Every ASVS chapter is enumerated, the auditor reads ASVS by chapter instead of end-to-end, the deferred v1.1 review nits are closed, `tests/` ships publicly, and the closing commit is recorded as the baseline SHA.
**Verified:** 2026-11-14
**Status:** human_needed
**Re-verification:** No, initial verification

All five ROADMAP success criteria and the plan-level truths are met in the codebase. The only open item is the plan-designated human meaning check on the V10/V17 paraphrases, held open because it is a judgment-tier prohibition (see Human Verification Required). There are no gaps.

## Goal Achievement

### Observable Truths

| # | Truth | Status | Evidence |
|---|-------|--------|----------|
| 1 | SC1: `asvs.md` lists every V10 and V17 requirement as a `v5.0.0-X.Y.Z` bullet at its CSV level; per-chapter distinct-ID count equals the pinned CSV's for all 17 chapters; CC BY-SA 4.0 header kept | VERIFIED | Downloaded the CSV at the pinned commit and parsed it independently (`python3 -I`): 345 CSV IDs, 345 bullets in asvs.md, 0 missing, 0 extra, 0 duplicates, 0 level or chapter mismatches. Distinct `v5.0.0-` IDs anywhere in the file also total 345, with equal per-chapter counts (V10 36, V17 12, all 17 equal). V17 has no `**L1**` group. Line 3 carries `CC BY-SA 4.0`; the banner still pins `2b300716...`. |
| 2 | SC2: audit `SKILL.md` no longer says read `asvs.md` end-to-end; says map code to V-chapters then read those chapters; lint passes; frontmatter and `docs/SKILL-STRUCTURE.md` mirror unchanged | VERIFIED | SKILL.md lines 39-46 now say "do not read `references/asvs.md` start to finish. Map the code under review to V-chapters ... following its section 'Using this chapter-by-chapter'". `grep -c end-to-end` is 0, `V-chapters` is 1. `git diff 8f44d10 HEAD` on SKILL.md has exactly 2 hunks (the ASVS passage and the MASWE index wording). Lines 1-4 are byte-identical to 37e457e; `docs/SKILL-STRUCTURE.md` has 0 diff lines against 37e457e. `lint_skill_md.py skills --format text` ends `RESULT: PASS` (mirror checks included). The target section exists (`asvs.md:1397`). |
| 3 | SC3: each of the nine deferred nits has a recorded disposition (fixed in a named commit or closed with a one-line reason) | VERIFIED | 11-02-SUMMARY.md has the nine-row table in the required order. All cited SHAs resolve (`git cat-file -e`), and each fix commit's subject names its nit and touches the target file (e56d792 K06/K08 note at `kubernetes-top10.md:647`; e4b00b7 caveat at `llm.md:86`; 38476b8 "three quarters (253 of 345)" at `asvs.md:44`; d19e8b7 re-wrap, max bullet width 80; 840afdd and 65a717d in masvs.md; 11469c4 in SKILL.md and README). The two closures were checked against the tree: 3d5d59c changed the vulnerable-patterns.md index row to LLM01/LLM02/LLM03/LLM06 and `prompt-injection.txt` headings now run LLM01, LLM02, LLM03, LLM06; 1716d77 rewrapped llm.md. Phase 9 IN-01 closure quotes the reviewer's caveat. STATE.md Deferred Items rows point to Phase 11 and are marked pending verification. |
| 4 | SC4: README tree and release pathspec list `tests/`; CONTRIBUTING documents `python3 -B -m unittest discover`, which passes from a clean checkout | VERIFIED | README tree has a `tests/` block (`test_asvs_chapters.py`, `test_quick_scan.py`) between `scripts/` and `LICENSE`. CONTRIBUTING has `### Running the tests` and release step 3 running all four commands. Pathspec `skills docs scripts tests README.md CONTRIBUTING.md NOTICE .claude-plugin install.sh .gitignore` is in ROADMAP.md line 224 and 10-03-SUMMARY.md lines 260 and 262, with no `.planning` or `.claude` token. Tests, NOTICE and .gitignore are git-tracked. In a fresh clone at C: `python3 -B -m unittest discover -v` ran both test modules (5 tests), `OK`, and left no `__pycache__` or `.pyc`. |
| 5 | SC5: four gates pass at the closing commit and that SHA is recorded in STATE.md as the baseline SHA, no tag on local main | VERIFIED | STATE.md line 39 records the full 40-char `5c7f05e6b3f06269ab211364ac181c0ec7c38476`. `git log -1 -- . ':(exclude).planning' ':(exclude).claude'` returns exactly that SHA. `git diff --quiet C HEAD -- . ':(exclude).planning' ':(exclude).claude'` exits 0. In a fresh clone checked out at C (run by this verifier): `lint_skill_md.py skills`, `check_edition_consistency.py`, `check_version_drift.py` each end `RESULT: PASS`, unittest `OK`. Tags are only v1.0 and v1.1; none point at C or HEAD. Branch is `main`; `origin/main` (034b933) equals the remote's head, so nothing was pushed. Working tree is clean. |
| 6 | Plan 01: no 12-word run of the pinned CSV appears in asvs.md | VERIFIED | Independent 12-gram scan of all 345 CSV rows against asvs.md: 0 rows with a verbatim run. |
| 7 | Plan 01: new regression test fails when a bullet is removed, passes otherwise; retrieval date moved consistently | VERIFIED | In the scratch clone, deleting one bullet line made the suite fail (`344 != 345`, 2 failures); restoring it gave `OK`. Retrieval date is `2026-11-14` at `asvs.md:26`, `README.md:72`, `owasp-urls.json:76`; `check_edition_consistency.py` PASS. |
| 8 | Plan 02: only the ASVS passage and the MASWE wording changed in SKILL.md; non-ASVS standards keep whole-file reading | VERIFIED | Two hunks only (`@@ -36` and `@@ -389`). The passage still says "read the whole reference file" for standard-by-standard reviews, with ASVS as the stated exception. The `masvs.md` edits (non-exhaustive profiles naming MAS-EUDIW, MASWE-0001 second group note) and README/SKILL.md "weakness enumeration ... two of its 78 IDs" are present. |
| 9 | Plan 03: baseline record sequence holds (C is the last product commit; D touches only STATE.md; SUMMARY committed after) | VERIFIED | History: 5c7f05e (C, README/CONTRIBUTING), d14ab7d (pathspec, planning-only), 6841d7d (D, record), 352e095 (SUMMARY), 6ee2be8 (review). Product-path diff C..HEAD is empty. |
| 10 | Requirements traceability: DEBT-01..04 are all claimed by plans and map to Phase 11 | VERIFIED | See Requirements Coverage. No orphans. |

**Score:** 10/10 truths verified (0 present, behavior-unverified)

### Required Artifacts

| Artifact | Expected | Status | Details |
|----------|----------|--------|---------|
| `skills/owasp-security-audit/references/asvs.md` | V10 (36) and V17 (12) as bullets at CSV levels; 345 total | VERIFIED | Counts and levels match the CSV; wired from SKILL.md and the test. |
| `skills/owasp-security-audit/references/owasp-urls.json` | ASVS retrieval date 2026-11-14 | VERIFIED | Line 76. |
| `README.md` | ASVS row date; `tests/` in tree; MASWE wording | VERIFIED | Lines 72, 73 and the tree. |
| `tests/test_asvs_chapters.py` | Offline per-chapter, per-level count test | VERIFIED (see WR-01) | Runs in discovery, fails on a removed bullet. Pins counts only. |
| `skills/owasp-security-audit/SKILL.md` | Chapter-scoped ASVS wording | VERIFIED | Lines 39-46. |
| `CONTRIBUTING.md` | `### Running the tests` and release step 3 | VERIFIED | Present. |
| `.planning/STATE.md` | Baseline SHA line | VERIFIED | Line 39. |
| kubernetes-top10.md, llm.md, masvs.md | Nit fixes | VERIFIED | Content present at the cited lines. |

### Key Link Verification

| From | To | Via | Status | Details |
|------|----|-----|--------|---------|
| SKILL.md compliance passage | asvs.md "Using this chapter-by-chapter" | named section | WIRED | Section exists at `asvs.md:1397`; chapter table at line 60. |
| SKILL.md description | docs/SKILL-STRUCTURE.md quote | byte mirror | WIRED | Lint `mirror-byte-identical` PASS; frontmatter unchanged. |
| asvs.md banner date | README ASVS row | `check_edition_consistency` readme-matrix | WIRED | PASS. |
| tests/test_asvs_chapters.py | asvs.md | path join from `__file__` | WIRED | Test fails on a mutated copy. |
| STATE.md Baseline SHA | commit C | last-product-commit equality | WIRED | Equal. |
| CONTRIBUTING step 3 | tests/ | unittest discovery | WIRED | Command present and passes. |

### Data-Flow Trace (Level 4)

Not applicable. The phase delivers reference prose, one test and docs; nothing renders dynamic data.

### Behavioral Spot-Checks

| Behavior | Command | Result | Status |
|----------|---------|--------|--------|
| Unit suite passes at C, no bytecode left | `python3 -B -m unittest discover -v` in a fresh clone at C | 5 tests OK, no `__pycache__` | PASS |
| Count test catches a lost requirement | delete one bullet in scratch clone, run suite | FAILED (344 != 345); restored OK | PASS |
| Chapter, level, ID parity with pinned CSV | independent `python3 -I` parser vs the pinned CSV | 0 missing, 0 extra, 0 mismatch | PASS |
| No verbatim copying | 12-gram scan of all CSV rows | 0 hits | PASS |
| Named-value fidelity, all 48 V10/V17 rows | scan CSV row numbers, acronyms and quoted literals against the bullet | 107 tokens, 0 missing | PASS |

### Probe Execution

SKIPPED: the phase declares no probe scripts (`scripts/*/tests/probe-*.sh` absent; no probe path in any PLAN or SUMMARY).

### Requirements Coverage

| Requirement | Source Plan | Description | Status | Evidence |
|-------------|-------------|-------------|--------|----------|
| DEBT-01 | 11-01 | V10/V17 enumerated as versioned bullets at CSV levels from the pinned commit | SATISFIED | Truths 1, 6, 7. |
| DEBT-02 | 11-02 | SKILL.md ASVS guidance is chapter-scoped, not end-to-end | SATISFIED | Truths 2, 8. |
| DEBT-03 | 11-01, 11-02 | Nine deferred nits fixed or closed with reason | SATISFIED | Truth 3 (the 11-01 plan fixes Phase 8 IN-01/02; the 11-02 plan fixes the rest and holds the table). |
| DEBT-04 | 11-03 | `tests/` in release pathspec and README tree; CONTRIBUTING documents the unittest command | SATISFIED | Truth 4. |

All four IDs appear in PLAN `requirements:` frontmatter and in REQUIREMENTS.md; REQUIREMENTS.md maps no other ID to Phase 11, so there are no orphans. The DEBT-01..04 checkboxes and the ROADMAP phase checkbox are intentionally unticked pending a passing verdict, as instructed; not a gap.

### Prohibition Results

| Prohibition (plan) | Tier | Result |
|--------------------|------|--------|
| 11-01 transparency: no ID, level, number, threshold, protocol or named value added to or dropped from asvs.md versus the pinned CSV row | judgment | Mechanical parts verified (IDs, levels, counts, 107 named tokens). Meaning fidelity: non-authoritative LLM-judge verdict "no violation" from the reviewer and this verifier; flagged `unverified-prohibition: human review recommended` (see Human Verification Required). |
| 11-01 attribution: no verbatim paste (12-word run), CC BY-SA 4.0 header and pinned Source kept | judgment | Verified deterministically: 0 verbatim runs, header at line 3, banner pin intact. |
| 11-02 transparency: no SKILL.md change beyond the ASVS passage and MASWE wording; frontmatter untouched | judgment | Verified deterministically: 2 hunks, frontmatter and mirror byte-identical. |
| 11-02 DEBT-03: no nit recorded fixed without a resolvable naming commit; no closure contradicted by the file | judgment | Verified: all SHAs resolve and name their nits; both closures checked against current files (Truth 3). |
| 11-03 privacy: no push, tag, release run, release branch; `.planning`/`.claude` out of the pathspec | judgment | Verified deterministically: no tag at C or HEAD, branch `main`, `origin/main` unchanged, pathspec has neither token. |
| 11-03 transparency: no baseline SHA without gates at that commit; DEBT-01..04 and ROADMAP row unticked | judgment | Verified: gates re-run by this verifier at C in a fresh clone; REQUIREMENTS and ROADMAP boxes unticked. |

### Anti-Patterns Found

| File | Line | Pattern | Severity | Impact |
|------|------|---------|----------|--------|
| (added lines in the nine product files) | - | `TBD`/`FIXME`/`XXX`/`TODO`/`HACK` | none | Scan of added lines found none. |
| `tests/test_asvs_chapters.py` | 22-40, 78-99 | Test pins counts and ID uniqueness only (review WR-01) | Warning | A mistyped or swapped ID at the same level and chapter would still pass. The ROADMAP SC1 and the plan truth require count equality, which it does enforce, so this is not a must-have failure. The module docstring claims more than the test checks. |
| `tests/test_asvs_chapters.py` | 17-19 | `sys.dont_write_bytecode` set after import (review IN-01) | Info | Ineffective for its own module; harmless because `-B` is documented and `.gitignore` covers pyc. |
| `skills/owasp-security-audit/SKILL.md` | 39-46 | Pointer to a section near the end of a 1,400-line file with no locator (review IN-02) | Info | A reader must grep for the heading. Usability only. |
| README.md, SKILL.md, masvs.md | 73, 396, 56 | Hard-coded "two of 78" MASWE counts, no drift check (review IN-03) | Info | Correct today (verified by the reviewer). |

These four findings are recorded as `open` in 11-REVIEW-DISPOSITION.md. They are advisory; none contradicts a must-have. Any fix would be a product-file commit and would force Plan 03 Task 3 to re-record the baseline SHA, so decide on them before the baseline is relied on.

### Human Verification Required

#### 1. ASVS V10/V17 paraphrase meaning check

**Test:** Compare the `asvs.md` bullets for `v5.0.0-10.4.1` to `10.4.5`, `10.3.5`, `10.5.5` and `17.2.1` (the rows the plans flagged) against the pinned CSV rows. Optionally skim the rest of V10 and V17.
**Expected:** No qualifier, number, protocol or condition is dropped or added, and each bullet is under the CSV's level heading.
**Why human:** The related prohibition is judgment-tier. This verifier read those eight rows side by side with the CSV and found every qualifier preserved (for example the 10 minute and 1 minute code lifetimes in 10.4.3; the rotation caveat in 10.4.5; DPoP and mTLS in 10.3.5; `logout+jwt`, `event`, `nonce` and the 2-minute example in 10.5.5). The reviewer reported the same for all V10 and V17 rows. Both are LLM reads of LLM-written text, so the verdict is non-authoritative. A human confirm is cheap and closes the project's accuracy constraint. If you judge the two LLM passes plus the mechanical named-token sweep sufficient, accept this item and proceed.

### Gaps Summary

No gaps. Every ROADMAP success criterion and plan truth is verified against the code and git history, and I re-ran the four gates at the baseline SHA myself instead of relying on the SUMMARY. The status is `human_needed` only because of the flagged judgment-tier fidelity prohibition above; it carries no failing check. After you resolve it, the orchestrator can tick DEBT-01..04 and the Phase 11 ROADMAP row. Note for the baseline: fixing any open review finding (WR-01 especially) changes a product file after C, so the SHA would need to be re-recorded.

---

_Verified: 2026-11-14_
_Verifier: Claude (gsd-verifier)_
