---
phase: 10-cross-cutting-consistency-sweep
reviewed: 2026-11-09T00:00:00Z
depth: standard
files_reviewed: 10
files_reviewed_list:
  - scripts/check_edition_consistency.py
  - skills/owasp-security-audit/references/owasp-urls.json
  - skills/secure-coding-practices/references/owasp-urls.json
  - skills/owasp-security-audit/SKILL.md
  - skills/owasp-security-audit/references/asvs.md
  - skills/owasp-security-audit/references/kubernetes-top10.md
  - skills/owasp-security-audit/references/masvs.md
  - docs/SKILL-STRUCTURE.md
  - README.md
  - CONTRIBUTING.md
findings:
  critical: 0
  warning: 9
  info: 3
  total: 12
status: issues_found
---

# Phase 10: Code Review Report

**Reviewed:** 2026-11-09
**Depth:** standard
**Files Reviewed:** 10
**Status:** issues_found

(Saved by the orchestrator from the gsd-code-reviewer hand-back; content verbatim.)

## Summary

The checker runs clean today, but several rules have demonstrable false negatives. They were confirmed by running the compiled regexes against probe strings, so they are not speculation.

The main gaps:
- The LLM rule misses OWASP's official title for the edition.
- The scan is line-by-line over a hard-wrapped repo.
- The mirror check matches substrings, not lines.
- The README check compares editions to constants hard-coded in the script, not to the reference files.
- The checker can pass while having checked nothing.

The markdown and JSON edits check out. The reviewer fetched the official ASVS mapping file at the pinned commit and confirmed the new `asvs.md` structural notes:
- V17 has no 4.0.3 predecessor.
- V9 and V10 each carry exactly one old requirement over (3.5.3 to 9.1.1, 3.5.1 to 10.4.9).
- V3 and V15 are gathered from several old chapters.

## Warnings

### WR-01: `llm-2025-label` misses the official edition title and common phrasings
**File:** `scripts/check_edition_consistency.py:42`
**Issue:** The regex `LLM(?: Top ?10)?(?: \(|\s)2025\b` only matches "LLM", an optional "Top 10", then "2025" with nothing in between. None of these were flagged:
- "OWASP Top 10 for LLM Applications 2025" (the official title)
- "LLM Top 10 for 2025"
- "LLM Top 10 v2025"
- "LLM Top 10 - 2025"
- "LLM01 (2025)"
- "LLM-2025"

The rule is also case-sensitive.
**Fix:** `re.compile(r"\bLLMs?\b[^\n|]{0,40}?\b(?:v|for )?2025\b", re.I)`, plus a narrow ALLOW entry for the existing `Bump Chart.svg` line. Alternatively, add a second rule for "Top 10 for LLM Applications 2025".

### WR-02: Scan is per line, but the repo is hard-wrapped
**File:** `scripts/check_edition_consistency.py:129-135`
**Issue:** Every rule is matched against one line, so a stale label that wraps across a newline is invisible. `top10.md:237` already splits `Vulnerable and` / `Outdated Components` across lines. It is hidden only because of the whole-file allow (WR-04). Wrapped `ASVS`/`v4`, `LLM Top 10`/`(2025)` and `4.0.`/`3` are all undetected.
**Fix:** Match against whitespace-normalised text and map the offsets back to line numbers, or run multi-line regexes over the full text.

### WR-03: Mirror check uses substring counting, not whole-line equality
**File:** `scripts/check_edition_consistency.py:83-90`
**Issue:** `mirror.count(desc.group(0))` counts substrings, so a mirror line with trailing text still passes. Other failure modes:
- A folded `description: >` description is mis-captured.
- CRLF files give a misleading message.
- An empty `skills/*/SKILL.md` glob is a silent vacuous pass.

**Fix:** Count with `mirror.split("\n").count(desc.group(0))`, and fail when the glob is empty.

### WR-04: Allow-list scopes are broader than the history they justify
**File:** `scripts/check_edition_consistency.py:55-59`
**Issue:**
- `top10-2021-label` is allowed for the whole of `top10.md`.
- The section allows exempt every line under `Appendix: 2022` and `Translating 4.0.3 IDs`.
- Future regressions in those places are invisible.

**Fix:** Scope the exemption to line matchers on the crosswalk rows (for example `^\| A\d\d \|`), not to the whole file or section.

### WR-05: `top10-2021-label` rule covers only two labels
**File:** `scripts/check_edition_consistency.py:49`
**Issue:** `A04:2021`, "OWASP Top 10 2021", "Top 10 (2021)", "Identification and Authentication Failures", "Security Logging and Monitoring Failures" and "A10 SSRF" are all undetected.
**Fix:** Add `\bA(?:0[1-9]|10):2021\b` and the renamed titles, and allow-list them narrowly (`top10.md` crosswalk, `broken-access-control.py:8`).

### WR-06: `masvs-level` rule misses real variants
**File:** `scripts/check_edition_consistency.py:44-45`
**Issue:** "MASVS Level 1", lowercase "masvs l1" and "MASVS v2 L1" are not flagged. The tier rule only matches `**L1**` and `(L3 / R)`.
**Fix:** Use `MASVS\b[^\n.]{0,12}\bL(?:evel )?[123]\b` with `re.I`, and widen the tier rule to `\*\*(?:L|Level )[123]\*\*`.

### WR-07: `asvs-4.0.3` has no boundaries, and `asvs-4-edition` is over-broad
**File:** `scripts/check_edition_consistency.py:47-48`
**Issue:** `4\.0\.3` matches "Docker 24.0.3", "v14.0.3" and IP-like strings. `ASVS\s*v?4(?:\.\d)?\b` flags "ASVS 4 levels".
**Fix:** Use `(?<![\d.])4\.0\.3(?!\d)`, and require edition context for the edition rule (`ASVS\s*v?4\.\d`).

### WR-08: README matrix check compares to hard-coded constants and relies on banner order
**File:** `scripts/check_edition_consistency.py:62-68, 146-158`
**Issue:**
- The edition is compared to a constant in the script, not to the reference banner, contrary to the docstring and `CONTRIBUTING.md:73`.
- Banner dates are positional (`banner[0]`/`banner[1]`), so an earlier "Retrieved" line silently shifts them.
- The match is case-sensitive and wrap-sensitive.

**Fix:** Anchor the regex to the "Edition verification:" context, and extract the edition from the reference file. Otherwise, correct the docstring and the CONTRIBUTING wording.

### WR-09: Stale scan can pass having scanned nothing, contradicting the fail-closed claim
**File:** `scripts/check_edition_consistency.py:136-138`
**Issue:** The summary result is always `passed=True`. Zero scanned files still reports PASS.
**Fix:** Set `passed` to `scanned > 0`, and consider a threshold on skipped files.

## Info

### IN-01: README Kubernetes row is no longer in step with the reference files
**File:** `README.md:44`, `kubernetes-top10.md:15,604-606`, `owasp-urls.json:15`
**Issue:** The K8s 2025 status was re-dated to 2026-11-09 in the reference and URL map, but the README row still says retrieved 2026-07-22.
**Fix:** Mention the 2026-11-09 re-check in the README, or document why the two dates are kept separate.

### IN-02: Terminology collision in the `masvs.md` tier rename
**File:** `skills/owasp-security-audit/references/masvs.md:24-27, 341-343`
**Issue:**
- The tier "Baseline" collides with "MAS-P (Baseline Privacy)".
- The disclaimer omits MAS-R, yet the RESILIENCE heading uses "(MAS-R)".
- The table still says "(R-series)".

**Fix:** Use non-colliding tier names, list all four profiles, and align the table.

### IN-03: Dense code style, and an undocumented Python floor
**File:** `scripts/check_edition_consistency.py:18, 145, 148-158`
**Issue:**
- `R = lambda ...` is an assigned lambda.
- Several imports share one line.
- `check_readme_matrix` and `_allowed` are long chained one-liners.
- `out += [R(...)] * need` duplicates one result object.
- `Path.is_relative_to` needs Python 3.9+, which is undocumented.

**Fix:** Use a `def fail(...)` helper and one import per line, and document 3.9+ in CONTRIBUTING.md.

---

_Reviewed: 2026-11-09_
_Reviewer: Claude (gsd-code-reviewer)_
_Depth: standard_
