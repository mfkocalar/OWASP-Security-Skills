---
phase: quick-261114-qo3
plan: 01
subsystem: owasp-security-audit
tags: [quick_scan, llm-top-10-2026, regression-test, unicode, review-fix]
requires: []
provides:
  - "llm-exec-on-output rule with left boundary and widened keywords (WR-04)"
  - "stdlib unittest regression test for the rule under tests/"
  - "llm.md INVISIBLE_RE snippet as escape text, narrow default, documented broad opt-in (WR-05, WR-06)"
affects:
  - skills/owasp-security-audit/scripts/quick_scan.py
  - skills/owasp-security-audit/references/llm.md
tech-stack:
  added: []
  patterns: ["stdlib unittest, scanner loaded by path with sys.modules registration"]
key-files:
  created:
    - tests/__init__.py
    - tests/test_quick_scan.py
  modified:
    - skills/owasp-security-audit/scripts/quick_scan.py
    - skills/owasp-security-audit/references/llm.md
key-decisions:
  - "Default strip_invisible narrowed to tag block + U+200B + U+2060; broad set kept as INVISIBLE_BROAD_RE opt-in"
  - "Test lives in repo-root tests/ (not under skills/) to stay clear of lint FMT-05"
requirements: [QUICK-qo3-WR04, QUICK-qo3-WR05, QUICK-qo3-WR06]
status: complete
commits: 3
plan_head_before: 9afc8e59ec756f6b43b67babfd29f6b51bead322
plan_head_after: 6c3f1d824ea00a0344966f25b217a83c37852387
actuals:
  tokens: 4000
  tasks: 2
  commits: 3
---

# Phase quick-261114-qo3 Plan 01: Fix review findings WR-04..06 Summary

Fixed the `llm-exec-on-output` scanner rule with a `(?<![\w.])` left boundary plus `message.content` / `.content` keywords, locked it with a stdlib regression test, and rewrote the llm.md `strip_invisible` snippet as escape text with a narrow default and an opt-in broad set.

## Tasks

| Task | Name | Commits |
|------|------|---------|
| 1 | WR-04: RED test, then regex fix | 67d03c5 (test), 10c46fc (fix) |
| 2 | WR-05 + WR-06: llm.md snippet | 6c3f1d8 |

## RED run (before the fix)

`python3 -B -m unittest discover -s tests -v` against the old regex: `Ran 2 tests ... FAILED (failures=4)`. The 4 subtest failures were the `eval(resp.choices[0].message.content)` positive (missed) and the three negatives `self.retrieval(response)`, `medieval(completion)`, `re.exec(response)` (false hits). Only `exec(response)` passed. After the fix both invocations (`discover` and `discover -s tests`) report `Ran 2 tests` / `OK`, and the rule-equality one-liner prints `rule OK`.

## Verification

- Invisible/format character scan on llm.md: `invisible: []` (was 5 hits on line 102).
- Snippet check: `snippet OK` (broad regex equals the previously shipped set, default keeps ZWJ/ZWNJ/VS, strips tag/U+200B/U+2060, trade-off wording present, >=7 backslash-u escapes as text, no line over 74 chars).
- `check_edition_consistency.py`, `lint_skill_md.py skills`, `check_version_drift.py`: all PASS.
- Scope gate `git diff --name-only 9afc8e5 HEAD -- . ':(exclude).planning'` prints exactly the four intended paths.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 1 - Bug] 75-char comment line and 75-char broad-regex line in new fence**
- **Found during:** Task 2 verification (plan requires no fence line over 74 chars)
- **Issue:** The planned single-line `INVISIBLE_BROAD_RE` string (4-space indent) came to 75 chars, and the first comment line also came to 75.
- **Fix:** Split the broad regex into two adjacent string literals inside the `re.compile(` call (concatenated pattern is identical, verified by the equality assert) and re-wrapped the comment. No behavior change.
- **Files modified:** skills/owasp-security-audit/references/llm.md
- **Commit:** 6c3f1d8

Otherwise the plan executed as written. The llm.md fence was written by a Python script with a `chr(92)` placeholder; no backslash-u sequence was typed into any tool parameter.

## Known Stubs

None.

## Follow-ups for the maintainer

- (a) The release recipe product pathspec (`skills docs scripts README.md CONTRIBUTING.md`) does not include `tests/`. Add `tests` if the regression test should ship publicly. Left unedited per the scope fence.
- (b) The README repo-tree block does not list `tests/`. Left unedited per the scope fence.
- (c) The tool-layer decoding of backslash-u-hex into raw characters is the likely root cause of WR-05; worth a project memory or a guard check (the Task 2 invisible-character scan is a ready-made guard).

## Self-Check: PASSED

- FOUND: tests/__init__.py, tests/test_quick_scan.py
- FOUND commits: 67d03c5, 10c46fc, 6c3f1d8 (all ancestors of HEAD)
