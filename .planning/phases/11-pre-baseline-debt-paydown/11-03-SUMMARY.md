---
phase: 11-pre-baseline-debt-paydown
plan: 03
subsystem: public-release-packaging
tags: [tests, readme, contributing, release-recipe, baseline-sha, debt-04]
status: complete

requires:
  - phase: 11-pre-baseline-debt-paydown
    provides: Plan 01 tests/test_asvs_chapters.py and Plan 02 SKILL.md and nit fixes, all committed with a clean tree
provides:
  - README Repository structure tree lists tests/ with both test modules
  - CONTRIBUTING documents python3 -B -m unittest discover (own subsection and release step 3, four guards)
  - Corrected release product pathspec (tests, NOTICE, .gitignore added) in the ROADMAP note and archived 10-03-SUMMARY steps 3 and 5
  - Baseline SHA recorded in STATE.md for Phase 14
affects: [12, 14-baseline-measurement, 16-release]

actuals:
  tokens: 3500
  tasks: 3
  commits: 3

plan_head_before: fba41d25242e1dd8b34c077862f1a6d3f6268814
plan_head_after: 6841d7dcd1a53929cbaf9cce6d309375cd3854ca

tech-stack:
  added: []
  patterns:
    - "Baseline SHA = last product commit C, recorded by a separate planning-only commit D, proven with git diff --quiet C D over the product pathspec"

key-files:
  created: []
  modified:
    - README.md
    - CONTRIBUTING.md
    - .planning/ROADMAP.md
    - .planning/milestones/v1.1-phases/10-cross-cutting-consistency-sweep/10-03-SUMMARY.md
    - .planning/STATE.md

key-decisions:
  - "LICENSE stays out of the diff-based release pathspec (unchanged since df0b360); add it if the recipe is ever run as git checkout main -- <pathspec>"
  - "Release recipe corrected in place (ROADMAP note and archived 10-03-SUMMARY) with a dated correction line, not as a new third copy"

requirements-completed: []

duration: 10 min
completed: 2026-11-14
---

# Phase 11 Plan 03: `tests/` ships publicly (DEBT-04) and the baseline SHA is recorded Summary

README and CONTRIBUTING now present `tests/` as part of the public product with the `python3 -B -m unittest discover` command, the release pathspec ships `tests`, `NOTICE` and `.gitignore`, and commit `5c7f05e6b3f06269ab211364ac181c0ec7c38476` is recorded as the Phase 14 baseline after all four gates passed in a fresh clone at that exact commit.

## Performance

- **Duration:** about 10 min
- **Tasks:** 3 (tracer, auto, auto)
- **Files:** 5 modified (README.md, CONTRIBUTING.md, ROADMAP.md, archived 10-03-SUMMARY.md, STATE.md), plus this SUMMARY

## Accomplishments

- README tree has a `tests/` block (`test_asvs_chapters.py`, `test_quick_scan.py`) directly after `lint_skill_md.py` and before `LICENSE`, descriptions at column 40.
- CONTRIBUTING has `### Running the tests` with the fenced `python3 -B -m unittest discover`, and `### Cutting a release` step 3 runs four commands and says `all four must pass`.
- Fresh clone of the committed repo ran both `tests.test_asvs_chapters` and `tests.test_quick_scan`, ended with `OK`, and contained no `__pycache__` or `.pyc`.
- Release pathspec `skills docs scripts tests README.md CONTRIBUTING.md NOTICE .claude-plugin install.sh .gitignore` is spelled out in the ROADMAP `Release recipe` note and in steps 3 and 5 of the archived 10-03-SUMMARY, with a dated correction line. No `.planning` or `.claude` token in it.
- STATE.md carries `Baseline SHA: 5c7f05e6b3f06269ab211364ac181c0ec7c38476 (...)`.

## Baseline record

| Item | Value |
|------|-------|
| C (last product commit) | `5c7f05e6b3f06269ab211364ac181c0ec7c38476` |
| D (record commit, `.planning/STATE.md` only) | `6841d7dcd1a53929cbaf9cce6d309375cd3854ca` |
| Re-record needed | No |

Fresh-clone gate at C (clone in the session scratchpad, `git checkout -q C`):

```
.....
Ran 5 tests in 0.004s

OK
four gates green at 5c7f05e6b3f06269ab211364ac181c0ec7c38476
```

lint_skill_md, check_edition_consistency and check_version_drift each printed `RESULT: PASS` there. The record gate printed `baseline 5c7f05e6b3f06269ab211364ac181c0ec7c38476 recorded and proven` after D (C equals the recomputed last product commit, `git diff --quiet C D` and `git diff --quiet C HEAD` over the product pathspec both exit 0, D changes only `.planning/STATE.md`, no tag at C or HEAD, branch `main`, DEBT-04 still unchecked). It is re-run after the SUMMARY commit as the plan requires.

If a product-file commit lands after this (for example a code-review fix during phase verification), the recorded SHA goes stale and Task 3 must be repeated with ` (re-recorded: <reason>)` appended.

## Commits

| Task | SHA | Subject |
|------|-----|---------|
| 1 | 5c7f05e6b3f06269ab211364ac181c0ec7c38476 | docs(11-03): list tests/ in the README tree and document the unittest command (DEBT-04) (this is C) |
| 2 | d14ab7d8d7ae3d8470d47dd78b1055d4331dcfbc | docs(11-03): correct the release recipe product pathspec (tests, NOTICE, .gitignore) |
| 3 | 6841d7dcd1a53929cbaf9cce6d309375cd3854ca | docs(11-03): record baseline SHA 5c7f05e (this is D) |

`actuals.commits` is measured from the ledger base to `plan_head_after`, commit D. The separate `docs(11-03): complete plan summary` commit follows it.

## Gate results

- Task 1: `tree OK`, `README tree and CONTRIBUTING OK`, `gates OK`, `suite passes from a fresh clone, no bytecode`.
- Task 2: `recipe pathspec corrected and committed`.
- Task 3: `four gates green at 5c7f05e6b3f06269ab211364ac181c0ec7c38476`, `baseline 5c7f05e6b3f06269ab211364ac181c0ec7c38476 recorded and proven`.

## Deviations from Plan

None - plan executed exactly as written. Nothing was pushed, tagged, branched or switched, and the release recipe was not run. `git.allow_default_branch_commits` is `true` in `.planning/config.json`, so commits on `main` passed the protected-branch guard as in Plans 01 and 02.

## Known Stubs

None.

## Threat Flags

None. The work edits two docs, two planning notes and STATE.md; no new endpoint, auth path or trust boundary.

## Issues Encountered

None. REQUIREMENTS.md (DEBT-01..04 unchecked), the ROADMAP Phase 11 progress row and STATE.md phase status were left untouched on purpose; they are reconciled by hand after phase verification. Only the plan-level progress (11-03 checkbox, STATE.md position and progress) was updated.

## Next Phase Readiness

Phase 11 plans are all committed. Phase verification can run; Phase 14 stages `5c7f05e` with `git archive`.

## Self-Check: PASSED

- C, the recipe commit and D are all ancestors of HEAD.
- README.md, CONTRIBUTING.md, ROADMAP.md, the archived 10-03-SUMMARY.md and STATE.md contain the changes described above.
