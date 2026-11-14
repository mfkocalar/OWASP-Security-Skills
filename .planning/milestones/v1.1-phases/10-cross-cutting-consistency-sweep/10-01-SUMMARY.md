---
phase: 10-cross-cutting-consistency-sweep
plan: 01
subsystem: edition-consistency
tags: [owasp, llm-top-10-2026, edition-drift, stdlib-checker, release-base]
status: complete

requires:
  - phase: 09-masvs-kubernetes-currency
    provides: MASVS 2.1.0 / MASWE banners and the README coverage matrix this plan checks
provides:
  - Standalone port commit carrying upstream web edits aed22b9 5fb8919 d8f2e2b (patch base for the Phase 10 ship)
  - docs/SKILL-STRUCTURE.md mirror re-synced to the ported SKILL.md description (LLM Top 10 2026)
  - SKILL.md llm.md index bullet and README LLM matrix row on the 2026 edition
  - scripts/check_edition_consistency.py (mirror byte-identity, stale-pattern denylist with allow-list, README-matrix-vs-banner)
affects: [10-02, 10-03, phase-10-ship]

actuals:
  tokens: 37908
  tasks: 2
  commits: 3
plan_head_before: ff0d9eed569eb13a985ef0301577ddfce63dbe85
plan_head_after: 8fbb1f652dd14e89c4422ba617528118632b6bf5

tech-stack:
  added: []
  patterns:
    - "Stdlib-only soft checker: results list, JSON default, --format text ends in RESULT line"
    - "Tracked-file scan scope via one fixed-argv `git ls-files -z`, walk only for a .git-less snapshot, fail closed otherwise"

key-files:
  created:
    - scripts/check_edition_consistency.py
  modified:
    - skills/owasp-security-audit/SKILL.md
    - skills/owasp-security-audit/references/asvs.md
    - skills/owasp-security-audit/references/kubernetes-top10.md
    - docs/SKILL-STRUCTURE.md
    - README.md

key-decisions:
  - "Port the three upstream edits verbatim: all three D-01 source claims held, so no correction commit was needed"
  - "README LLM row copies the llm.md banner date (2026-10-04) and owasp-urls.json _indexes.llm_top10_2026 URL, URL confirmed HTTP 200"
  - "Check (c), README-matrix-vs-banner, is INCLUDED (nine results at HEAD); the user may strike it"
  - "Output default is JSON; RESULT: PASS prints only with --format text (Open Question 3, mirrors the siblings)"

requirements-completed: [SWEEP-01, SWEEP-02]

coverage:
  - id: D1
    description: "Upstream web edits aed22b9, 5fb8919, d8f2e2b verified against sources (D-01) and ported verbatim as one standalone commit whose product tree equals origin/main"
    requirement: "SWEEP-01"
    verification:
      - kind: other
        ref: "Task 1 port gate: `port OK deda058`; D-01 correction gate: `D-01 corrections OK: none, all three upstream edits ported verbatim`"
        status: pass
    human_judgment: false
  - id: D2
    description: "Both SKILL.md description lines appear exactly once, byte for byte, in docs/SKILL-STRUCTURE.md, and a script now enforces it"
    requirement: "SWEEP-02"
    verification:
      - kind: other
        ref: "Task 1 mirror gate `mirror OK` and checker gate `checker OK: 5 FAIL at port deda058 include the 5 expected, PASS at HEAD with 9 matrix rows`"
        status: pass
    human_judgment: false
  - id: D3
    description: "SKILL.md index bullet and README LLM matrix row name the LLM Top 10 2026 edition with the banner retrieval date and 2026 index link"
    requirement: "SWEEP-01"
    verification:
      - kind: other
        ref: "Task 2 LLM label gate `LLM label OK ... retrieved 2026-10-04`; URL gate `URLs OK [200]`"
        status: pass
    human_judgment: false
  - id: D4
    description: "Checker scan scope equals the tracked-file scope of git grep and git archive, ignores untracked/ignored/outside-root/gitlink probes, and fails closed without git"
    requirement: "SWEEP-01"
    verification:
      - kind: other
        ref: "Task 2 scan-scope gate `scan-scope OK: 39 tracked text files scanned ...`"
        status: pass
    human_judgment: false
  - id: D5
    description: "Everything since the port commit applies to origin/main through a temporary index and reproduces the HEAD product tree"
    requirement: "SWEEP-01"
    verification:
      - kind: other
        ref: "ship dry-run `ship dry-run OK: 4 files patched onto origin/main 07a9bb9, tree equals HEAD`"
        status: pass
    human_judgment: false
---

# Phase 10 Plan 01: Port Upstream Web Edits and Carry the LLM 2026 Label Summary

**Standalone port of the three upstream web edits onto local main, the LLM Top 10 2026 label carried through SKILL.md, SKILL-STRUCTURE.md and the README matrix, and a stdlib edition-consistency checker that is red on the port commit and green at HEAD.**

Duration: about 30 minutes (start time was not captured, so this is an estimate). Tasks: 2. Files touched: 6 (1 created, 5 modified).

## Accomplishments

- Port commit `deda05869b23647a1d8884b77ec5637c5138d31a` (subject `fix(10-01): port upstream web edits aed22b9 5fb8919 d8f2e2b`) carries the origin/main blobs of SKILL.md, asvs.md and kubernetes-top10.md byte for byte. The product tree at that commit equals origin/main (07a9bb9). It is the patch base for the Phase 10 ship.
- docs/SKILL-STRUCTURE.md line 41 re-synced to the ported SKILL.md line 3 (`OWASP LLM Top 10 (2026)`); the mirror is byte-identical for both skills.
- SKILL.md `references/llm.md` bullet now reads `OWASP LLM Top 10 (2026):`. README LLM row reads `2026 — [source](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/), retrieved 2026-10-04`, values copied from the llm.md banner and owasp-urls.json, URL live (HTTP 200).
- `scripts/check_edition_consistency.py` (git mode 100644, stdlib only) with three checks (mirror, stale patterns with commented allow-list, README matrix versus banner), run red on the port snapshot and green at HEAD.

## Task Commits

| Task | Commit | Subject |
|------|--------|---------|
| 1 (tracer), Steps A-B | `deda058` | fix(10-01): port upstream web edits aed22b9 5fb8919 d8f2e2b |
| 1 (tracer), Steps C-E | `9819652` | feat(10-01): re-sync SKILL-STRUCTURE mirror and add edition-consistency checker |
| 2 | `8fbb1f6` | fix(10-01): carry the LLM 2026 label to the SKILL.md index and README matrix, extend the checker |

Port commit full SHA: `deda05869b23647a1d8884b77ec5637c5138d31a`. Commits measured with `git rev-list --count ff0d9ee..HEAD` = 3 (SUMMARY commit excluded).

## Precondition

`upstream diff OK: exactly aed22b9, 5fb8919, d8f2e2b pending`

## D-01 verification

`D-01 sources OK: flannel, k8s docs, ASVS docs-section claim, llm 2026`

All five source checks held: flannel README says flanneld does not natively enforce Network Policies; kubernetes.io says a NetworkPolicy without a controller has no effect; the pinned ASVS 5.0.0 mapping file hash is unchanged and the chapters without a Documentation section are exactly V1, V4, V9, V10, V12, V17; llm.md carries the 2026 banner and `Retrieved 2026-10-04`.

## D-01 corrections

None. All three upstream edits were ported verbatim. D-01 correction gate: `D-01 corrections OK: none, all three upstream edits ported verbatim`.

## Gate output

| Gate | Output |
|------|--------|
| Task 1 port | `port OK deda058` |
| Task 1 D-01 corrections | `D-01 corrections OK: none, all three upstream edits ported verbatim` |
| Task 1 mirror | `mirror OK: both SKILL.md descriptions appear once, byte for byte` |
| Task 1 checker (after Task 1) | `checker OK: 1 FAIL at port deda058 include the 1 expected, PASS at HEAD` |
| Task 1 ship dry-run | `ship dry-run OK: 2 files patched onto origin/main 07a9bb9, tree equals HEAD` |
| Task 1 lint + drift | two `RESULT: PASS` |
| Task 2 LLM label | `LLM label OK: SKILL.md index and README row cite the 2026 edition, retrieved 2026-10-04` |
| Task 2 checker | `checker OK: 5 FAIL at port deda058 include the 5 expected, PASS at HEAD with 9 matrix rows` |
| Task 2 scan-scope | `scan-scope OK: 39 tracked text files scanned via git ls-files and in a git archive snapshot; untracked, ignored, outside-root and gitlink probes skipped; a missing or failing git fails closed` |
| Task 2 URL | `URLs OK [200]` |
| Task 2 ship dry-run | `ship dry-run OK: 4 files patched onto origin/main 07a9bb9, tree equals HEAD` |
| Task 2 lint + drift | two `RESULT: PASS` |

Extra probe (not a plan gate): a README with the LLM row duplicated fails `README.md :: readme-matrix — OWASP LLM Top 10: 2 row(s) found, expected exactly one`.

## Checker output on the port-commit snapshot (copied checker, exit 1)

```
Edition consistency: 16 result(s).
  [FAIL] skills/owasp-security-audit/SKILL.md :: mirror-byte-identical — description line appears 0 time(s) in docs/SKILL-STRUCTURE.md; expected exactly one byte-identical copy
  [PASS] skills/secure-coding-practices/SKILL.md :: mirror-byte-identical — description line appears exactly once, byte for byte, in docs/SKILL-STRUCTURE.md
  [FAIL] README.md:45 :: llm-readme-row — stale pattern: | **OWASP LLM Top 10** | 2025 — [source](https://genai.owasp.org/llm-top-10/), r
  [FAIL] docs/SKILL-STRUCTURE.md:41 :: llm-2025-label — stale pattern: description: Perform OWASP-aligned security audits of source code, API handlers,
  [FAIL] skills/owasp-security-audit/SKILL.md:396 :: llm-2025-label — stale pattern: - `references/llm.md` — OWASP LLM Top 10 (2025): prompt injection,
  [PASS] skills/owasp-security-audit/references/llm.md:634 :: llm-2025-label — allow-listed: upstream figure file name in the 2025 → 2026 crosswalk appendix
  [PASS] . :: stale-patterns — scanned 39 text file(s) from a directory walk against 3 rule(s); 0 file(s) skipped (non-UTF-8, not a regular file, or outside the repo root)
  [PASS] README.md :: readme-matrix — OWASP Top 10: README says '2025 (Final) — [source](', retrieved 2026-07-21; expected 2025, retrieved 2026-07-21
  [PASS] README.md :: readme-matrix — OWASP ASVS: README says '5.0.0 current edition — ', retrieved 2026-10-04; expected 5.0.0, retrieved 2026-10-04
  [PASS] README.md :: readme-matrix — OWASP MASVS: README says '2.1.0 — [source](https:/', retrieved 2026-07-22; expected 2.1.0, retrieved 2026-07-22
  [PASS] README.md :: readme-matrix — MASWE companion: README retrieved 2026-11-09; masvs.md MASWE banner 2026-11-09
  [PASS] README.md :: readme-matrix — OWASP API Security Top 10: README says '2023 — [source](https://', retrieved 2026-07-22; expected 2023, retrieved 2026-07-22
  [PASS] README.md :: readme-matrix — OWASP Kubernetes Top 10: README says '2022 (stable) — [source]', retrieved 2026-07-22; expected 2022, retrieved 2026-07-22
  [FAIL] README.md :: readme-matrix — OWASP LLM Top 10: README says '2025 — [source](https://', retrieved 2026-07-22; expected 2026, retrieved 2026-10-04
  [PASS] README.md :: readme-matrix — OWASP Agentic Applications Top 10: README says '2026 — [source](https://', retrieved 2026-07-22; expected 2026, retrieved 2026-07-22
  [PASS] README.md :: readme-matrix — Secure Coding Practices: README says 'Living-source derivation', retrieved 2026-07-22; expected Living-source derivation, retrieved 2026-07-22

RESULT: FAIL — one or more checks failed.
```

## Checker output at HEAD (after Task 2, exit 0)

```
Edition consistency: 13 result(s).
  [PASS] skills/owasp-security-audit/SKILL.md :: mirror-byte-identical — description line appears exactly once, byte for byte, in docs/SKILL-STRUCTURE.md
  [PASS] skills/secure-coding-practices/SKILL.md :: mirror-byte-identical — description line appears exactly once, byte for byte, in docs/SKILL-STRUCTURE.md
  [PASS] skills/owasp-security-audit/references/llm.md:634 :: llm-2025-label — allow-listed: upstream figure file name in the 2025 → 2026 crosswalk appendix
  [PASS] . :: stale-patterns — scanned 39 text file(s) from git ls-files against 3 rule(s); 0 file(s) skipped (non-UTF-8, not a regular file, or outside the repo root)
  [PASS] README.md :: readme-matrix — OWASP Top 10: README says '2025 (Final) — [source](', retrieved 2026-07-21; expected 2025, retrieved 2026-07-21
  [PASS] README.md :: readme-matrix — OWASP ASVS: README says '5.0.0 current edition — ', retrieved 2026-10-04; expected 5.0.0, retrieved 2026-10-04
  [PASS] README.md :: readme-matrix — OWASP MASVS: README says '2.1.0 — [source](https:/', retrieved 2026-07-22; expected 2.1.0, retrieved 2026-07-22
  [PASS] README.md :: readme-matrix — MASWE companion: README retrieved 2026-11-09; masvs.md MASWE banner 2026-11-09
  [PASS] README.md :: readme-matrix — OWASP API Security Top 10: README says '2023 — [source](https://', retrieved 2026-07-22; expected 2023, retrieved 2026-07-22
  [PASS] README.md :: readme-matrix — OWASP Kubernetes Top 10: README says '2022 (stable) — [source]', retrieved 2026-07-22; expected 2022, retrieved 2026-07-22
  [PASS] README.md :: readme-matrix — OWASP LLM Top 10: README says '2026 — [source](https://', retrieved 2026-10-04; expected 2026, retrieved 2026-10-04
  [PASS] README.md :: readme-matrix — OWASP Agentic Applications Top 10: README says '2026 — [source](https://', retrieved 2026-07-22; expected 2026, retrieved 2026-07-22
  [PASS] README.md :: readme-matrix — Secure Coding Practices: README says 'Living-source derivation', retrieved 2026-07-22; expected Living-source derivation, retrieved 2026-07-22

RESULT: PASS — all checks passed.
```

## Resolved open items

- **Open Question 3 (default output):** mirrors the siblings. JSON is the default; `RESULT: PASS` prints only with `--format text`. Every invocation in this phase uses `--format text`.
- **Check (c) decision:** INCLUDED. `check_readme_matrix` goes beyond D-14's minimum (a)+(b) and is the only mechanical proof of the README/banner date match. It yields nine results at HEAD (eight rows plus the MASWE companion). The user may strike it: delete `check_readme_matrix`, `README_MATRIX` and its `CHECKS` entry.

## Deviations from Plan

### Auto-fixed Issues

None of Rules 1-3 fired. Two items to flag:

**1. [Process - TDD shape] Task 2 is `tdd="true"` but produced one commit, not RED/GREEN commits**
- **Found during:** Task 2
- **Issue:** The plan prescribes a single commit for Task 2 and the repo has no test suite; the behavior block is exercised by the plan's gates instead. The RED evidence is the checker run on the port-commit snapshot (exit 1 with the five named FAIL lines); GREEN is the same checker at HEAD (exit 0, nine matrix results).
- **Action:** Followed the plan's commit structure. No `test(10-01)` commit exists.
- **Commit:** 8fbb1f6

**2. [Scope risk, for the orchestrator] The checker is already 150 non-blank lines**
- **Found during:** Task 2
- **Issue:** Plan 10-03 Task 3's scope gate fails if the checker exceeds 160 non-blank lines. Plans 10-02 and 10-03 add six rules and about five allow-list entries, roughly 20 more lines, which would take it to about 170. The plan estimated 148 for the finished file. I compacted the file once (231 down to 150) without changing behavior, but could not reach the estimate without hurting readability.
- **Action:** Not fixed here, since it falls under the later plans' edits. Plans 10-02 and 10-03 should either keep their additions to inline one-line rules or compact the helpers, or the 160 cap should be revisited at their plan-check.

**Total deviations:** 0 auto-fixed, 2 flagged. **Impact:** none on Plan 10-01's own gates, which are all green.

## TDD Gate Compliance

Task 2 was marked `tdd="true"`. No `test(10-01)` commit exists; see deviation 1. The checker's red-at-port and green-at-HEAD runs stand in for the RED and GREEN evidence.

## Authentication Gates

None.

## Known Stubs

None.

## Threat Flags

None. The checker's one subprocess (fixed-argv `git ls-files -z`, no shell) is covered by T-10-05 in the plan's threat model, and the symlink and gitlink handling by T-10-15.

## Prohibition evidence (flagged-unverified, resolved by this output)

- Port commit edited nothing: `port OK deda058` (three files, product tree equals origin/main).
- No push, tag, branch creation or PR: none performed; HEAD stayed on `main`.
- Checker not weakened: no line-number or whole-repo allow-list; the one ALLOW entry is a `line` match with a reason; five rules fired on the port snapshot.
- No edition, date or URL written from memory: README row equals the llm.md banner date and the owasp-urls.json index URL, URL live (200).

## Notes for later plans

- Find the port commit by subject: `git log -1 --format=%H -F --grep='port upstream web edits aed22b9 5fb8919 d8f2e2b' HEAD`. No D-01 correction commit exists, so byte-identity gates compare against the port commit itself.
- ALLOW kinds `file`, `line` and `section` are all implemented in `_allowed`; RULES entries are `(name, regex, only)` tuples.
- The pre-existing uncommitted `.planning/STATE.md` change at start came from the orchestrator ("Phase 10 execution started"), not from this plan's product work.

## Self-Check: PASSED

Created files exist (checker, SUMMARY); modified files exist; commits deda058 (port, full SHA above), 9819652 and 8fbb1f6 are ancestors of HEAD; checker git mode is 100644; all acceptance gates re-run green.
