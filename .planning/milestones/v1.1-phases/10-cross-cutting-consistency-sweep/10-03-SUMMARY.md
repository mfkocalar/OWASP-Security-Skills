---
phase: 10-cross-cutting-consistency-sweep
plan: 03
subsystem: edition-consistency
tags: [owasp, masvs-2.1.0, maswe, top10-2025, edition-drift, stdlib-checker, ship-dry-run]
status: complete

requires:
  - phase: 10-cross-cutting-consistency-sweep
    provides: port commit deda058 (patch base), scripts/check_edition_consistency.py rule set from plans 10-01 and 10-02
provides:
  - audit SKILL.md description and its docs/SKILL-STRUCTURE.md mirror naming MASVS 2.1.0 with MASWE v1.0.0 as companion
  - README Top 10 coverage-gap bullet on 2025 labels (A03, A06, A08, A10), label-only
  - check_edition_consistency.py documented in the README tree, CONTRIBUTING paragraph, release and edition-update steps
  - checker rule top10-2021-label with top10.md crosswalk allow-listed
  - recorded D-13 grep evidence and the post-verification ship recipe
affects: [phase-10-verification, phase-10-ship]

requirements-completed: [SWEEP-01, SWEEP-02]

actuals:
  tokens: 6500
  tasks: 3
  commits: 2
plan_head_before: 02637ee1fd455a374ebbad56f9359091375c9dbc
plan_head_after: 0eda8bb3e91a77026f1bc308e8ab8ee865946ac5

tech-stack:
  added: []
  patterns:
    - "New checker rule = one RULES tuple + one commented ALLOW entry; the file-kind allow-list takes matcher None"

key-files:
  created: []
  modified:
    - skills/owasp-security-audit/SKILL.md
    - docs/SKILL-STRUCTURE.md
    - README.md
    - CONTRIBUTING.md
    - scripts/check_edition_consistency.py

key-decisions:
  - "Open Question 1 resolved to EXTEND the description: `MASVS 2.1.0 (with MASWE v1.0.0 as its companion weakness enumeration)`; Kubernetes stays (2022); wording `enumeration`, not `catalogue`"
  - "Open Question 2 resolved to a label-only README fix; A07 noted here, not added to the README"
  - "SWEEP-01 and SWEEP-02 are NOT marked complete anywhere; the orchestrator does that after /gsd-verify-work"

coverage:
  - id: D1
    description: "Audit SKILL.md description names MASVS 2.1.0 with MASWE v1.0.0; byte-identical single copy in docs/SKILL-STRUCTURE.md; 831 chars, no angle brackets"
    requirement: "SWEEP-02"
    verification:
      - kind: other
        ref: "Task 1 gates: description OK 831 chars mirrored once; mirror rows OK 2; ship dry-run OK; lint and drift PASS"
        status: pass
    human_judgment: false
  - id: D2
    description: "README gap bullet uses 2025 labels; checker listed in README tree and CONTRIBUTING; top10-2021-label rule guards 2021 labels outside top10.md"
    requirement: "SWEEP-01"
    verification:
      - kind: other
        ref: "Task 2 gates: docs OK; checker OK 25 FAIL at port include the 25 expected, PASS at HEAD; ship dry-run OK"
        status: pass
    human_judgment: false
  - id: D3
    description: "Phase gate suite: exact 25-FAIL red set, 10 mutation probes, D-13 evidence with controls, scope, ship dry-run, URLs; ship recipe recorded"
    requirement: "SWEEP-01"
    verification:
      - kind: other
        ref: "Task 3 gates: final checker OK, mutation OK, evidence OK, scope OK, ship dry-run OK, URLs OK [200, 200, 200]"
        status: pass
    human_judgment: false
---

# Phase 10 Plan 03: Edition Story Closed End to End, Evidence Recorded Summary

**The audit skill description and its mirror now name MASVS 2.1.0 with MASWE v1.0.0, the README's Top 10 gap bullet uses 2025 labels guarded by a new checker rule, the checker is documented where the repo documents its scripts, and the phase gate suite is green with the evidence and ship recipe recorded below.**

Tasks: 3. Commits: 2 (Task 3 is verification and recording only). Files touched: 5, all modified. Product files changed since the port commit: exactly 10.

## Accomplishments

- Task 1 (tracer): single replacement `MASVS, API Security Top 10 (2023)` to `MASVS 2.1.0 (with MASWE v1.0.0 as its companion weakness enumeration), API Security Top 10 (2023)` in SKILL.md line 3 and its docs/SKILL-STRUCTURE.md mirror, committed together. Description is 831 characters.
- Task 2: README gap bullet rewritten to A03 Software Supply Chain Failures, A06 Insecure Design, A08 Software or Data Integrity Failures, A10 Mishandling of Exceptional Conditions (the 2021 A04 Insecure Design and A06 Vulnerable and Outdated Components items are gone). README tree lists `check_edition_consistency.py` above `check_version_drift.py` at column 40. CONTRIBUTING has the checker paragraph with a fenced command, and step 3 of both `Cutting a release` and `Keeping OWASP content current` runs it. Checker gained rule `top10-2021-label` and a commented `top10.md` file allow-list entry.
- Task 3: every phase gate re-run and recorded; ship dry-run proves the patch applies to origin/main.

## Task Commits

| Task | Commit | Subject |
|------|--------|---------|
| 1 (tracer) | `970f37c` | docs(10-03): name MASVS 2.1.0 and its MASWE companion in the audit skill description |
| 2 | `0eda8bb` | docs(10-03): fix README Top 10 gap labels to 2025 and document the edition checker |
| 3 | none | verification and recording only (no product edits) |

`commits:` measured with `git rev-list --count 02637ee..HEAD` = 2 (SUMMARY is untracked: `.planning/` is gitignored).

## TDD note (Task 2, tdd="true")

RED: after adding the `top10-2021-label` rule and before editing the README, `python3 scripts/check_edition_consistency.py --format text` at HEAD printed exactly one FAIL, `README.md:56 :: top10-2021-label` (stale pattern: the `A04 Insecure Design` / `Vulnerable & Outdated` line), with the top10.md crosswalk not yet reported as a stale hit only because it was already allow-listed. GREEN: the README rewrite cleared it and HEAD prints `RESULT: PASS`. The plan specifies one combined commit for rule, README and CONTRIBUTING, so RED and GREEN were not committed separately; this is the plan's own commit contract, not an improvised variant. The semantic RED assessment: the failing line is the planned assertion target (a 2021 label in README), not a syntax or load fault.

## Gate output

| Gate | Output |
|------|--------|
| T1 description | `description OK: 831 chars, mirrored once` |
| T1 checker/mirror | `RESULT: PASS` and `mirror rows OK: 2` |
| T1 ship/lint/drift | `ship dry-run OK: 9 files patched onto origin/main 07a9bb9, tree equals HEAD` + two `RESULT: PASS` |
| T2 docs | `docs OK: Top 10 gap bullet uses 2025 labels; checker listed in README and documented in CONTRIBUTING` |
| T2 checker | `checker OK: 25 FAIL at port deda058 include the 25 expected, PASS at HEAD` |
| T2 ship/lint/drift | `ship dry-run OK: 10 files patched onto origin/main 07a9bb9, tree equals HEAD` + two `RESULT: PASS` |
| T3 precondition | `origin/main unchanged` (07a9bb90d13e089c9ddddb7e93331b36c0653518) |
| T3 final checker | `final checker OK: exactly 25 FAIL at port deda058, PASS at HEAD` |
| T3 mutation | `mutation OK: all 10 probes fired` (nine rule FAIL lines plus `README.md :: readme-matrix`) |
| T3 evidence | `evidence OK` (table below; every control nonzero or `mutation`) |
| T3 scope | `scope OK: 10 files changed since port deda058, each only in its planned regions; checker 156 non-blank lines` |
| T3 ship/lint/drift/URLs | `ship dry-run OK: 10 files patched onto origin/main 07a9bb9, tree equals HEAD`, two `RESULT: PASS`, `URLs OK [200, 200, 200]` |

Checker size: 156 non-blank lines against the 160 cap (was 154 after Plan 10-02).

## Recorded grep evidence (D-13)

Port commit P = `deda05869b23647a1d8884b77ec5637c5138d31a` (found by subject). All greps are `git grep -nP`, tracked files only, excluding `.planning`, `.claude` and `scripts/check_edition_consistency.py` (pathspec X) unless a narrower pathspec is shown. Control revisions: `168224071a9b` (LLM codes), `deda05869b23` (port), `77daf9d3e36f` (live 4.0.3). Long lines are truncated at 170 characters; counts are exact.

Evidence gate table:

```
LLMxx:2025 codes                     HEAD  0 (expected  0) | control 168224071a9b 26
LLM 2025 edition label               HEAD  1 (expected  1) | control deda05869b23 3
README LLM row on 2025               HEAD  0 (expected  0) | control deda05869b23 1
4.0.3 anywhere                       HEAD 11 (expected 11) | control deda05869b23 8
4.0.3 in README, docs, SKILL.md      HEAD  0 (expected  0) | control 77daf9d3e36f 4
ASVS v4 edition wording              HEAD  0 (expected  0) | control mutation
2025 K-codes                         HEAD 11 (expected 11) | control deda05869b23 11
MASVS tier labels in masvs.md        HEAD  0 (expected  0) | control deda05869b23 19
MASVS-L levels                       HEAD  0 (expected  0) | control mutation
Top 10 2021 labels outside top10.md  HEAD  0 (expected  0) | control deda05869b23 1
evidence OK
```

Raw greps (command, HEAD output, control count):

```
### 1. LLMxx:2025 codes
$ git grep -nP 'LLM\d{2}:2025' HEAD -- . :(exclude).planning :(exclude).claude :(exclude)scripts/check_edition_consistency.py
[HEAD count: 0]
$ git grep -nP 'LLM\d{2}:2025' 168224071a9b -- . (same pathspec)
[control count: 26]

### 2. LLM 2025 edition label
$ git grep -nP 'LLM(?: Top ?10)?(?: \(|\s)2025\b' HEAD -- . (pathspec X)
HEAD:skills/owasp-security-audit/references/llm.md:634:`2026/final/report/images/OWASP LLM Top10 2025-2026 Bump Chart.svg` in
[HEAD count: 1]   (upstream figure file name, allow-listed)
$ git grep -nP '...' deda05869b23 -- . (pathspec X)
[control count: 3]

### 3. README LLM row on 2025
$ git grep -nP 'LLM Top 10\*\*\s*\|\s*2025' HEAD -- . (pathspec X)
[HEAD count: 0]
[control count at deda05869b23: 1]

### 4. 4.0.3 anywhere
$ git grep -nP '4\.0\.3' HEAD -- . (pathspec X)
HEAD:skills/owasp-security-audit/references/asvs.md:22:file `5.0/mappings/mapping_v5.0.0_to_v4.0.3.yml` at that commit (sha256
HEAD:skills/owasp-security-audit/references/asvs.md:1256:## Translating 4.0.3 IDs
HEAD:skills/owasp-security-audit/references/asvs.md:1260:bare number points at unrelated requirements: `v4.0.3-2.1.1` required
HEAD:skills/owasp-security-audit/references/asvs.md:1267:  <https://raw.githubusercontent.com/OWASP/ASVS/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/mappings/mapping_v4.
HEAD:skills/owasp-security-audit/references/asvs.md:1269:  <https://raw.githubusercontent.com/OWASP/ASVS/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/mappings/mapping_v5.
HEAD:skills/owasp-security-audit/references/asvs.md:1272:DELETED (a deletion carries a reason). Worked example: `v4.0.3-3.2.1` was
HEAD:skills/owasp-security-audit/references/asvs.md:1282:  requirement, `v4.0.3-10.3.2`, is now `v5.0.0-15.2.4`.
HEAD:skills/owasp-security-audit/references/asvs.md:1283:- V17 is wholly new: none of its requirements has a 4.0.3 predecessor.
HEAD:skills/owasp-security-audit/references/asvs.md:1285:  the old session-management chapter: `v4.0.3-3.5.3` is now `v5.0.0-9.1.1`,
HEAD:skills/owasp-security-audit/references/asvs.md:1286:  and `v4.0.3-3.5.1` is now `v5.0.0-10.4.9`.
HEAD:skills/owasp-security-audit/references/owasp-urls.json:17:    "asvs_5_0_0_source": "ASVS 5.0.0 requirement IDs, names and levels cite OWASP's canonical files in the 
[HEAD count: 11]   (all allow-listed: asvs.md 10, owasp-urls.json 1)
[control count at deda05869b23: 8]

### 5. 4.0.3 in README, docs, both SKILL.md files
$ git grep -nP '4\.0\.3' HEAD -- README.md docs skills/owasp-security-audit/SKILL.md skills/secure-coding-practices/SKILL.md
[HEAD count: 0]
[control count at 77daf9d3e36f: 4]

### 6. ASVS v4 edition wording
$ git grep -nP '(?i)ASVS\s*v?4(\.\d)?\b' HEAD -- . (pathspec X)
[HEAD count: 0]
[control: mutation probe]

### 7. 2025 K-codes
$ git grep -nP '\b2025 K(0[1-9]|10)\b|\bK(0[1-9]|10):2025\b' HEAD -- . (pathspec X)
HEAD:skills/owasp-security-audit/references/kubernetes-top10.md:622, 629, 630, 647, 648, 649, 650, 651, 652, 653, 654
[HEAD count: 11]   (all in kubernetes-top10.md under "Appendix: 2022 -> 2025 cross-reference")
[control count at deda05869b23: 11]

### 8. MASVS tier labels in masvs.md
$ git grep -nP '\*\*L[123]\*\*|\(L3 ?/ ?R\)' HEAD -- skills/owasp-security-audit/references/masvs.md
[HEAD count: 0]
[control count at deda05869b23: 19]

### 9. MASVS-L wording
$ git grep -nP 'MASVS[ -]L[123]\b' HEAD -- . (pathspec X)
[HEAD count: 0]
[control: mutation probe]

### 10. Top 10 2021 labels outside top10.md
$ git grep -nP 'A04 Insecure Design|Vulnerable (&|and) Outdated' HEAD -- . (pathspec X) ':(exclude)skills/owasp-security-audit/references/top10.md'
[HEAD count: 0]
[control count at deda05869b23: 1]   (README.md:56)
```

Full text output of `python3 scripts/check_edition_consistency.py --format text` at HEAD (0eda8bb), including each allow-listed historical hit and why it stays:

```
Edition consistency: 36 result(s).
  [PASS] skills/owasp-security-audit/SKILL.md :: mirror-byte-identical — description line appears exactly once, byte for byte, in docs/SKILL-STRUCTURE.md
  [PASS] skills/secure-coding-practices/SKILL.md :: mirror-byte-identical — description line appears exactly once, byte for byte, in docs/SKILL-STRUCTURE.md
  [PASS] skills/owasp-security-audit/references/asvs.md:22 :: asvs-4.0.3 — allow-listed: official mapping-file name
  [PASS] skills/owasp-security-audit/references/asvs.md:1256 :: asvs-4.0.3 — allow-listed: intentional 4.0.3 to 5.0.0 translation guidance (D-13)
  [PASS] skills/owasp-security-audit/references/asvs.md:1260 :: asvs-4.0.3 — allow-listed: intentional 4.0.3 to 5.0.0 translation guidance (D-13)
  [PASS] skills/owasp-security-audit/references/asvs.md:1267 :: asvs-4.0.3 — allow-listed: official mapping-file name
  [PASS] skills/owasp-security-audit/references/asvs.md:1269 :: asvs-4.0.3 — allow-listed: official mapping-file name
  [PASS] skills/owasp-security-audit/references/asvs.md:1272 :: asvs-4.0.3 — allow-listed: intentional 4.0.3 to 5.0.0 translation guidance (D-13)
  [PASS] skills/owasp-security-audit/references/asvs.md:1282 :: asvs-4.0.3 — allow-listed: intentional 4.0.3 to 5.0.0 translation guidance (D-13)
  [PASS] skills/owasp-security-audit/references/asvs.md:1283 :: asvs-4.0.3 — allow-listed: intentional 4.0.3 to 5.0.0 translation guidance (D-13)
  [PASS] skills/owasp-security-audit/references/asvs.md:1285 :: asvs-4.0.3 — allow-listed: intentional 4.0.3 to 5.0.0 translation guidance (D-13)
  [PASS] skills/owasp-security-audit/references/asvs.md:1286 :: asvs-4.0.3 — allow-listed: intentional 4.0.3 to 5.0.0 translation guidance (D-13)
  [PASS] skills/owasp-security-audit/references/kubernetes-top10.md:622 :: k8s-2025-code — allow-listed: labeled 2022 → 2025 appendix; 2022 stays the anchor
  [PASS] skills/owasp-security-audit/references/kubernetes-top10.md:629 :: k8s-2025-code — allow-listed: labeled 2022 → 2025 appendix; 2022 stays the anchor
  [PASS] skills/owasp-security-audit/references/kubernetes-top10.md:630 :: k8s-2025-code — allow-listed: labeled 2022 → 2025 appendix; 2022 stays the anchor
  [PASS] skills/owasp-security-audit/references/kubernetes-top10.md:647 :: k8s-2025-code — allow-listed: labeled 2022 → 2025 appendix; 2022 stays the anchor
  [PASS] skills/owasp-security-audit/references/kubernetes-top10.md:648 :: k8s-2025-code — allow-listed: labeled 2022 → 2025 appendix; 2022 stays the anchor
  [PASS] skills/owasp-security-audit/references/kubernetes-top10.md:649 :: k8s-2025-code — allow-listed: labeled 2022 → 2025 appendix; 2022 stays the anchor
  [PASS] skills/owasp-security-audit/references/kubernetes-top10.md:650 :: k8s-2025-code — allow-listed: labeled 2022 → 2025 appendix; 2022 stays the anchor
  [PASS] skills/owasp-security-audit/references/kubernetes-top10.md:651 :: k8s-2025-code — allow-listed: labeled 2022 → 2025 appendix; 2022 stays the anchor
  [PASS] skills/owasp-security-audit/references/kubernetes-top10.md:652 :: k8s-2025-code — allow-listed: labeled 2022 → 2025 appendix; 2022 stays the anchor
  [PASS] skills/owasp-security-audit/references/kubernetes-top10.md:653 :: k8s-2025-code — allow-listed: labeled 2022 → 2025 appendix; 2022 stays the anchor
  [PASS] skills/owasp-security-audit/references/kubernetes-top10.md:654 :: k8s-2025-code — allow-listed: labeled 2022 → 2025 appendix; 2022 stays the anchor
  [PASS] skills/owasp-security-audit/references/llm.md:634 :: llm-2025-label — allow-listed: upstream figure file name (2025 → 2026 crosswalk)
  [PASS] skills/owasp-security-audit/references/owasp-urls.json:17 :: asvs-4.0.3 — allow-listed: the mapping-file citation (D-13)
  [PASS] skills/owasp-security-audit/references/top10.md:31 :: top10-2021-label — allow-listed: 2021 → 2025 crosswalk and A03 note keep 2021 labels as history
  [PASS] . :: stale-patterns — scanned 39 text file(s) from git ls-files against 9 rule(s); 0 file(s) skipped (non-UTF-8, not a regular file, or outside the repo root)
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

## Ship recipe (D-03, after verification)

For /gsd-ship or the operator. NOT run by this plan. Nothing was pushed, tagged, branched or switched.

Port SHA: `deda05869b23647a1d8884b77ec5637c5138d31a` (subject `port upstream web edits aed22b9 5fb8919 d8f2e2b`). The dry-run proved this patch applies to origin/main 07a9bb90d13e089c9ddddb7e93331b36c0653518 and yields a tree equal to local HEAD outside `.planning/` and `.claude/`.

1. `git fetch origin`, then confirm the port commit's product tree still equals origin/main (origin/main must still be 07a9bb9; if it moved, re-port first).
2. `git switch -c release/v1.1-phase-10 origin/main`
3. `git diff deda05869b23647a1d8884b77ec5637c5138d31a main -- skills docs scripts tests README.md CONTRIBUTING.md NOTICE .claude-plugin install.sh .gitignore > "$SCRATCH/phase10.patch"` (scratch directory outside the repo).
4. `git apply --check "$SCRATCH/phase10.patch"`, then `git apply --index "$SCRATCH/phase10.patch"`.
5. Confirm `git diff --stat HEAD main -- skills docs scripts tests README.md CONTRIBUTING.md NOTICE .claude-plugin install.sh .gitignore` prints nothing.
6. Commit on the release branch, push only `release/v1.1-phase-10`, and open the PR with `gh pr create`.
7. `git switch main`.

Rules: never push local main; never `read-tree main`; never tag local main. The product-path pathspec keeps `.planning/` and `.claude/` out of the public PR.

Pathspec corrected 2026-11-14 (v1.2 Phase 11, DEBT-04): steps 3 and 5 now use one product pathspec that adds tests, NOTICE and .gitignore, which postdate or were missing from the original recipe; Phase 12 appends benchmark. LICENSE is unchanged since df0b360, so a diff-based patch needs no entry for it.

## Decisions and flags for the verifier or user

- **Open Question 1 (resolved, strikeable).** The audit description was EXTENDED to `MASVS 2.1.0 (with MASWE v1.0.0 as its companion weakness enumeration)`. Kubernetes stays `(2022)` with the 2025 footnote living in kubernetes-top10.md and the README. The wording is `companion weakness enumeration`, not `catalogue` (Phase 9 IN-03 deferred that wording). If the user declines, revert commit `970f37c`; SC3 then rests on non-contradiction.
- **Open Question 2 (resolved, strikeable).** The README Top 10 gap-label fix is label-only and comes from research Open Question 2, not from a CONTEXT decision. To strike it, revert that one README bullet and drop the `top10-2021-label` rule and its allow-list entry in commit `0eda8bb` (the README tree line and CONTRIBUTING text are independent of it).
- **A07 observation (not fixed).** A07 Authentication Failures is also not demonstrated by a Top 10 example file (`api-auth-bypass.js` is API-focused). Adding it to the README gap list would be a new coverage claim, so it was not written.
- **Reconciliation.** REQUIREMENTS.md, ROADMAP.md and STATE.md must be reconciled by hand only after /gsd-verify-work passes (Pitfall 7). SWEEP-01 and SWEEP-02 are not ticked by this plan.

## Deviations from Plan

None - plan executed exactly as written. (The `gsd_run` state/roadmap verbs, if they no-op on this prose STATE.md, are reconciled by hand per project memory; see the orchestrator note.)

## Authentication Gates

None.

## Known Stubs

None.

## Threat Flags

None. The change adds no network endpoint, auth path, or trust-boundary file access; the checker still reads tracked files only.

## Prohibition evidence (flagged-unverified, resolved by this output)

- No push, tag, branch creation or switch, `read-tree main`, or PR: `git status` clean, branch still `main`, ship recipe recorded only.
- README Top 10 fix is label-only: the gap-bullet gate matched the exact planned 2025 text; no A07 or other claim added.
- No stale edition string or ID quoted in README or CONTRIBUTING docs about the checker: checker HEAD run PASS over both files; D-13 rows 1-10 at their expected counts.
- SWEEP-01 and SWEEP-02 left unticked in REQUIREMENTS.md, ROADMAP.md and STATE.md.

## Self-Check: PASSED

Modified files exist (SKILL.md, docs/SKILL-STRUCTURE.md, README.md, CONTRIBUTING.md, scripts/check_edition_consistency.py); commits 970f37c and 0eda8bb are ancestors of HEAD; working tree clean for product files; all gates re-run green at HEAD 0eda8bb; checker ends `RESULT: PASS`.
