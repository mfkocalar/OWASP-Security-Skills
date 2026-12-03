---
phase: 10-cross-cutting-consistency-sweep
plan: 02
subsystem: edition-consistency
tags: [owasp, masvs, kubernetes-2025, asvs-5.0.0, edition-drift, stdlib-checker]
status: complete

requires:
  - phase: 10-cross-cutting-consistency-sweep
    provides: port commit deda058 (byte-identity base) and scripts/check_edition_consistency.py (RULES/ALLOW structure)
provides:
  - masvs.md tiers renamed Baseline/Hardened/High-assurance, RESILIENCE header (MAS-R), intro naming the tiers
  - kubernetes-top10.md footnote pointing at the Appendix Source line; one 2026-11-09 date on the 2025 status in three places
  - owasp-urls.json (audit) _indexes.maswe; owasp-urls.json (SCP) canonical MASVS URL
  - asvs.md structural notes matching the pinned mapping (V17 new, V9/V10 one carry-over each, V3/V15 new by name)
  - checker rules masvs-tier-label, masvs-level, k8s-2025-code, asvs-4.0.3, asvs-4-edition with commented allow-list
affects: [10-03, phase-10-ship]

actuals:
  tokens: 14000
  tasks: 3
  commits: 3
plan_head_before: 3754e8cc7c1f7542fdc899a07a03c25cbbf394f3
plan_head_after: cc924c175433f23086e9a70c3fa5a9e42af5e266

tech-stack:
  added: []
  patterns:
    - "Checker rule = one RULES tuple + commented ALLOW entry; section allow-lists match the `## ` heading text without the `## ` prefix"

key-files:
  created: []
  modified:
    - skills/owasp-security-audit/references/masvs.md
    - skills/owasp-security-audit/references/kubernetes-top10.md
    - skills/owasp-security-audit/references/owasp-urls.json
    - skills/owasp-security-audit/references/asvs.md
    - skills/secure-coding-practices/references/owasp-urls.json
    - scripts/check_edition_consistency.py

key-decisions:
  - "masvs.md's own review-depth tiers are Baseline/Hardened/High-assurance; the intro states they are neither MASVS levels nor MAS Testing Profiles"
  - "2025 Kubernetes status stays footnote-only (feedback stage, no release, no tag); 2022 remains the anchor"
  - "asvs.md cites only the two pinned-mapping MOVED FROM pairs (3.5.3 to 9.1.1, 3.5.1 to 10.4.9); no per-chapter counts for V3/V15"
  - "Section ALLOW matchers omit the `## ` prefix because _allowed strips it from the heading before comparing"

requirements-completed: [SWEEP-01]

coverage:
  - id: D1
    description: "masvs.md tier subheadings renamed (7/7/4), RESILIENCE header (MAS-R), intro names tiers, no MASVS level wording anywhere; ASVS levels untouched"
    requirement: "SWEEP-01"
    verification:
      - kind: other
        ref: "Task 1 gates: masvs OK, D-07 OK, checker OK (24 FAIL at port), probe OK, ship dry-run OK"
        status: pass
    human_judgment: false
  - id: D2
    description: "Kubernetes footnote pointer resolved, one re-fetched date in footnote/Appendix/owasp-urls.json, MASWE index added, 2025 K-codes confined to the Appendix"
    requirement: "SWEEP-01"
    verification:
      - kind: other
        ref: "Task 2 gates: k8s OK, K-labels OK, probe OK (12 Appendix hits), URLs OK [200], ship dry-run OK"
        status: pass
    human_judgment: false
  - id: D3
    description: "asvs.md structural notes match the pinned mapping; SCP MASVS link canonical; 4.0.3 and ASVS v4 references machine-guarded with explicit allow-list"
    requirement: "SWEEP-01"
    verification:
      - kind: other
        ref: "Task 3 gates: asvs/scp OK, mapping OK, URLs OK [200], probe OK (12 allow-listed), checker OK, ship dry-run OK"
        status: pass
    human_judgment: false
---

# Phase 10 Plan 02: MASVS Tier Labels, Kubernetes 2025 Status and ASVS Structural Notes Summary

**MASVS review tiers renamed to Baseline/Hardened/High-assurance, the Kubernetes 2025 status stamped with one re-fetched date and a pointer that resolves, ASVS structural notes reworded to the pinned mapping, and five checker rules that keep each fix from returning.**

Duration: about 6 minutes of execution after reading (start 2026-11-09T20:25Z). Tasks: 3. Files touched: 6, all modified.

## Accomplishments

- masvs.md: 18 lone tier lines relabeled (7 Baseline, 7 Hardened, 4 High-assurance), RESILIENCE header now `## MASVS-RESILIENCE — Anti-Tamper (MAS-R)`, Structure intro ends by saying the tiers are neither MASVS levels nor MAS profiles (MAS-L1, MAS-L2, MAS-P). Tier content is byte-identical to the port commit.
- kubernetes-top10.md: dead `(see Sources)` replaced by a pointer to the Appendix's shared Source line; the footnote `published as of`, the Appendix `Retrieved` and owasp-urls.json `kubernetes_2025_status` all read 2026-11-09. The 2022 banner date and README K8s row are unchanged.
- owasp-urls.json (audit): `_meta._indexes.maswe` = `https://mas.owasp.org/MASWE/` (HTTP 200). owasp-urls.json (SCP): `related_owasp_projects.masvs.url` = `https://mas.owasp.org/MASVS/` (HTTP 200).
- asvs.md: the overstated "new chapters" bullet is now three bullets (V17 wholly new; V9/V10 each carry one requirement over, `v4.0.3-3.5.3` to `v5.0.0-9.1.1` and `v4.0.3-3.5.1` to `v5.0.0-10.4.9`; V3/V15 new by name only).
- Checker: five new rules, four new ALLOW entries; red on the port-commit snapshot (24 FAIL, all expected), PASS at HEAD.

## Task Commits

| Task | Commit | Subject |
|------|--------|---------|
| 1 (tracer) | `24db097` | fix(10-02): rename MASVS review-depth tiers to Baseline, Hardened and High-assurance |
| 2 | `0d82b45` | fix(10-02): one retrieval date for the K8s 2025 status, resolve the Sources pointer, add the MASWE index |
| 3 | `cc924c1` | fix(10-02): align ASVS structural notes with the pinned mapping, repoint the SCP MASVS link |

Commits measured with `git rev-list --count 3754e8c..HEAD` = 3 (SUMMARY not tracked: `.planning/` is gitignored).

## Preconditions

- Task 2 (K8s): `k8s 2025 status OK: feedback stage, 10 titles, 0 releases, 0 tags; fetched 2026-11-09`. RUN_DATE = 2026-11-09.
- Task 3 (ASVS): `ASVS mapping facts OK: sha256 pinned, 9.1.1 from 3.5.3, 10.4.9 from 3.5.1, V17 all ADDED, V3/V15 gather moved or split requirements`.

## Gate output

| Gate | Output |
|------|--------|
| T1 masvs | `masvs OK: tiers {'Baseline': 7, 'Hardened': 7, 'High-assurance': 4} header (MAS-R), intro 9 lines` |
| T1 D-07 | `D-07 OK: no MASVS level wording; every other L1/L2/L3 hit is an ASVS level` |
| T1 checker | `checker OK: 24 FAIL at port deda058 include the 24 expected, PASS at HEAD` |
| T1 probe | `probe OK: MASVS level wording fires in README; an ASVS **L1** subheading in asvs.md does not` |
| T1 ship/lint/drift | `ship dry-run OK: 5 files patched onto origin/main 07a9bb9, tree equals HEAD` + two `RESULT: PASS` |
| T2 k8s | `k8s OK: one 2025-status date 2026-11-09 in footnote, Appendix and owasp-urls.json; maswe index added` |
| T2 K-labels | `K-labels OK: quick_scan, k8s-rbac.yaml, vulnerable-patterns.md, owasp-urls.json, SKILL.md and the kubernetes-top10.md headers all use 2022 numbering` |
| T2 probe | `probe OK: 2025 K-codes fire outside the Appendix (quick_scan.py, file header); 12 Appendix hits allow-listed` |
| T2 checker + URL | `checker OK: 24 FAIL at port ...` and `URLs OK [200]` |
| T2 ship/lint/drift | `ship dry-run OK: 7 files patched onto origin/main 07a9bb9, tree equals HEAD` + two `RESULT: PASS` |
| T3 asvs/scp | `asvs/scp OK: structural notes match the pinned mapping wording; SCP masvs url https://mas.owasp.org/MASVS/` |
| T3 mapping + URL | `mapping OK: sha256 pinned, pairs [('v4.0.3-3.5.3', 'v5.0.0-9.1.1'), ('v4.0.3-3.5.1', 'v5.0.0-10.4.9')]` and `URLs OK [200]` |
| T3 probe | `probe OK: 4.0.3 and ASVS v4 fire in README and above the Translating section; 12 allow-listed hits` |
| T3 checker/ship/lint/drift | `checker OK ...`, `ship dry-run OK: 9 files patched onto origin/main 07a9bb9, tree equals HEAD`, two `RESULT: PASS` |
| Final | `python3 scripts/check_edition_consistency.py --format text` ends `RESULT: PASS — all checks passed.` |

All Task 1-3 gates were re-run at final HEAD (cc924c1) and stayed green.

## D-07 gate: ASVS lines that legitimately remain

Outside asvs.md and masvs.md, the only L1/L2/L3 hits are ASVS levels and were not touched:
- README.md:123 `What ASVS L2 requirements apply to authentication here?`
- skills/owasp-security-audit/SKILL.md:37 `"what ASVS L2 requires…"` row
- skills/owasp-security-audit/SKILL.md:403 `OWASP ASVS 5.0.0: L1/L2/L3 verification`

## Checker size

`scripts/check_edition_consistency.py` is **154 non-blank lines** (was 150 after Plan 10-01; this plan added about 25 lines of rules and allow-list entries and compacted about 21 lines of docstring, comments and one `json.dump`+`print` pair without behavior change). That leaves 6 lines under Plan 10-03's 160-line cap.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 3 - Blocking] Section ALLOW matchers written without the `## ` prefix**
- **Found during:** Task 2, Step D
- **Issue:** The plan specifies matcher `## Appendix: 2022` (and `## Translating 4.0.3 IDs`). `_allowed` in the checker strips `## ` from the heading (`head = ...[3:]`) before `head.startswith(match)`, so a matcher with the prefix never matched and all 11 Appendix rows failed `k8s-2025-code`.
- **Fix:** Used `Appendix: 2022` and `Translating 4.0.3 IDs`. Behavior is what the plan intends (the section is allow-listed by heading text); the plan's probes and counts (12 and 12) confirm it.
- **Files modified:** scripts/check_edition_consistency.py
- **Commit:** 0d82b45, cc924c1

**2. [Process - budget] Checker compaction beyond the plan**
- **Found during:** Task 3
- **Issue:** The planned rules and allow-list entries took the checker to 162 non-blank lines, above what Plan 10-03's 160-line cap can absorb.
- **Fix:** Folded the rule-list docstring and comments, merged single-use comment lines into trailing comments, and shortened three ALLOW reasons. No rule, regex or behavior changed; all gates identical before and after.
- **Commit:** cc924c1

**Total deviations:** 2 (1 Rule 3, 1 process). **Impact:** none on the plan's gates, all green.

## Observations (not fixed, outside D-08..D-12)

- Other legacy project-page URLs in skills/secure-coding-practices/references/owasp-urls.json (`top_10`, `api_security`, `llm_top_10`, `kubernetes_top_10`) remain unchanged. They are outside D-11.
- OWASP's 2022 Kubernetes sources disagree on titles: per-item page front matter uses short forms (for example `K06: Broken Authentication`, which owasp-urls.json follows) while the project index lists long forms (for example `Broken Authentication Mechanisms`, which kubernetes-top10.md headers follow). Codes and topics agree, so SC2 holds.
- The per-item spot-check is unchanged. The Appendix rows' `spot-checked` status and the footnote's `each mapping has been spot-checked against the 2025 per-item source pages` still describe the Phase 6 per-item check, which this plan did not redo. Before Task 2 the Appendix Source line dated that work `Retrieved 2026-09-19`. The 2026-11-09 now stamped in the footnote, the Appendix Source line and owasp-urls.json is the date of the project-index re-fetch only.

## Authentication Gates

None.

## Known Stubs

None.

## Threat Flags

None. No new network endpoint, auth path or trust boundary; the checker's behavior is unchanged.

## Prohibition evidence (flagged-unverified, resolved by this output)

- No K-code renumbered outside the Appendix: `K-labels OK` and the k8s probe (`12 Appendix hits allow-listed`; 2025 K-codes in quick_scan.py and the file header fire).
- No archived history deleted or reworded to reach zero hits: the asvs.md Translating section, the K8s Appendix and the llm.md crosswalk are allow-listed explicitly (probe: 12 allow-listed `asvs-4.0.3` hits).
- ASVS L1/L2/L3 untouched: D-07 gate plus the asvs.md `**L1**` probe (no FAIL).
- No ID, date or URL written without a primary-source check on execution day: pinned mapping sha256 and both MOVED FROM pairs verified, K8s index re-fetched (2026-11-09), both new URLs HTTP 200. No per-item re-spot-check is claimed.
- No deferred review items folded in (scanner/snippet bugs, V10/V17 enumeration, 80-column re-wraps, MASWE wording nits, other legacy SCP URLs).

## Self-Check: PASSED

All six modified files exist; commits 24db097, 0d82b45 and cc924c1 are ancestors of HEAD; working tree clean for product files; both JSON files parse; all gates re-run green at HEAD; checker ends `RESULT: PASS`.
