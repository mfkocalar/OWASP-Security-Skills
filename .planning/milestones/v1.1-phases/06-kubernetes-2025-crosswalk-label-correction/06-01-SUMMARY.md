---
phase: 06-kubernetes-2025-crosswalk-label-correction
plan: 01
subsystem: docs
tags: [owasp, kubernetes, crosswalk, reference-content]

# Dependency graph
requires: []
provides:
  - "Complete, provenance-labeled 2022->2025 Kubernetes Top Ten crosswalk in references/kubernetes-top10.md's Appendix"
  - "Zero bracketed uncertainty markers ([?]) remaining anywhere in kubernetes-top10.md"
affects: [06-02, phase-10-cross-cutting-sweep]

# Actuals (#2632)
actuals:
  tokens: 2792
  tasks: 3
  commits: 2

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Appendix provenance-labeling: repo-inferred crosswalk content carries an explicit 'repo-inferred, not OWASP-published' statement plus a per-row Status cell, rather than implying OWASP authorship"

key-files:
  created: []
  modified:
    - "skills/owasp-security-audit/references/kubernetes-top10.md"

key-decisions:
  - "2022 K02 Supply Chain folds into 2025 K07 with an explicit 'best-inference' caveat (D-04) since no 2025 category names supply chain/image-signing/SBOM verbatim"
  - "2022 K09 and K10 both target 2025 K07 as repeated rows (D-02 many-to-one), not a blank/dashed cell"
  - "K06/K08 net-new categories get their own 'New in 2025' mini-table with an explicit outside-in/inside-out boundary paragraph rather than leaving the distinction implicit"

patterns-established:
  - "Citation-hardening extended to inferred/derived content: a Status column (spot-checked / spot-checked — best-inference) makes provenance confidence scannable per row, mirroring the file's existing Source-line convention for direct citations"

requirements-completed: [K8S-01]

coverage:
  - id: D1
    description: "Appendix rewritten as a complete 2022->2025 crosswalk: 10-row main table, 2-row 'New in 2025' mini-table, 8-row per-category descriptions table, provenance intro stating the mapping is repo-inferred not OWASP-published"
    requirement: "K8S-01"
    verification:
      - kind: other
        ref: "awk '/^## Appendix: 2022/{f=1} f' kubernetes-top10.md | grep -oE '^\\| 2025 (K0[1-9]|K10) \\|' | sort -u | wc -l -> 10"
        status: pass
      - kind: other
        ref: "awk '/^## Appendix: 2022/{f=1} f' kubernetes-top10.md | grep -cE '^\\| 2022 K(0[1-9]|10) \\|' -> 10"
        status: pass
    human_judgment: false
  - id: D2
    description: "All five bracketed uncertainty markers ([?]) resolved with sourced replacements (banner clause, K07 Flannel detection signal, K09 kube-bench mitigation, both appendix markers) without deleting the surrounding claims"
    requirement: "K8S-01"
    verification:
      - kind: other
        ref: "grep -n '\\[?\\]' kubernetes-top10.md -> no output"
        status: pass
      - kind: other
        ref: "awk K07-section flannel mention count -> 1; awk K09-section kube-bench mention count -> 3"
        status: pass
    human_judgment: false
  - id: D3
    description: "2022 remains the file's anchor edition: all ten ## K0x: headers unchanged, no concrete 2025 K-code appears before the Appendix heading, exactly ten 2022/en/src/ URLs and zero 2025/en/src/ per-item URLs"
    requirement: "K8S-01"
    verification:
      - kind: other
        ref: "git diff 8208f1a -- kubernetes-top10.md | grep -c '^[-+]## K' -> 0"
        status: pass
      - kind: other
        ref: "grep -c 'www-project-kubernetes-top-ten/2022/en/src/' -> 10; grep -c '.../2025/en/src/' -> 0"
        status: pass
    human_judgment: false

duration: 6min
completed: 2026-09-20
status: complete
---

# Phase 6 Plan 1: Kubernetes 2022->2025 Crosswalk Appendix Summary

**Rewrote `kubernetes-top10.md`'s Appendix from a 5-of-10-row prose bullet list with two open `[?]` markers into a complete, provenance-labeled crosswalk (10-row main table + "New in 2025" mini-table + 8-row descriptions table), and resolved all three remaining non-appendix `[?]` markers with sourced facts — leaving zero placeholder markers anywhere in the file.**

## Performance

- **Duration:** 6 min
- **Started:** 2026-09-20T12:15:17Z
- **Completed:** 2026-09-20T12:20:26Z
- **Tasks:** 3
- **Files modified:** 1

## Accomplishments
- Appendix now maps all ten 2022 K-codes to their 2025 target(s) with an explicit per-row provenance Status cell — no row reads as unresolved or pending
- Both net-new 2025 categories (K06 Overly Exposed Kubernetes Components, K08 Cluster To Cloud Lateral Movement) named in their own "New in 2025" table with descriptions and an explicit outside-in/inside-out boundary paragraph
- All ten 2025 K-codes cited anywhere in the Appendix carry code + title + a 1-line description sourced from RESEARCH.md's fetched OWASP per-category text
- 2022 K02 Supply Chain row commits to 2025 K07 with an explicit `best-inference` caveat rather than being left open
- Three unrelated non-appendix `[?]` markers (banner verification clause, K07 Flannel detection signal, K09 kube-bench CronJob claim) resolved with sourced replacements, preserving all surrounding detection-signal/mitigation content
- 2022 remains the file's anchor edition throughout: all ten `## K0x:` headers, their `Source:` lines, and the banner's edition-pinning sentence are byte-unchanged

## Task Commits

Each task was committed atomically:

1. **Task 1: Rewrite the Appendix as a complete, provenance-labeled 2022 to 2025 crosswalk** - `ae6f80e` (docs)
2. **Task 2: Resolve the three non-appendix uncertainty markers with sourced replacements** - `dfc3d4f` (docs)
3. **Task 3: Enforce the 2022-stays-primary guardrail and review the diff for out-of-scope edits** - verification-only task; all gates were already green after Tasks 1-2 and the diff review found nothing to revert, so no additional commit was made for this task.

**Plan metadata:** pending (this SUMMARY + STATE.md/ROADMAP.md commit, see below)

## Files Created/Modified
- `skills/owasp-security-audit/references/kubernetes-top10.md` - Appendix section fully rewritten as a three-table crosswalk with provenance intro; three non-appendix sentences resolved (banner clause, K07 detection signal, K09 mitigation prose)

## Decisions Made
- 2022 K02 -> 2025 K07 fold-in stated with an inline `best-inference` caveat per D-04, since no 2025 category is titled "supply chain" and the mapping is not spelled out verbatim upstream
- K06/K08 net-new boundary stated explicitly (outside-in internet exposure vs. inside-out cloud-IAM pivot) rather than left implicit, since both 2025 source pages were read in full and neither cross-mentions the other's subject matter
- Shared single source note (not a per-row `Source:` line) used for all 2025 content in the Appendix, consistent with D-03's "no full per-item depth required for 2025 codes" scope boundary

## Deviations from Plan

None - plan executed exactly as written. One self-correction during Task 1: the initial provenance intro wrapped the required literal phrase `repo-inferred, not OWASP-published` across a line break, which failed the gate 7 grep check; re-wrapped it onto a single unbroken line before proceeding to verification. This was caught and fixed within Task 1 before any commit, so it is not a deviation from the plan's content requirements — it is normal drafting iteration.

## Issues Encountered
None.

## User Setup Required

None - no external service configuration required.

## Next Phase Readiness
- Plan 06-02 (k8s-rbac.yaml label correction, K8S-02) is independent of this plan's changes and can proceed
- Phase 10's cross-cutting sweep should re-verify OWASP's release/tag status for the 2025 edition per RESEARCH.md's "Valid until" note, since this Appendix's "in progress, not final" framing depends on that remaining true

---
*Phase: 06-kubernetes-2025-crosswalk-label-correction*
*Completed: 2026-09-20*

## Self-Check: PASSED

- FOUND: `skills/owasp-security-audit/references/kubernetes-top10.md`
- FOUND: `.planning/phases/06-kubernetes-2025-crosswalk-label-correction/06-01-SUMMARY.md`
- FOUND commit: `ae6f80e` (Task 1)
- FOUND commit: `dfc3d4f` (Task 2)
