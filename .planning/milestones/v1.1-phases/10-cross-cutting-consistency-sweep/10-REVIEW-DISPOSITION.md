---
phase: 10
review: 10-REVIEW.md
titles: json
findings:
  - id: WR-01
    severity: warning
    disposition: open
    title: "llm-2025-label misses the official edition title and common phrasings"
  - id: WR-02
    severity: warning
    disposition: open
    title: "Scan is per line, but the repo is hard-wrapped"
  - id: WR-03
    severity: warning
    disposition: open
    title: "Mirror check uses substring counting, not whole-line equality"
  - id: WR-04
    severity: warning
    disposition: open
    title: "Allow-list scopes are broader than the history they justify"
  - id: WR-05
    severity: warning
    disposition: open
    title: "top10-2021-label rule covers only two labels"
  - id: WR-06
    severity: warning
    disposition: open
    title: "masvs-level rule misses real variants"
  - id: WR-07
    severity: warning
    disposition: open
    title: "asvs-4.0.3 has no boundaries, and asvs-4-edition is over-broad"
  - id: WR-08
    severity: warning
    disposition: open
    title: "README matrix check compares to hard-coded constants and relies on banner order"
  - id: WR-09
    severity: warning
    disposition: open
    title: "Stale scan can pass having scanned nothing, contradicting the fail-closed claim"
  - id: IN-01
    severity: info
    disposition: open
    title: "README Kubernetes row is no longer in step with the reference files"
  - id: IN-02
    severity: info
    disposition: open
    title: "Terminology collision in the masvs.md tier rename"
  - id: IN-03
    severity: info
    disposition: open
    title: "Dense code style, and an undocumented Python floor"
open: 12
total: 12
recorded: 2026-11-09T20:36:47.652696Z
---

# Phase 10: Code Review Disposition

| Finding | Severity | Disposition | Source |
|---------|----------|-------------|--------|
| WR-01 | warning | open | - |
| WR-02 | warning | open | - |
| WR-03 | warning | open | - |
| WR-04 | warning | open | - |
| WR-05 | warning | open | - |
| WR-06 | warning | open | - |
| WR-07 | warning | open | - |
| WR-08 | warning | open | - |
| WR-09 | warning | open | - |
| IN-01 | info | open | - |
| IN-02 | info | open | - |
| IN-03 | info | open | - |

Dispositions: `open` (recorded, not yet triaged), `fixed`, `skipped`, `deferred`.
