---
phase: 11
review: 11-REVIEW.md
titles: json
findings:
  - id: WR-01
    severity: warning
    disposition: open
    title: "ASVS regression test pins only counts, so wrong or misplaced IDs pass"
  - id: IN-01
    severity: info
    disposition: open
    title: "Test sets `sys.dont_write_bytecode` after imports, so it is partly ineffective"
  - id: IN-02
    severity: info
    disposition: open
    title: "`SKILL.md` sends the reader to a section at the end of a 1,400-line file without saying so"
  - id: IN-03
    severity: info
    disposition: open
    title: "Hard-coded \"78 IDs\" count has no drift check"
open: 4
total: 4
recorded: 2026-11-14T21:30:00.000Z
---

# Phase 11: Code Review Disposition

| Finding | Severity | Disposition | Source |
|---------|----------|-------------|--------|
| WR-01 | warning | open | - |
| IN-01 | info | open | - |
| IN-02 | info | open | - |
| IN-03 | info | open | - |

Dispositions: `open` (recorded, not yet triaged), `fixed`, `skipped`, `deferred`.
Set `deferred` by hand and put the reason in the Source cell; both are preserved. A `|` in the reason is kept as prose and escaped on the next run.
Re-running the gate keeps every row it can. A row the current review no longer reports is kept and its Source cell flagged, so a finding does not leave this record silently. ONE exception: when a finding id is REUSED by a different finding, the earlier decision cannot keep a row — the id is taken — and it is dropped. A RECORDED decision (anything but `open`) is named on the console when that happens; a row still at `open` is replaced silently, because `open` records no decision to lose.
