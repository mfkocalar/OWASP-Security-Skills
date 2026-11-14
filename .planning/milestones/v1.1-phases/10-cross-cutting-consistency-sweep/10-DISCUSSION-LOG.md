# Phase 10: Cross-Cutting Consistency Sweep - Discussion Log

> **Audit trail only.** Do not use as input to planning, research, or execution agents.
> Decisions are captured in CONTEXT.md — this log preserves the alternatives considered.

**Date:** 2026-11-09
**Phase:** 10-cross-cutting-consistency-sweep
**Areas discussed:** Upstream web-edit port, MASVS L3 / tier labels, Leftover review findings, Proof & drift guard

---

## Upstream web-edit port

| Option | Description | Selected |
|--------|-------------|----------|
| Verify, then port | Check each edit against OWASP/CNI source, port verbatim if it holds, else correct | ✓ |
| Port verbatim | Take all 3 exactly as written on origin/main | |
| Port only SKILL.md fix | Port the LLM 2026 fix; re-evaluate the other two separately | |

**User's choice:** Verify, then port

| Option | Description | Selected |
|--------|-------------|----------|
| Every occurrence | Fix description, index line 396 and SKILL-STRUCTURE mirror together | ✓ |
| Description + mirror only | Match upstream exactly; leave index line | |

**User's choice:** Every occurrence

| Option | Description | Selected |
|--------|-------------|----------|
| Same patch recipe as Phase 9 | Patch Phase 10 diff onto fresh branch from origin/main, PR | ✓ |
| Decide at ship time | Record nothing now | |

**User's choice:** Same patch recipe as Phase 9

---

## MASVS L3 / tier labels

| Option | Description | Selected |
|--------|-------------|----------|
| Rename to depth tiers | Non-colliding tier names; RESILIENCE header → (MAS-R) | ✓ |
| Clarifying sentence only | Keep L1/L2/L3, add one intro sentence; header → (MAS-R) | |
| Map tiers to MAS profiles | Relabel to MAS-L1/L2/R; needs per-requirement MASTG verification | |

**User's choice:** Rename to depth tiers

| Option | Description | Selected |
|--------|-------------|----------|
| Yes, grep repo-wide | Recorded grep for MASVS + L1/L2/L3 wording; fix hits | ✓ |
| masvs.md only | Limit to masvs.md | |

**User's choice:** Yes, grep repo-wide

| Option | Description | Selected |
|--------|-------------|----------|
| Baseline / Hardened / High-assurance | Review-depth names, no collision with OWASP names | ✓ |
| Essential / Standard / Advanced | Echoes MAS-L1/MAS-L2 profile names | |
| Tier 1 / Tier 2 / Tier 3 | Neutral, less descriptive | |

**User's choice:** Baseline / Hardened / High-assurance

---

## Leftover review findings

| Option | Description | Selected |
|--------|-------------|----------|
| Consistency/citation items | P6 WR-01, IN-02; P9 WR-03, IN-04; P8 WR-03 | ✓ |
| Wording/accuracy nits | P8 IN-01/02; P9 IN-01..03; P6 IN-01; P7 IN-02..04 | |
| Scanner/snippet code bugs | P7 WR-04..06 | |
| Larger content gaps | P8 WR-01/02; P7 WR-03 | |

**User's choice:** Consistency/citation items only

---

## Proof & drift guard

| Option | Description | Selected |
|--------|-------------|----------|
| Recorded greps + small checker | VERIFICATION.md evidence + stdlib-only scripts/check_edition_consistency.py | ✓ |
| Recorded greps only | No new tooling | |
| Extend check_version_drift.py | Mixes in a concern that script ignores by design | |

**User's choice:** Recorded greps + small checker

| Option | Description | Selected |
|--------|-------------|----------|
| Backlog for next milestone | Deferred section + STATE.md Deferred Items; v1.2 | ✓ |
| New Phase 11 in v1.1 | Review-debt cleanup phase after Phase 10 | |

**User's choice:** Backlog for next milestone

---

## Claude's Discretion

- Wording of the Structure-intro tier sentence, the "(see Sources)" fix and the ASVS V3/V9/V10 rewording.
- Internal design of check_edition_consistency.py.
- Plan/wave breakdown.

## Deferred Ideas

- Phase 7 WR-04..06 scanner/snippet bugs (most urgent), Phase 8 WR-01/02, Phase 7 WR-03, all wording nits → v1.2 backlog.
- Public origin/main `.planning/` + `.claude/` exposure → separate user decision.
