# Phase 6: Kubernetes 2025 Crosswalk & Label Correction - Discussion Log

> **Audit trail only.** Do not use as input to planning, research, or execution agents.
> Decisions are captured in CONTEXT.md — this log preserves the alternatives considered.

**Date:** 2026-09-19
**Phase:** 6-Kubernetes 2025 Crosswalk & Label Correction
**Areas discussed:** Crosswalk format, 2025 category detail, RBAC comment scope, Ambiguous-row handling

---

## Crosswalk format

**Q1 — Structure:**

| Option | Description | Selected |
|--------|-------------|----------|
| Table | One row per 2022 category, columns for 2025 code/title, status (repo-inferred/spot-checked), note. Matches file's citation-hardened style. | ✓ |
| Prose bullets | Keep current bullet-list shape, resolve `[?]`s inline, append disclosure tags. | |
| You decide | Claude picks format during planning. | |

**User's choice:** Table

**Q2 — Merges and net-new rows:**

| Option | Description | Selected |
|--------|-------------|----------|
| Merges get shared rows; net-new gets own section | 2022 K09/K10 both show "→ 2025 K07" in their own rows; net-new K06/K08 get a "New in 2025" mini-table below. | ✓ |
| Single combined table, blank 2022 column for net-new | Everything in one table; net-new rows get a "— (net-new)" 2022 cell. | |
| You decide | Claude picks during planning/execution. | |

**User's choice:** Merges get shared rows; net-new gets its own mini-table section
**Notes:** None additional — user moved to next area after two questions.

---

## 2025 category detail

**Q1 — Depth per 2025 code:**

| Option | Description | Selected |
|--------|-------------|----------|
| Code + title + 1-line description | e.g. "K06: Overly Exposed Kubernetes Components — dashboards, kubelet API, or etcd reachable without auth." | ✓ |
| Code + title only | Bare mapping, no description. | |
| You decide | Claude decides based on available per-category text. | |

**User's choice:** Code + title + 1-line description
**Notes:** None additional.

---

## RBAC comment scope

**Q1 — Fix scope in k8s-rbac.yaml:**

| Option | Description | Selected |
|--------|-------------|----------|
| Label numbers only | Fix exactly the 4 mislabeled numbers (header K02→K03, K03→K08; inline K02→K03, K03→K08). No wording/structural changes. | ✓ |
| Labels + tidy header wording | Same label fixes plus light wording cleanup in the header block. | |
| You decide | Claude judges once looking at the file. | |

**User's choice:** Label numbers only
**Notes:** None additional.

---

## Ambiguous-row handling

**Q1 — Fallback if research can't fully resolve a row:**

| Option | Description | Selected |
|--------|-------------|----------|
| Commit to best-guess + caveat | State most plausible mapping with a short caveat noting it's repo-inferred. | ✓ |
| Mark explicitly unresolved | Leave the row as "unresolved — needs human review" rather than guessing. | |
| You decide | Claude/planner judges per-row based on evidence strength. | |

**User's choice:** Commit to best-guess + caveat
**Notes:** Claude flagged during synthesis that "mark unresolved" risks reintroducing a placeholder-shaped gap that could fail the roadmap's zero-`[?]`-hits success criterion — this reinforced the best-guess-plus-caveat choice, recorded in CONTEXT.md D-04.

---

## Claude's Discretion

- Exact wording of per-row inline caveat/note text for spot-checked-but-still-inferred rows (Ambiguous-row handling, D-04).
- Placement of the "New in 2025" mini-table (immediately below main table vs. end of appendix section).

## Deferred Ideas

None — discussion stayed within phase scope; no scope-creep suggestions arose.
