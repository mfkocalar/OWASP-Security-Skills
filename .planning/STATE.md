---
gsd_state_version: "1.0"
milestone: v1.1
milestone_name: OWASP Edition Refresh
status: planning
last_updated: "2026-09-18"
last_activity: 2026-09-18
progress:
  total_phases: 5
  completed_phases: 0
  total_plans: 0
  completed_plans: 0
  percent: 0
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-09-18)

**Core value:** A security engineer or developer can install the collection into Claude Code and get accurate, current, OWASP-grounded security review — reference content matching the latest published OWASP editions, packaging matching the official skill spec.
**Current focus:** Phase 6 — Kubernetes 2025 Crosswalk & Label Correction

## Current Position

Phase: 6 of 10 (Kubernetes 2025 Crosswalk & Label Correction) — 1st of 5 phases in milestone v1.1
Plan: — (no plans yet)
Status: Ready to plan
Last activity: 2026-09-18 — v1.1 roadmap created (Phases 6–10, 13/13 requirements mapped)

Progress: [░░░░░░░░░░] 0% (v1.1)

## Performance Metrics

**Velocity:**

- Total plans completed: 20 (all v1.0)
- Average duration: ~7 min/plan
- Total execution time: ~2.3 hours (v1.0)

**By Phase:**

| Phase | Milestone | Plans | Status |
|-------|-----------|-------|--------|
| 1 | v1.0 | 3 | Complete |
| 2 | v1.0 | 2 | Complete |
| 3 | v1.0 | 4 | Complete |
| 4 | v1.0 | 5 | Complete |
| 5 | v1.0 | 6 | Complete |
| 6 | v1.1 | TBD | Not started |
| 7 | v1.1 | TBD | Not started |
| 8 | v1.1 | TBD | Not started |
| 9 | v1.1 | TBD | Not started |
| 10 | v1.1 | TBD | Not started |

**Recent Trend:**

- Last 5 plans (v1.0 Phase 5): 15min, 6min, 25min, 1min, 3min, 1min
- Trend: Stable — per-plan v1.0 timing detail archived in milestones/v1.0-phases/

*Updated after each plan completion*

## Accumulated Context

### Decisions

Decisions are logged in PROJECT.md Key Decisions table.
Decisions carried into v1.1 that constrain current work:

- **Kubernetes 2025: footnote upgrade only** (human decision 2026-09-18) — 2022 stays the primary/anchor citation. OWASP's project still reads "feedback welcome" and has no release-tag mechanism, so the repo's own "cite stable, footnote drafts" constraint holds. Phase 6 fills in the 2025 data; it does not promote it.
- **Topic-based remapping, never numeric substitution** (established v1.0 Phase 2/4) — none of v1.1's three renumbering transitions is 1:1. Six of ten LLM categories change rank and one is renamed; Kubernetes 2025 adds two and merges two; ASVS 5.0.0 goes 14→17 chapters with splits, merges, and one removal.
- **ASVS remap was deliberately deferred in v1.0 Phase 3 (gap 03-04)**, not forgotten — a source-free reframe disclosed 4.0.3 body numbering rather than invent unverified 5.0.0 requirement IDs. Phase 8 closes it, and the fabrication risk is the same one that caused the original deferral.
- **Confidence labels must match what was actually fetched** (v1.0 review finding WR-01) — entries marked "verified" must resolve to a per-item source, not an index. Phase 7 therefore re-fetches each 2026 per-category source rather than relabeling 2025 bodies.
- **Two sync chains per edition edit** (v1.1 research, ARCHITECTURE.md) — value-citing files (`owasp-urls.json`, `quick_scan.py`, `k8s-rbac.yaml`, `agentic.md` crosswalk, `prompt-injection.txt`) and prose-restating files (`SKILL.md` frontmatter → `docs/SKILL-STRUCTURE.md` mirror → reference index → `README.md` matrix). `check_version_drift.py` ignores OWASP edition strings by design and catches none of this.
- Scope stays the 2 in-repo skills (`owasp-security-audit`, `secure-coding-practices`); the 15 globally-installed cyber-domain skills remain out of scope.
- Public release carries product only — GSD `.planning/` and `.claude/` are gitignored on the release branch. Local `main` is intentionally divergent from public `origin/main` (v1.0 shipped via a squashed content-only branch); never push local `main`.

Full v1.0 decision history (20 plans, Phases 1–5): see milestones/v1.0-ROADMAP.md and milestones/v1.0-phases/.

### Pending Todos

None yet.

### Blockers/Concerns

- **Phase 6 — crosswalk is inferred, not OWASP-sourced.** No official 2022→2025 Kubernetes crosswalk document exists upstream. Two rows are explicitly ambiguous and need spot-checking against the 2025 per-category source text during execution: the 2022 K02 Supply Chain fold-in target (likely K07) and the K06/K08 net-new boundary.
- **Phase 7 — per-category content not yet gathered.** The 2026 ranked list/names are confirmed, but per-item detection/mitigation narrative requires fetching each `genai.owasp.org/llmrisk/llm0X2026-...` source individually. Flagged as in-phase work.
- **Phase 8 — requirement-ID precision unverified.** Only chapter-level ASVS 4.0.3↔5.0.0 mapping is confirmed. Any inline requirement ID must be checked against the raw `mapping_v5.0.0_to_v4.0.3.yml`, or marked unverified.
- **Phase 10 — no automated drift detection exists.** Nothing in the repo catches stale cross-references; the final sweep is the only backstop. It must also resist renumbering K-codes to 2025.
- **Carried from v1.0:** a one-off post-merge Checkpoint-2 (true github-source install) remains an open confidence check, not a gate.
- **Known tooling quirk (this repo):** `gsd state.planned-phase` silently no-ops against this prose-shaped STATE.md — reconcile STATE.md by hand after plan/execute. Sequential `gsd-execute-phase` runs here have also marked phases complete before verification; reconcile tracking when gaps are found.

## Deferred Items

Items acknowledged and deferred at milestone close, most recent first:

| Category | Item | Status | Deferred At | Milestone |
|----------|------|--------|-------------|-----------|
| v1.1 out-of-scope | Promote Kubernetes Top Ten 2025 to primary citation | Deferred (explicit decision) | Requirements definition | v1.1 |
| v1.1 out-of-scope | Deep per-item CWE/incident-data mapping for LLM 2026 categories | Deferred | Requirements definition | v1.1 |
| v2 | EVAL-01: evals/ folder for skill activation/finding accuracy | Deferred | Requirements definition | v1.0 |
| v2 | EVAL-02: OpenSSF Best Practices badge | Deferred | Requirements definition | v1.0 |
| v2 | EVAL-03: Awesome-list / community marketplace submissions | Deferred | Requirements definition | v1.0 |
| v2 | EXP-01: Import/modernize the 15 global cyber-domain skills | Deferred | Requirements definition | v1.0 |
| v2 | EXP-02: Adopt Kubernetes Top 10 2025 once final/stable | Deferred (re-affirmed in v1.1) | Requirements definition | v1.0 |

## Session Continuity

Last session: 2026-09-18
Stopped at: v1.1 ROADMAP.md created — Phases 6–10 defined, 13/13 requirements mapped, REQUIREMENTS.md traceability filled in
Resume file: None

## Operator Next Steps

- Plan the first v1.1 phase: `/gsd-plan-phase 6`
- Phase 9 (MASWE) is independent and may be pulled earlier or run in parallel
