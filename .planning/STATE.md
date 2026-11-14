---
gsd_state_version: "1.0"
milestone: v1.2
current_phase_name: defining requirements
status: planning
stopped_at: Milestone v1.1 archived (override closeout); tag v1.1 pushed (on public 034b933)
last_updated: "2026-11-14T18:38:31.275Z"
last_activity: 2026-11-14
last_activity_desc: Milestone v1.2 started
state_head: 37e457e65eff3d0e91d3afb20eda54f9606cad4d
progress:
  total_phases: 0
  completed_phases: 0
  total_plans: 0
  completed_plans: 0
  percent: 0
milestone_name: Measured Audit Core
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-11-14)

**Core value:** A security engineer or developer can install the collection into Claude Code and get accurate, current, OWASP-grounded security review — reference content matching the latest published OWASP editions, packaging matching the official skill spec.
**Current focus:** v1.2 Measured Audit Core — defining requirements

## Current Position

Phase: Not started (defining requirements)
Plan: —
Status: Defining requirements
Last activity: 2026-11-14 - Completed quick task 261114-qxw: Split licensing: CC BY-SA 4.0 for OWASP-derived references, MIT for code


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
| 6 | v1.1 | 2 | Complete |
| 7 | v1.1 | 3 | Complete |
| 8 | v1.1 | 3 | Complete |
| 9 | v1.1 | 1 | Complete |
| 10 | v1.1 | 3 | Complete |

**Recent Trend:**

- Last 5 plans (v1.0 Phase 5): 15min, 6min, 25min, 1min, 3min, 1min
- Trend: Stable — per-plan v1.0 timing detail archived in milestones/v1.0-phases/

*Updated after each plan completion*
**Per-Plan Metrics:**

| Plan | Duration | Tasks | Files |
|------|----------|-------|-------|
| Phase 06 P01 | 6min | 3 tasks | 1 files |
| Phase 06 P02 | 5min | 2 tasks | 1 files |
| Phase 07 P01 | 25min | 2 tasks | 1 files |
| Phase 07 P02 | 10min | 2 tasks | 6 files |
| Phase 07 P03 | 30min | 3 tasks | 1 files |
| Phase 08 P01 | 8min | 2 tasks | 1 files |
| Phase 08 P02 | 4min | 3 tasks | 1 files |
| Phase 08 P03 | 8 min | 2 tasks | 4 files |
| Phase 09 P01 | 9 min | 3 tasks | 4 files |
| Phase 10 P01 | 30 min | 2 tasks | 6 files |
| Phase 10 P02 | 6 min | 3 tasks | 6 files |
| Phase 10 P03 | 10 min | 3 tasks | 5 files |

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

- [Phase 6]: 2022 K02 Supply Chain folds into 2025 K07 with explicit best-inference caveat (D-04); K09/K10 both target 2025 K07 as repeated rows (D-02 many-to-one)
- [Phase 6]: k8s-rbac.yaml label fix applied as two independent single-token substitutions (K02->K03, K03->K08), not a symmetric swap, per RESEARCH.md Pitfall 3
- [Phase 07]: 07-01: llm.md banner dated 2026-08-04, retrieved 2026-10-04, no D-08 index-fallback items; LLM06-LLM10 bodies only moved by topic
- [Phase 07]: 07-02: LLM codes remapped by topic (exec/eval-on-output -> LLM10:2026); owasp-urls.json LLM entries pinned to GenAI-LLM-Top10@9253e38, retrieval 2026-10-04, no index-fallback
- [Phase 07]: Crosswalk appendix rows all OWASP-stated: Preface line 21 plus bump-chart SVG text nodes confirmed all ten moves
- [Phase 08]: 08-01: asvs.md banner pinned to OWASP/ASVS 2b30071 (mapping sha256 d92aafd2), retrieved 2026-10-04; versioned v5.0.0-X.Y.Z IDs everywhere; V1/V2/V6/V7/V8 complete (122 IDs), V10/V17 compact; V3/V9 structural note reworded (not 'no predecessor')
- [Phase 08]: 08-03: README ASVS row describes the official mapping file without naming it (file name contains previous edition number; README must have zero hits)
- [Phase 09]: 09-01: MASWE v1.0.0 cited as a companion section with its own banner (retrieved 2026-11-09); MASVS stays 2.1.0; Structure intro now points levels to MAS Testing Profiles; only MASWE-0001 and MASWE-0026 cited
- [Phase 10]: 10-01: ported upstream web edits verbatim (all D-01 source claims held); README LLM row copied from llm.md banner (2026-10-04) and owasp-urls.json index URL
- [Phase 10]: 10-03: audit description extended to name MASVS 2.1.0 with MASWE v1.0.0; README Top 10 gap bullet label-only to 2025 (strikeable, research OQ2); checker 156/160 non-blank lines; ship recipe recorded, nothing pushed
- [Phase 10]: 10-01: check_readme_matrix (research check c) included in check_edition_consistency.py; checker is 150 non-blank lines, 10-03 cap is 160, later plans add ~20 lines

### Pending Todos

None yet.

### Blockers/Concerns

- **Carried from v1.0:** a one-off post-merge Checkpoint-2 (true github-source install) remains an open confidence check, not a gate.
- **Known tooling quirk (this repo):** `gsd state.planned-phase` silently no-ops against this prose-shaped STATE.md — reconcile STATE.md by hand after plan/execute. Sequential `gsd-execute-phase` runs here have also marked phases complete before verification; reconcile tracking when gaps are found.

### Quick Tasks Completed

| # | Description | Date | Commit | Directory |
|---|-------------|------|--------|-----------|
| 261114-qo3 | Fix review findings WR-04..06 (quick_scan exec regex, llm.md invisible-char snippet) | 2026-11-14 | 6c3f1d8 | [261114-qo3-fix-review-findings-wr-04-06-quick-scan-](./quick/261114-qo3-fix-review-findings-wr-04-06-quick-scan-/) |
| 261114-qxw | Split licensing: CC BY-SA 4.0 for OWASP-derived references, MIT for code | 2026-11-14 | 37e457e | [261114-qxw-split-licensing-cc-by-sa-4-0-for-owasp-d](./quick/261114-qxw-split-licensing-cc-by-sa-4-0-for-owasp-d/) |

## Deferred Items

Items acknowledged and deferred at milestone close, most recent first:

| Category | Item | Status | Deferred At | Milestone |
|----------|------|--------|-------------|-----------|
| verification override | Phases 6–10 VERIFICATION.md flagged stale (covered files edited later in-milestone); closed as override_closeout with both repo checkers green | Accepted | Milestone close (2026-11-14) | v1.1 |
| v1.2 backlog (urgent) | Phase 7 review WR-04..06: llm-exec-on-output regex word boundary, INVISIBLE_RE literal invisible chars, strip_invisible corrupts text (real code defects) | Deferred | Phase 10 discuss (2026-11-09) | v1.1 |
| v1.2 backlog | Phase 8 review WR-01 (ASVS V10/V17 not enumerated), WR-02 (SKILL.md "read end-to-end" ASVS guidance); Phase 7 WR-03 (CC BY-SA notice in MIT repo) | Deferred | Phase 10 discuss (2026-11-09) | v1.1 |
| v1.2 backlog | Wording nits: Phase 8 IN-01/02, Phase 9 IN-01..03, Phase 6 IN-01, Phase 7 IN-02..04 | Deferred | Phase 10 discuss (2026-11-09) | v1.1 |
| user decision | Public origin/main tracks ~102 .planning/ + .claude/CLAUDE.md files (via merge f5b7387) | Open | Phase 9 ship (2026-11-09) | v1.1 |
| v1.1 out-of-scope | Promote Kubernetes Top Ten 2025 to primary citation | Deferred (explicit decision) | Requirements definition | v1.1 |
| v1.1 out-of-scope | Deep per-item CWE/incident-data mapping for LLM 2026 categories | Deferred | Requirements definition | v1.1 |
| v2 | EVAL-01: evals/ folder for skill activation/finding accuracy | Deferred | Requirements definition | v1.0 |
| v2 | EVAL-02: OpenSSF Best Practices badge | Deferred | Requirements definition | v1.0 |
| v2 | EVAL-03: Awesome-list / community marketplace submissions | Deferred | Requirements definition | v1.0 |
| v2 | EXP-01: Import/modernize the 15 global cyber-domain skills | Deferred | Requirements definition | v1.0 |
| v2 | EXP-02: Adopt Kubernetes Top 10 2025 once final/stable | Deferred (re-affirmed in v1.1) | Requirements definition | v1.0 |

## Session Continuity

Last session: 2026-11-14
Stopped at: Milestone v1.1 archived (override closeout); tag v1.1 pushed (on public 034b933)
Resume file: None

## Operator Next Steps


- Start the next milestone with /gsd-new-milestone
