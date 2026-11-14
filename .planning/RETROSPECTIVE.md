# Retrospective

Living retrospective across milestones. Newest milestone first.

## Milestone: v1.1 — OWASP Edition Refresh

**Shipped:** 2026-11-09 (PRs #5, #6, #7 merged to public `main`; plugin 1.1.0) · archived 2026-11-14
**Phases:** 5 | **Plans:** 12 | **Tasks:** 16

### What Was Built

A re-verification pass on every cited OWASP edition, moving the four that had changed: LLM Top 10 2025 → 2026 (all ten entries rewritten from pinned per-item sources, OWASP-stated crosswalk appendix, every value-citing file re-coded by topic); ASVS 5.0.0 V1–V17 remap closing v1.0's deferred gap (297 official requirement IDs, versioned `v5.0.0-X.Y.Z`, pinned to OWASP/ASVS 2b30071); MASWE v1.0.0 as a MASVS companion section; Kubernetes 2025 crosswalk filled in with 2022 kept as the anchor, plus the `k8s-rbac.yaml` label fix. Phase 10 added `scripts/check_edition_consistency.py` (36 checks) so the SKILL.md ↔ SKILL-STRUCTURE ↔ README ↔ references story can't silently drift again.

### What Worked

- **Pinning sources to commit SHAs** (GenAI-LLM-Top10@9253e38, OWASP/ASVS 2b30071) made "verified" claims checkable and removed the index-fallback ambiguity v1.0's WR-01 flagged.
- **Risk-ordered phases** (judgment-call K8s first, fabrication-prone ASVS after the clean LLM win, sweep last) kept each phase small and kept the riskiest content behind research passes.
- **Turning the final sweep into a checker** — red on the port commit, green at HEAD, with mutation probes — replaced a one-off grep backstop with a durable guard.
- **Per-phase small PRs to the public repo** (#5, #6, #7) instead of one big milestone PR made each ship reviewable.

### What Was Inefficient

- **Verification staleness at close:** Phase 10's sweep and the post-verification 1.1.0 README rewrite edited files earlier phases had verified, so GSD flagged all five phases "stale" and the milestone closed as an override. Doing the README/version bump *inside* Phase 10 (before its verifier) would have avoided at least one.
- **Review findings piled into a backlog:** Phases 6–9 code reviews raised real `quick_scan.py` defects (WR-04..06) that were deferred rather than fixed in-phase; they are now the top of v1.2.
- **Tracking drift again:** STATE.md "Operator Next Steps" and the phase table went stale after ship (still said "Plan Phase 10" / "awaiting verification") — the same prose-STATE quirk as v1.0.
- **One malformed SUMMARY frontmatter** (07-03, unquoted `"..." text` list item) silently broke `summary-extract` until milestone close.
- **Long wall-clock (~7.5 weeks for 12 plans)** — driven by waiting on upstream OWASP releases/fetches and ship cadence, not execution time.

### Patterns Established

- Renumbered editions are remapped by topic, with crosswalks labeled OWASP-stated vs repo-inferred.
- Inline standard IDs carry the edition (`LLM0X:2026`, `v5.0.0-X.Y.Z`) so mixed-edition references are impossible to misread.
- Companion standards (MASWE) are cited alongside, not instead of, the anchor standard.
- Edition consistency is enforced by a stdlib checker, alongside the existing version-drift guard.

### Key Lessons

- Put every content edit (including release README/version polish) before the last phase's verifier, or re-run verification after it.
- Fix code-defect review findings (WR-level) in the phase that found them; defer only wording nits.
- Validate SUMMARY frontmatter as YAML at write time.

### Cost Observations

- Model mix: orchestration on Opus; executors/verifier on Sonnet; search/sweeps on Haiku.
- Notable: per-plan execution was short (4–30 min); cost was dominated by research/source fetching for LLM and ASVS.

## Milestone: v1.0 — OWASP Security Skills Modernization

**Shipped:** 2026-07-29 (PR #4, merged to `main`)
**Phases:** 5 | **Plans:** 20 (+ 1 gap-closure) | **Tasks:** ~42

### What Was Built

A mature two-skill repo turned into a credible, publicly distributable Claude Code plugin: `.claude-plugin/` manifests (plugin.json 1.0.0 + marketplace.json); OWASP Top 10 rewritten 2021 → 2025 (Final) by topic mapping; all remaining standards citation-hardened (ASVS 5.0.0/4.0.3-numbered, MASVS 2.1.0, API 2023, LLM 2025, Agentic 2026, K8s 2022) with sourced URLs + retrieval dates; `secure-coding-practices` re-anchored to living OWASP sources; both skills converted to spec-compliant `SKILL.md` with legacy routing/manifest files retired; root MIT LICENSE; honest README coverage matrix + "What this is NOT"; stdlib `check_version_drift.py` + `lint_skill_md.py`; example secrets normalized to self-labeling placeholders; end-to-end install validated.

### What Worked

- **Wave-based phase execution with per-phase verification** caught real gaps at the right boundary (e.g., the QUAL-01 `docs/SKILL-STRUCTURE.md` citation drift) instead of at ship time.
- **Topic-first Top 10 remapping** (not numeric substitution) avoided mislabeling categories that swapped numbers across the 2021→2025 edition change.
- **Independent verifier + security + Nyquist gates** each ran against the real codebase, not SUMMARY claims — the code review and verifier independently converged on the same WR-01/QUAL-01 finding.
- **Clean single-commit release branch** (content-only, `.planning`/`.claude` excluded) produced a professional public PR.

### What Was Inefficient

- **Sequential-executor premature completion**: with worktrees auto-degraded (HEAD diverged from unpushed origin), executors marked the phase complete in STATE.md/ROADMAP.md *before* verification each time — required manual reconciliation on the gaps-found pass.
- **State verbs partially no-op on this repo's prose STATE.md** (`state.planned-phase` did nothing) — needed hand-reconciliation.
- **The 74-commit filtered cherry-pick replay for the PR branch was fragile** — hit a conflict and stranded the branch; a `git read-tree` single-commit rebuild proved far more robust.
- **Credential friction at ship**: a fine-grained PAT lacking Contents/PR write blocked push + PR create until permissions were granted.

### Patterns Established

- Public release = clean content-only branch via `read-tree main` from `origin/main`, `.planning/`+`.claude/` gitignored.
- Every OWASP edition/ID claim traces to `owasp-urls.json` with a retrieval date.
- Deliberately-vulnerable teaching code and self-labeling placeholder secrets are intentional — never "fixed" by reviewers/auditors.

### Key Lessons

- On sequential-degrade runs here, always reconcile STATE.md/ROADMAP tracking against the *verifier's* verdict, not the executor's self-mark.
- Prefer a single `read-tree` rebuild over N-commit cherry-pick replays when producing a filtered branch.
- Confirm outward/irreversible steps (public push, force-update, credential changes) before acting.

### Cost Observations

- Model mix: orchestration on Opus; executors/verifier on Sonnet; plan-checker on Haiku; planner on Opus.
- Notable: per-phase verification gates prevented an incorrect "complete" from shipping.

## Cross-Milestone Trends

| Milestone | Phases | Plans | Tasks | Span | Closeout | Carried debt |
|-----------|--------|-------|-------|------|----------|--------------|
| v1.0 | 5 | 20 (+1 gap) | ~42 | 2026-07-19 → 07-29 | verified | Checkpoint-2 install check |
| v1.1 | 5 | 12 | 16 | 2026-09-18 → 11-09 | override (stale verification) | quick_scan.py WR-04..06, ASVS V10/V17, CC BY-SA notice, wording nits |

- **Recurring:** prose STATE.md drifts from reality after execute/ship in both milestones — reconcile by hand at each boundary.
- **Improving:** source provenance went from URL + retrieval date (v1.0) to pinned commit SHAs (v1.1); drift detection went from manual grep to two stdlib checkers.
- **Watch:** review-finding deferral grew in v1.1; v1.2 should start by paying it down.
