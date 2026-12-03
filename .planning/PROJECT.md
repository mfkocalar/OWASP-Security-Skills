# OWASP Security Skills

## What This Is

A pair of OWASP-focused security skills for Claude Code (and compatible AI coding assistants) that bring OWASP standards and secure-coding practices into automated code, infrastructure, and configuration review. v1.0 modernized the repo: OWASP content refreshed to its newest published editions, both skills restructured into Anthropic's official Agent Skills format, and the whole repo polished for public distribution via the Claude Code plugin marketplace. v1.1 re-verified every cited edition against its live source and moved the ones that had changed (LLM Top 10 2026, ASVS 5.0.0 V-series, MASWE v1.0.0 companion, Kubernetes 2025 crosswalk), with a stdlib checker that keeps the edition story consistent across the repo.

<!-- SCOPE NOTE (corrected 2026-07-19): This repository's skills/ directory contains only two skills — owasp-security-audit and secure-coding-practices. The 15 cyber-domain skills (recon, malware, red-team, etc.) are globally-installed skills living outside this repo (~/.claude/skills) and are NOT in scope for this milestone. -->


## Core Value

A security engineer or developer can install the collection into Claude Code and get accurate, current, OWASP-grounded security review — with the reference content matching the *latest* published OWASP editions and the packaging matching the *official* skill spec so it installs cleanly and is worth sharing.

## Current Milestone: v1.2 Measured Audit Core

**Goal:** Turn the repo's OWASP knowledge into a verifiable, measurable audit-output layer that any auditor can consume — and prove each improvement against a baseline.

**Target features:**
- Pay down v1.1 review debt (`quick_scan.py` WR-04..06, ASVS V10/V17 enumeration, SKILL.md ASVS guidance WR-02, CC BY-SA notice WR-03, wording nits)
- Baseline evaluation (EVAL-01): small in-repo vulnerable/secure fixture set with answer keys, stdlib scorer for precision / recall / false-positive rate, semi-automatic runs (manual or headless `claude -p`)
- Auditor core inside `owasp-security-audit`: `findings.schema.json` (status confirmed / needs_validation / rejected; severity and confidence separate; OWASP IDs), coverage-ledger schema, a pre-report refutation step, stdlib validator script
- Re-measure the core against the baseline and record the result

## Requirements

### Validated

<!-- Inferred from existing codebase (see .planning/codebase/). Already built and relied upon. -->

- ✓ `owasp-security-audit` skill covering Top 10, ASVS, MASVS, API Security, Kubernetes, Agentic Apps — existing
- ✓ `secure-coding-practices` skill (14-domain, 100+ item checklist) — existing
- ✓ `quick_scan.py` regex-based lead scanner — existing
- ✓ Paired vulnerable/secure code examples (Python, JavaScript, YAML, HTML) — existing
- ✓ Symlink-based installer (`install.sh`) for Claude / Copilot / custom targets — existing
- ✓ Repo packaged as a Claude Code plugin with `.claude-plugin/plugin.json` + `.claude-plugin/marketplace.json`, skills at plugin root, skill-directory convention documented (`docs/SKILL-STRUCTURE.md`) — Validated in Phase 1: Plugin/Marketplace Foundation (PKG-01, PKG-02, PKG-03)
- ✓ OWASP Top 10 reference refreshed 2021 → 2025 (Final) using OWASP's official topic-based ID mapping — new A03 Software Supply Chain Failures, new A10 Mishandling of Exceptional Conditions, SSRF folded into A01 (CWE-918), A02 reordered — and made consistent across every cited file in the loaded skill path — Validated in Phase 2: OWASP Top 10 Version Refresh (CONT-01, CONT-02)
- ✓ Remaining OWASP standards citation-hardened with verified edition + official source URL + retrieval date (ASVS 5.0.0, MASVS 2.1.0, API Security 2023, LLM 2025, Agentic Apps 2026); Kubernetes cites 2022 stable with the 2025 edition explicitly footnoted as in-progress; `secure-coding-practices` re-anchored to living OWASP sources (Cheat Sheet Series / Proactive Controls 2024 / Developer Guide) with the archived SCP Quick Reference Guide noted as historical origin. ASVS reference reframed to disclose its 4.0.3 body numbering rather than falsely claim 5.0.0 taxonomy — Validated in Phase 3: Remaining Standards Verification & Refresh (CONT-03, CONT-04, CONT-05)
- ✓ Both skills converted to spec-compliant Anthropic Agent Skills — each `SKILL.md` has a folder-matching `name` (≤64) + `description` (≤1024) and a body within the ~500-line progressive-disclosure budget with deep content in `references/` (LLM/Agentic split into `llm.md` + `agentic.md`); the legacy `owasp-css.instructions.md`, custom `skill.json`, `owasp-comprehensive-security-skills.md`, and the in-skill `owasp-security-audit.md` duplicate retired from the loaded path with routing preserved via per-skill descriptions; paired examples re-validated and relabeled to the 2025/2026 category IDs; a stdlib-only `scripts/lint_skill_md.py` enforces the frontmatter spec — Validated in Phase 4: SKILL.md Conversion & Legacy Retirement (FMT-01, FMT-02, FMT-03, FMT-04, FMT-05, CONT-06)
- ✓ Public-release trust signals shipped and clean-environment install proven end-to-end: root MIT LICENSE; single canonical version (`plugin.json` 1.0.0) guarded by a stdlib-only `scripts/check_version_drift.py`; honest README (static-only badges, cited two-column coverage matrix + retrieval dates, a "What this is NOT" scope disclosure) with plugin/marketplace as the primary install path; CONTRIBUTING carrying the maintenance/versioning story, the example-secret placeholder convention, and a manual GitHub-topics command list; stale `DEPLOYMENT.md`/`TESTING.md` retired; example secrets normalized to self-labeling placeholders; `docs/SKILL-STRUCTURE.md` citations re-synced to the live SKILL.md editions; and a captured Checkpoint-1 transcript proving `claude plugin validate` + local-source install + discovery of BOTH skills (marketplace.json source override reverted clean) — Validated in Phase 5: Packaging Validation & Credibility Polish (PKG-04, PKG-05, QUAL-01, QUAL-02, QUAL-03, ADPT-01, ADPT-02, ADPT-03, ADPT-04)
- ✓ `kubernetes-top10.md`'s 2022→2025 crosswalk appendix filled in with the confirmed 2025 K01–K10 list (fetched from OWASP's live GitHub source, cross-checked against the site mirror) and a topic-based crosswalk — every 2025 K-code appears only inside the labeled, explicitly repo-inferred appendix; 2022 numbering stays the sole anchor citation throughout the rest of the file (2025 is a footnote upgrade, not a promotion — no formal 2025 release exists upstream as of 2026-09-20). The pre-existing `k8s-rbac.yaml` mislabeling (wildcard-RBAC tagged K02 instead of K03; plaintext-secrets tagged K03 instead of K08) is fixed to agree with `quick_scan.py`'s already-correct 2022 tagging — Validated in Phase 6: Kubernetes 2025 Crosswalk & Label Correction (K8S-01, K8S-02)
- ✓ LLM Top 10 reference refreshed 2025 → 2026: all ten entries rewritten from pinned official per-item sources (GenAI-LLM-Top10@9253e38, retrieved 2026-10-04), LLM08:2026 rename, hybrid-scoring banner, OWASP-stated 2025→2026 crosswalk appendix, and every value-citing file (`quick_scan.py`, `owasp-urls.json`, `agentic.md`, examples) re-coded by topic — v1.1 Phase 7 (LLM-01..04)
- ✓ ASVS 5.0.0 V1–V17 remap completed: `asvs.md` pinned to OWASP/ASVS 2b30071 and cites official requirements as versioned `v5.0.0-X.Y.Z` IDs at their CSV levels (V10/V17 compact); SKILL.md, SKILL-STRUCTURE mirror, README and URL map re-synced — v1.1 Phase 8 (ASVS-01..03)
- ✓ MASWE v1.0.0 added as a companion section in `masvs.md` (MASVS stays 2.1.0; MASWE-0001/0026 cross-linked; levels repointed to MAS Testing Profiles) — v1.1 Phase 9 (MASVS-01, MASVS-02)
- ✓ Cross-cutting edition consistency: upstream web edits ported, MASVS review tiers renamed Baseline/Hardened/High-assurance, and `scripts/check_edition_consistency.py` (36 checks) guards SKILL.md ↔ SKILL-STRUCTURE ↔ README ↔ references against edition drift; version bumped to 1.1.0 — v1.1 Phase 10 (SWEEP-01, SWEEP-02)
- ✓ Pre-baseline debt paid down: ASVS V10/V17 enumerated as versioned `v5.0.0-X.Y.Z` bullets at CSV levels from pinned 2b30071; SKILL.md ASVS guidance scoped to chapter reading; all nine deferred v1.1 wording nits fixed or closed with a reason; `tests/` ships publicly with `python3 -B -m unittest discover` documented; baseline SHA 5c7f05e recorded (untagged) — v1.2 Phase 11 (DEBT-01..04)

- ✓ Baseline evaluation of the pinned pre-core audit skill: 45/45 accepted Opus 5.5 runs, frozen protocol and adjudication, immutable pre-adjudication snapshot, and reproducible precision / recall / false-positive reporting — v1.2 Phase 14 (BASE-01..03); independent AI review and the fulfilment secure-twin ground-truth limitation are explicitly disclosed.

### Active

<!-- v1.2 Measured Audit Core — see REQUIREMENTS.md for REQ-IDs. -->

- [ ] Fix `quick_scan.py` defects from Phase 7 review (WR-04..06: `llm-exec-on-output` word boundary, literal invisible chars in `INVISIBLE_RE`, `strip_invisible` corrupting text)
- [ ] Resolve CC BY-SA notice for OWASP-derived content in the MIT repo (Phase 7 WR-03)
- [ ] Structured, schema-validated findings and coverage ledger with a pre-report refutation step
- [ ] Re-measurement showing the effect of the audit core against the baseline

_v1.0 shipped 2026-07-29 via PR #4 (verification 16/16, security 12/12, Nyquist green). v1.1 shipped 2026-11-09 via PRs #5, #6, #7 (13/13 requirements; all phase verifications passed at execution time). A one-off post-merge Checkpoint-2 (true github-source install) remains as a confidence check, not a gate._

### Out of Scope

- Building a runtime/executable security scanner beyond the existing `quick_scan.py` lead-finder — the repo remains reference/guidance-driven, not a live SAST engine; no autonomous "auto-fix"/remediation
- Importing or modernizing the 15 globally-installed cyber-domain skills (recon, malware, red-team, etc.) — they live outside this repo and are not in scope for this milestone
- Adopting draft/release-candidate OWASP editions as if final (e.g. Kubernetes Top 10 2025 draft) — cite the current stable edition, footnote drafts only
- CI/CD, version-control, or live-system integrations — reviews stay stateless and prompt/filesystem-scoped
- Re-implementing audit orchestration (separate engine skill, multi-agent hunting, incremental audit, audit history) — existing auditors (Claude Security, Cloudflare security-audit-skill) already cover orchestration; this repo's differentiator is the OWASP mapping/schema/coverage layer they can consume (v1.2 identity decision)
- Executing target code (sandbox, DAST, test harness) or wrapping external scanners (Semgrep, Trivy, Gitleaks) — runtime execution of untrusted code is a separate security responsibility; revisit only if v1.2 measurements justify it
- Rewriting example code into new languages beyond those already represented (Python, JavaScript, YAML, HTML) unless required by an updated standard

## Context

- **Existing codebase is mature and mapped** — see `.planning/codebase/` (ARCHITECTURE, STACK, STRUCTURE, CONVENTIONS, INTEGRATIONS, TESTING, CONCERNS). This is a refactor/refresh milestone on a working system, not a greenfield build.
- **Version landscape (as of v1.1, 2026-11-09):** Top 10 2025, ASVS 5.0.0 (V1–V17 numbering), MASVS 2.1.0 + MASWE v1.0.0 companion, API Security 2023, LLM Top 10 2026, Agentic Apps 2026, Kubernetes 2022 anchor with 2025 footnoted (no formal 2025 release upstream). The OWASP Secure Coding Practices Quick Reference Guide is archived (folded into the OWASP Developer Guide).
- **Guard tooling:** `scripts/check_version_drift.py` (plugin version) and `scripts/check_edition_consistency.py` (OWASP edition story across prose files) — both stdlib-only.
- **Agent Skills readiness:** the existing `references/`/`scripts/`/`assets/` layout already matched the spec's progressive-disclosure convention, so the reformat was mostly `SKILL.md` frontmatter + content-format compliance and retiring legacy root files — not a directory teardown.
- **No build system / package manager** — pure documentation + small stdlib Python tooling; delivery is now the Claude Code plugin/marketplace (with `install.sh` kept as a documented alternative).
- **Public ambition** — the repo is intended to be attractive, widely useful, and adoption-worthy (GitHub stars as a signal), which sets a public-facing quality bar for accuracy, docs, and packaging.

## Constraints

- **Accuracy**: Every OWASP version number, category, and control ID must be verified against official OWASP sources — Why: a public security reference loses all credibility if editions or IDs are wrong.
- **Format**: Must conform to Anthropic's official Agent Skills spec (`SKILL.md` + frontmatter + progressive disclosure) — Why: enables clean Claude Code install and marketplace distribution.
- **Tech stack**: Markdown-first, optional Python for tooling; no heavy runtime dependencies — Why: keeps the skill lightweight, portable, and easy to install.
- **Distribution**: Must be installable via Claude Code plugin/marketplace mechanisms — Why: this is the definition of "done" for reach and adoption.
- **Compatibility**: Preserve the value of existing content (examples, checklists, scanner) through the restructure — Why: this is a refresh, not a teardown.

## Current State

**Shipped v1.0 — OWASP Security Skills Modernization** (2026-07-29, PR #4 merged to `main`). Both skills (`owasp-security-audit`, `secure-coding-practices`) are spec-compliant Anthropic Agent Skills packaged as a Claude Code plugin with validated `.claude-plugin/` manifests, refreshed to the latest OWASP editions (Top 10 2025, ASVS 5.0.0 disclosing 4.0.3 numbering, MASVS 2.1.0, API 2023, LLM 2025, Agentic 2026, Kubernetes 2022), MIT-licensed, with an honest README coverage matrix and a stdlib version-drift guard. Quality gates all green: verification 16/16, security 12/12 (`threats_open: 0`), Nyquist 7 automated + 2 manual-only. The public repo carries product only — GSD `.planning/` and `.claude/` are excluded and gitignored on the release.

**Shipped v1.1 — OWASP Edition Refresh** (2026-11-09, PRs #5, #6, #7 merged to public `main`; plugin version 1.1.0). LLM Top 10 2026, ASVS 5.0.0 V1–V17 remap, MASWE v1.0.0 companion, Kubernetes 2025 crosswalk (2022 still the anchor), `k8s-rbac.yaml` label fix, and an edition-consistency checker. 13/13 requirements complete. Closed as an override closeout: GSD flags phases 6–10 "verification stale" only because Phase 10's sweep and the 1.1.0 README rewrite edited files verified earlier; both repo checkers pass on the shipped tree.

**Next-milestone candidates:** v1.2 review-debt backlog (see Active), plus deferred v2 items — evals/ for skill activation + finding accuracy (EVAL-01), OpenSSF Best Practices badge (EVAL-02), awesome-list / community-marketplace submissions (EVAL-03), import/modernize the 15 global cyber-domain skills (EXP-01), adopt Kubernetes Top 10 2025 once final/stable (EXP-02). Resolved 2026-11-14: public `origin/main` had tracked ~102 `.planning/` + `.claude/CLAUDE.md` files via merge `f5b7387`; removed from the tip by PR #8 (merge `d688e08`), history kept (no secrets found). Never pull origin/main into local main — it would delete local `.planning/`. Run `/gsd-new-milestone` to scope v1.2.

## Key Decisions

| Decision | Rationale | Outcome |
|----------|-----------|---------|
| Conform to the official Anthropic Agent Skills spec | Standard format installs cleanly in Claude Code and is marketplace-distributable | ✓ Done — Phase 4 (both `SKILL.md` pass lint 24/24; legacy routing/manifest files retired from the loaded path; examples remapped to 2025/2026 IDs) |
| Verify all OWASP versions against official sources (no training-data recall) | Public credibility depends on edition/ID accuracy | ✓ Done — v1.0 (Top 10 + all remaining standards verified against official URLs with retrieval dates; final QUAL-01 consistency sweep incl. `docs/SKILL-STRUCTURE.md` re-sync closed in Phase 5) |
| Scope = the 2 in-repo OWASP skills only (15 domain skills are global, out of scope) | Corrected after verifying actual repo contents; keeps milestone focused and shippable | ✓ Validated — v1.0 (both in-repo skills shipped; the 15 global domain skills stayed out of scope) |
| Re-derive `secure-coding-practices` against the living OWASP Developer Guide | The SCP Quick Reference Guide is officially archived by OWASP | ✓ Done — Phase 3 (D-01 light re-anchor: 14-row living-source crosswalk added, 100+-item checklist body frozen) |
| Cite stable OWASP editions only; footnote drafts (e.g. K8s 2025) | Avoids presenting draft standards as final | ✓ Done — Phase 3 (K8s 2022 primary; 2025 footnoted in-progress; no formal 2025 release found, halt-and-flag did not fire) |
| ASVS 5.0.0 reference: disclose 4.0.3 body numbering, don't re-anchor to the 5.0.0 V-series | Gap-closure locked decision — a source-free reframe removes the edition contradiction (5.0.0 banner over 4.0.3 chapters/`V2.1.5`) without inventing unverified 5.0.0 control IDs; full re-anchor deferred | ✓ Done — Phase 3 (03-04 gap plan); superseded by v1.1 Phase 8 full remap |
| Target Claude Code plugin/marketplace distribution | Maximizes reach, adoption, and shareability | ✓ Done — v1.0 (`plugin.json` + `marketplace.json` validate; install + both-skills discovery proven; shipped via PR #4) |
| Refresh rather than rebuild | Existing content, examples, and scanner are valuable and mapped | ✓ Validated — v1.0 (existing content, examples, and scanner preserved through the restructure) |
| Public release excludes GSD `.planning/` and `.claude/` internals | Keeps the public security-education repo professional and product-only | ✓ Done — v1.0 (clean single-commit release branch; both paths gitignored on the release) |
| Kubernetes 2025: footnote upgrade only, never promoted to primary | OWASP's project page still reads "feedback welcome" with no release-tag mechanism; repo's own "cite stable, footnote drafts" constraint holds | ✓ Done — Phase 6 (crosswalk appendix filled in with live-fetched 2025 data; 2022 stays the sole anchor citation; both ambiguous rows resolved with explicit best-inference caveats per repo-inferred labeling) |
| Remap renumbered editions by topic, never by numeric substitution | None of the LLM 2026, K8s 2025, or ASVS 5.0.0 transitions is 1:1 | ✓ Good — v1.1 Phases 6–8 (all code moves traced to topic; crosswalks labeled OWASP-stated vs repo-inferred) |
| Confidence labels must resolve to a per-item fetched source | v1.0 review WR-01: "verified" pointing at an index is misleading | ✓ Good — v1.1 Phase 7 re-fetched every 2026 per-item file at a pinned SHA; zero index fallbacks |
| ASVS inline IDs use versioned `v5.0.0-X.Y.Z` form pinned to OWASP/ASVS 2b30071 | Prevents ambiguity with 4.0.3 IDs and fabrication of unverified controls | ✓ Good — v1.1 Phase 8 |
| MASWE as a companion section, MASVS stays 2.1.0 | MASWE is a weakness enumeration under MASVS, not a replacement edition | ✓ Good — v1.1 Phase 9 |
| Add a stdlib edition-consistency checker | No automated drift detection existed; the final sweep was the only backstop | ✓ Good — v1.1 Phase 10 (`check_edition_consistency.py`, 36 checks green at ship) |
| Close v1.1 as override closeout despite "stale" verification flags | Staleness came from later in-milestone edits (Phase 10 sweep, 1.1.0 README rewrite), not regressions; repo checkers pass | — Accepted 2026-11-14 |
| Repo identity = OWASP knowledge/mapping layer that any auditor can consume, not a standalone audit platform | Multi-agent audit orchestration already exists elsewhere; the defensible asset is current, sourced, ID-verified OWASP content plus a verifiable output contract | — Pending (decided 2026-11-14 for v1.2) |
| Measure before building: baseline eval precedes the audit core; each change judged against it | An "auditor" claim without precision/false-positive numbers is no better than a prompt collection | — Pending |
| Eval runs are semi-automatic (manual or headless `claude -p`), scored by a stdlib script against in-repo answer keys | Keeps the repo dependency-free and API-key-free; fixtures stay licensable | — Pending |

| Freeze the baseline before skill integration; retain both initial and adjudicated scores | Prevent retrospective protocol changes and preserve traceability | ✓ Phase 14 complete; 45 accepted runs, zero invalid |
| Independent AI adjudication replaces the two-human gate by explicit user approval | Distinct proposer and reviewer identities remain visible; no human-review claim | ✓ Phase 14; final key freeze approved, known fulfilment lockout race disclosed |

## Evolution

This document evolves at phase transitions and milestone boundaries.

**After each phase transition:**
1. Requirements invalidated? → Move to Out of Scope with reason
2. Requirements validated? → Move to Validated with phase reference
3. New requirements emerged? → Add to Active
4. Decisions to log? → Add to Key Decisions
5. "What This Is" still accurate? → Update if drifted

**After each milestone** (via `/gsd-complete-milestone`):
1. Full review of all sections
2. Core Value check — still the right priority?
3. Audit Out of Scope — reasons still valid?
4. Update Context / Current State with shipped reality

---
*Last updated: 2026-12-02 after Phase 14*
