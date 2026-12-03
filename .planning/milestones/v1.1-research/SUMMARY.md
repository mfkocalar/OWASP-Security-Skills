# Project Research Summary

**Project:** OWASP Security Skills — v1.1 OWASP Edition Refresh
**Domain:** OWASP standards taxonomy refresh (reference-content accuracy, not new product features)
**Researched:** 2026-09-18
**Confidence:** HIGH

## Executive Summary

This milestone re-verifies four OWASP standards the `owasp-security-audit` skill cites, and updates each to what's now live on the official OWASP sources — roughly two months after the v1.0 refresh's own verification pass (2026-07-21/22). All four target updates (LLM Top 10 → 2026, Kubernetes Top Ten → 2025, ASVS 4.0.3→5.0.0 V-series chapter remap, MASWE v1.0.0 addition) are confirmed real and are pure content/citation edits — no new dependency, script, or runtime is needed anywhere in this milestone.

The recommended approach is a topic-based remap for each standard (never a numeric find-and-replace), because none of the four transitions is a clean 1:1 renumbering: LLM 2026 re-ranks and renames one category, Kubernetes 2025 adds two net-new categories while merging/dropping others, and ASVS 5.0.0 goes from 14 chapters to 17 with splits, merges, and one full removal. Each reference-file edit has to be paired, in the same phase/commit, with every other file that cites the same IDs by value — `quick_scan.py`, `owasp-urls.json`, `agentic.md`'s crosswalk table, `SKILL.md`'s frontmatter/reference-index, and `docs/SKILL-STRUCTURE.md`'s verbatim mirror all bake in specific category codes that go stale silently, since no CI or lint catches this drift today.

The main risk isn't technical — it's citing something as final that isn't. Kubernetes Top Ten has no version-tag/release mechanism at all (zero GitHub releases exist for that project), and its 2025 edition's own banner still reads "feedback welcome," unchanged in the two months since v1.0's research. This is the same "RC-vs-Final" trap v1.0's Top 10 research already named and now recurs here — the mitigation is to treat data-completeness and formal-finality as two separate questions, and surface the Kubernetes promotion decision explicitly rather than have a phase quietly decide it.

## Key Findings

### Recommended Stack

No stack changes. All four updates are Markdown content edits; the repo's stdlib-only Python tooling (`quick_scan.py`, `lint_skill_md.py`, `check_version_drift.py`) needs its *values* updated in step with the Kubernetes and LLM reference files, but no new tool, dependency, or script is required. `check_version_drift.py` already explicitly ignores OWASP edition strings by design, so it won't catch any of this drift — the sync has to be manual and deliberate per phase.

**Core technologies:** none added — Markdown + existing stdlib Python only.

### Expected Features

Full detail in FEATURES.md — summarized:

**Must have (this milestone's four named targets, all P1):**
- `references/llm.md` refreshed from LLM01:2025–LLM10:2025 to LLM01:2026–LLM10:2026 (confirmed full re-rank + one rename: LLM08 "Hidden Context Exposure," renamed from "System Prompt Leakage"; Prompt Injection and Sensitive Information Disclosure stay #1/#2; all ten 2025 categories survive, none dropped)
- `references/asvs.md` re-anchored from 4.0.3 chapter numbers to the 5.0.0 V-series (14→17 chapters; V1 Architecture removed and redistributed; Authentication→V6, Session Management→V7, Access Control→Authorization→V8, Cryptography→V11, Configuration→V13, old V5 split into new V1/V2)
- `references/kubernetes-top10.md`'s 2022→2025 appendix filled in with the confirmed 2025 K01–K10 list (two net-new categories: K06 Overly Exposed Kubernetes Components, K08 Cluster To Cloud Lateral Movement), replacing the current `[?]`-riddled placeholder
- `references/masvs.md` gets a proper MASWE v1.0.0 section — 78 stably-IDed weaknesses across all 8 MASVS domains, positioned by OWASP as the MASVS➡MASWE➡MASTG bridge; substantial enough to warrant a real section, not a one-liner

**Should have (differentiators, P2):**
- Citing the LLM 2026 edition's hybrid scoring methodology (75% practitioner vote / 25% real-incident-data weighting) in `llm.md`'s edition-verification banner
- 1-2 illustrative `MASWE-00NN` IDs cross-linked to existing MASVS groups in `masvs.md`

**Defer / flag as a decision point, don't auto-do (P3):**
- Promoting Kubernetes 2025 from footnote to primary citation — data is complete, but OWASP's own "feedback welcome" language is unchanged and there's no release-tag mechanism to signal finality; this milestone's own constraint (don't cite drafts as final) means this needs an explicit human call, not a silent phase decision
- Requirement-ID-level (not just chapter-level) ASVS 4.0.3↔5.0.0 spot-checks — only needed if a phase wants to cite a specific requirement ID inline the way the current file cites `V2.1.5`

### Architecture Approach

Each OWASP standard lives as one `references/*.md` file with a "Source:"/"Edition verification:" citation block near the top. Two independent sync chains have to be swept per update, not just one: **value-citing files** (IDs baked into JSON/Python/YAML/txt — `owasp-urls.json`, `quick_scan.py`, `k8s-rbac.yaml`, `agentic.md`'s AG##→LLM0x crosswalk, `prompt-injection.txt`) and **prose-restating files** (`SKILL.md` frontmatter → `docs/SKILL-STRUCTURE.md`'s verbatim mirror → `SKILL.md`'s reference-index → `README.md`'s coverage matrix).

**Major components (by blast radius):**
1. **LLM refresh** — widest radius: 8 downstream files cite specific LLM0x codes (`owasp-urls.json` 10 keys, `quick_scan.py` 2 tags, `agentic.md`'s 8-row crosswalk, `vulnerable-patterns.md`, `prompt-injection.txt` 4 headers)
2. **Kubernetes refresh** — 6+ downstream files, plus a **pre-existing, unrelated bug** found independent of this milestone: `k8s-rbac.yaml` already mislabels wildcard-RBAC as K02 (should be K03) and plaintext-secrets as K03 (should be K08) against the *current* 2022 numbering — `quick_scan.py` has these correct, so the example and the scanner already disagree today, before any 2025 remap
3. **ASVS remap** — 4 files outside `asvs.md` itself (`SKILL.md` frontmatter + reference-index, `docs/SKILL-STRUCTURE.md`, `README.md`), all of which currently describe the *gap* ("not yet remapped") and need rewriting to describe closure
4. **MASWE addition** — purely additive, 2 files (`SKILL.md` reference-index, `README.md` coverage matrix already follow a "cross-mention companion standard" convention for the LLM/Agentic pair)

### Critical Pitfalls

Full detail in PITFALLS.md — top ones:

1. **RC-vs-Final trap recurs for both Kubernetes 2025 and (less clearly) MASWE** — v1.0's own Top 10 research named this exact trap. Kubernetes 2025 has no release-tag mechanism at all and its "feedback welcome" banner is unchanged after 2 months. *Avoid by:* treating data-completeness and formal-finality as separate questions; flag the Kubernetes promotion decision explicitly rather than resolving it inside a content-writing phase.
2. **The ASVS remap already caused one blocker in v1.0** — Phase 3's review (CR-01) found a "5.0.0 banner over unlabeled 4.0.3 body" self-contradiction, and the team deliberately deferred a full remap rather than risk fabricating unverified 5.0.0 requirement IDs. *Avoid by:* citing the now-confirmed chapter-level mapping as fact, but explicitly disclaiming requirement-ID-level precision as unverified — the same disclaimer pattern the current file already uses for `V2.1.5`.
3. **Numeric renumbering vs. topic-based remapping is the same landmine here as it was for the 2021→2025 Top 10 refresh.** None of these four transitions is 1:1 (Kubernetes has 2 net-new + 1 merge + 1 drop-by-name; ASVS splits/merges/removes chapters). *Avoid by:* transcribing from the confirmed mapping tables in FEATURES.md, never a mechanical index shift.
4. **The consistency-sweep surface is bigger than the four target files, and nothing catches drift automatically.** `SKILL.md`'s frontmatter, its `docs/SKILL-STRUCTURE.md` "verbatim" mirror, and `check_version_drift.py` (which explicitly ignores OWASP edition strings) all currently hardcode the *old* editions. *Avoid by:* a dedicated final cross-cutting sweep phase, mirroring v1.0 Phase 5's QUAL-01.
5. **Confidence-label overstatement risk** — v1.0's review (WR-01) already found some entries marked "verified" that only resolved to index pages, not per-item pages. *Avoid by:* re-fetching each per-item page for LLM 2026 content rather than reusing the existing entry shape with new numbers.

## Implications for Roadmap

Based on research, suggested phase structure:

### Phase 1: Kubernetes Top Ten 2025 — Status Decision + Content Refresh
**Rationale:** Highest ambiguity (Final-vs-RC question) and a pre-existing bug independent of this milestone — surface the decision early rather than let it block later phases.
**Delivers:** Confirmed K01–K10 2025 list transcribed into `kubernetes-top10.md`'s appendix (replacing `[?]` placeholders), an explicit, human-confirmed decision on whether to promote 2025 to primary citation, and a fix for the pre-existing `k8s-rbac.yaml` mislabeling (independent of the edition question).
**Addresses:** Kubernetes 2025 feature (FEATURES.md §2)
**Avoids:** RC-vs-Final trap (Pitfall 1)

### Phase 2: LLM Top 10 2026 Refresh
**Rationale:** Cleanest, most-confirmed update (full list HIGH/MEDIUM confidence, no ambiguity on finality) — good second phase once the harder Kubernetes decision is out of the way.
**Delivers:** `llm.md` refreshed to LLM01:2026–LLM10:2026 with per-item content re-fetched per the existing 2025 pattern; `quick_scan.py`, `owasp-urls.json`, `agentic.md`'s crosswalk, `vulnerable-patterns.md`, and `prompt-injection.txt` swept in the same phase/commit.
**Uses:** Confirmed 2026 ID/name/order table (FEATURES.md §1)
**Implements:** Value-citing + prose-restating sync-chain sweep (ARCHITECTURE.md)

### Phase 3: ASVS 5.0.0 V-Series Remap
**Rationale:** Needs the most care (requirement-ID fabrication risk already flagged once in v1.0) — sequenced after the two more mechanical refreshes.
**Delivers:** `asvs.md` chapter headers re-anchored to the 5.0.0 V-series using the confirmed chapter-level mapping; `SKILL.md`, `docs/SKILL-STRUCTURE.md`, and `README.md` updated to describe closure instead of the gap.
**Addresses:** ASVS remap feature (FEATURES.md §3)
**Avoids:** Fabricated-requirement-ID risk (Pitfall 2)

### Phase 4: MASVS/MASWE Addition
**Rationale:** Most standalone, lowest-risk, no hard dependency on the other three — can run any time, including in parallel with earlier phases if desired.
**Delivers:** A proper "Related: MASWE" section in `masvs.md` naming the MASVS➡MASWE➡MASTG pipeline, the v1.0.0 date, 78-weakness/8-domain structure, and 1-2 illustrative `MASWE-00NN` IDs mapped to existing MASVS groups.
**Delivers:** MASWE feature (FEATURES.md §4)

### Phase 5: Cross-Cutting Consistency Sweep
**Rationale:** Mirrors v1.0 Phase 5's QUAL-01 — nothing in this repo automatically catches stale cross-references, so a dedicated final pass is the only backstop.
**Delivers:** Repo-wide grep sweep confirming zero stale references to old LLM0x/K0x/4.0.3-chapter IDs remain outside intentionally-archived history; `SKILL.md` frontmatter description and `docs/SKILL-STRUCTURE.md`'s mirror re-synced; README coverage matrix updated.

### Phase Ordering Rationale

- Kubernetes first because it has the only open *decision* (not just data-gathering) blocking correct content — resolving it early prevents rework if the answer affects how confidently other files can be worded.
- LLM second because it's the most mechanically confirmed, lowest-ambiguity update — good to bank a clean win before the harder ASVS phase.
- ASVS third because it repeats a risk (fabricated IDs) the project has hit before and deliberately deferred — it benefits from being done carefully, in isolation, after the team has re-established the "check official source, don't infer" discipline on the two earlier phases.
- MASWE can float — it's fully independent and lowest-risk, so it could also run in parallel with any other phase if the roadmapper prefers a different order.
- The consistency sweep must be last, once all edits exist to sweep.

### Research Flags

Phases likely needing deeper research during planning:
- **Kubernetes phase:** the 2022→2025 crosswalk is inferred (no official OWASP crosswalk document exists), with two explicitly-flagged ambiguous rows (K02 Supply Chain fold-in target, K06/K08 net-new boundary) that should be spot-checked against the 2025 per-item page bodies during execution.
- **LLM phase:** per-item CWE/incident-data detail requires fetching each `genai.owasp.org/llmrisk/llm0X2026-...` page individually — not done in this research pass, flagged as in-phase work.
- **ASVS phase:** requirement-ID-level (not just chapter-level) precision was not independently re-verified against the raw `mapping_v5.0.0_to_v4.0.3.yml`; only chapter-level mapping is confirmed.

Phases with standard patterns (skip research-phase):
- **MASWE phase:** structure and pipeline role are HIGH-confidence primary-source facts; straightforward table addition mirroring the existing MASVS-group table shape.

## Confidence Assessment

| Area | Confidence | Notes |
|------|------------|-------|
| Stack | HIGH | Direct repo inspection; zero new dependencies needed; every hardcoded assumption found by file:line |
| Features | MEDIUM-HIGH | LLM 2026 full list is MEDIUM (corroborated across 5+ secondary sources, not a direct primary-page quote); Kubernetes 2025 list and Final/RC status are HIGH (directly fetched, verbatim-matching across 3 sources); ASVS chapter list is HIGH (literal GitHub directory listing); MASWE structure is HIGH, release specifics MEDIUM-HIGH |
| Architecture | HIGH | Every cross-reference found via direct file read + repo-wide grep, not inference |
| Pitfalls | HIGH | Every pitfall traces to a specific file in this repo's own v1.0 phase history, or a concrete risk verified against current target files |

**Overall confidence:** HIGH

### Gaps to Address

- **Kubernetes 2025 promotion decision** (footnote vs. primary citation) is explicitly unresolved by research on purpose — it's a judgment call for the roadmap/human, not something to auto-decide during planning.
- **LLM 2026 per-item CWE/detection detail** needs a per-item page fetch pass during the LLM phase itself — the ranked list/names are solid, but deep narrative content wasn't pulled in this research pass.
- **ASVS requirement-ID-level precision** (beyond chapter-level) needs spot-checking against the raw mapping YAML if the ASVS phase decides to cite any specific requirement ID inline.
- **2022→2025 Kubernetes crosswalk** has two ambiguous rows that should be spot-checked against 2025 per-item pages during phase execution, since no official OWASP crosswalk document exists for this repo to cite directly.

## Sources

### Primary (HIGH confidence)
- <https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/>, <https://genai.owasp.org/initiatives/top-10-for-llm-and-genai/> — LLM 2026 edition existence + publish date
- <https://kubernetes-top10.owasp.org/>, <https://github.com/OWASP/www-project-kubernetes-top-ten> — Kubernetes 2025 K01–K10 list + "feedback welcome" status text + zero-releases confirmation
- <https://github.com/OWASP/ASVS> at tag `v5.0.0` (path `5.0/en/`), `0x05-For-Users-Of-4.0.md`, `mapping_v5.0.0_to_v4.0.3.yml` — ASVS 5.0.0 chapter list + 4.0.3→5.0.0 mapping basis
- <https://mas.owasp.org/MASWE/>, <https://github.com/OWASP/maswe> — MASWE structure, MASVS➡MASWE➡MASTG pipeline framing

### Secondary (MEDIUM confidence)
- Superblocks, Cycode, HackerDNA, Aembit, Security Boulevard — LLM 2026 full ranked list cross-corroboration
- <https://softwaremill.com/whats-new-in-asvs-5-0/>, sentrixhub.com — ASVS 5.0 chapter/requirement count corroboration
- <https://www.nowsecure.com/blog/2026/08/18/owasp-maswe-hits-v1-0-nowsecure-platform-already-maps-to-it/> — MASWE v1.0.0 release date, 78-weakness count, stable-ID guarantee

### Tertiary (LOW confidence)
- Inferred 2022→2025 Kubernetes crosswalk (no official OWASP document exists) — flagged for phase-time spot-check, not treated as sourced fact

---
*Research completed: 2026-09-18*
*Ready for roadmap: yes*
