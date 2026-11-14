# Milestones

## v1.1 OWASP Edition Refresh (Shipped: 2026-11-09)

**Phases completed:** 5 phases, 12 plans, 16 tasks
**Delivered:** LLM Top 10 2026, ASVS 5.0.0 V1–V17 remap, MASWE v1.0.0 companion, Kubernetes 2025 crosswalk (2022 anchor kept), and an edition-consistency checker; plugin version 1.1.0. Shipped via PRs #5, #6, #7 (merged 2026-10-04 to 2026-11-09); archived 2026-11-14.
**Requirements:** 13/13 complete
**Git range:** `4857409` (start milestone, 2026-09-18) → `55b4edb` (README rewrite, 2026-11-09); 59 commits, 18 product files changed (+2205/−478)
**Closeout type:** override_closeout
**Known verification overrides:** 5 phases (6–10) flagged "verification stale" by GSD — each VERIFICATION.md reports `passed`, but files it covered were edited later in the milestone (Phase 10's sweep touched files verified in 6–9; the 1.1.0 README rewrite touched Phase 10's). At close: `check_edition_consistency.py` 36/36 and `check_version_drift.py` both pass. No open artifacts in the pre-close audit.

**Key accomplishments:**
- Rewrote `kubernetes-top10.md`'s Appendix from a 5-of-10-row prose bullet list with two open `[?]` markers into a complete, provenance-labeled crosswalk (10-row main table + "New in 2025" mini-table + 8-row descriptions table), and resolved all three remaining non-appendix `[?]` markers with sourced facts — leaving zero placeholder markers anywhere in the file.
- Corrected four stale Kubernetes Top Ten comment labels in `k8s-rbac.yaml` (wildcard RBAC: K02 -> K03; plaintext Secret: K03 -> K08) so the example agrees with `quick_scan.py`'s already-correct 2022 numbering, and proved via six cross-file grep gates that no neighboring file drifted.
- `llm.md` now cites the OWASP LLM Top 10 2026 edition with a sourced banner, ten `LLM0X:2026` headers in 2026 rank order, and LLM01:2026-LLM05:2026 paraphrased from the pinned official per-item files.
- The scanner, URL map, SKILL.md example, legacy AG table, example index row, and prompt-injection example labels now cite topic-correct `LLM0X:2026` codes, and every cited code resolves in `owasp-urls.json`.
- All ten `llm.md` entries now carry 2026 content from pinned official sources, LLM08:2026 reads as the broadened Hidden Context Exposure item, a ten-row evidence-labeled 2025-to-2026 crosswalk closes the file, and all seventeen Phase 7 gates pass across the seven sweep-set files.
- asvs.md now follows the real ASVS 5.0.0 V1-V17 structure: pinned to OWASP/ASVS 2b30071, with V1, V2, V6, V7 and V8 citing all 122 of their official requirements as versioned `v5.0.0-X.Y.Z` IDs at their CSV levels
- asvs.md now cites all 297 official requirements of fifteen ASVS 5.0.0 chapters (V1-V9 and V11-V16) as versioned `v5.0.0-X.Y.Z` bullets at their CSV levels, with cookies in V3, crypto in V11, logging and error hygiene in V16 at L2, and everything 08-01 built left byte-identical
- SKILL.md description and index, the byte-identical SKILL-STRUCTURE mirror, README's ASVS row and owasp-urls.json provenance all re-synced to the rebuilt ASVS 5.0.0 V1-V17 reference, with zero previous-edition hits in the three prose files.
- MASWE v1.0.0 added as a native-looking `## Related: MASWE` section in masvs.md (pipeline, own banner, MASWE-0001/MASWE-0026 table) and carried through owasp-urls.json, the SKILL.md index and the README MASVS row, with MASVS still cited at 2.1.0 and the Structure intro repointed from MASVS-native levels to the MAS Testing Profiles.
- Standalone port of the three upstream web edits onto local main, the LLM Top 10 2026 label carried through SKILL.md, SKILL-STRUCTURE.md and the README matrix, and a stdlib edition-consistency checker that is red on the port commit and green at HEAD.
- MASVS review tiers renamed to Baseline/Hardened/High-assurance, the Kubernetes 2025 status stamped with one re-fetched date and a pointer that resolves, ASVS structural notes reworded to the pinned mapping, and five checker rules that keep each fix from returning.
- The audit skill description and its mirror now name MASVS 2.1.0 with MASWE v1.0.0, the README's Top 10 gap bullet uses 2025 labels guarded by a new checker rule, the checker is documented where the repo documents its scripts, and the phase gate suite is green with the evidence and ship recipe recorded below.

---

## v1.0 OWASP Security Skills Modernization (Shipped: 2026-07-29)

**Phases completed:** 5 phases, 20 plans, 42 tasks

**Key accomplishments:**

- Authored `.claude-plugin/plugin.json` (owasp-security-skills / 0.1.0) and `.claude-plugin/marketplace.json` (self-hosted github-source catalog), both verified against the live-fetched official Claude Code plugin schema and passing `claude plugin validate . --strict`.
- Authored docs/SKILL-STRUCTURE.md locking the SKILL.md + references/ + scripts/ + assets/examples/ layout, and verified/recorded PKG-03's structural compliance (no symlinks, both skills at plugin root, per-skill canonical examples).
- install.sh and README.md repointed to per-skill canonical paths, then root skill.json and duplicate examples/ deleted with a byte-identical safety check gating the removal — main stays installable at every commit.
- Rewrote `top10.md` and the Top 10 block of `owasp-urls.json` from the 2021 edition to the OWASP Top 10 2025 (Final) edition, resolving every category by topic against the official OWASP mapping — not by numeric substitution.
- Swept every remaining Top 10 category ID, name, edition label, and citation URL in the loaded skill path (SKILL.md mirror, vulnerable-patterns.md, quick_scan.py, README.md) to the 2025 (Final) taxonomy established by plan 02-01, closing the CONT-02 gate with a clean zero-stale-reference grep.
- Added five verified edition-verification notes (ASVS 5.0.0, MASVS 2.1.0, API Security Top 10 2023, LLM Top 10 2025, Agentic Apps Top 10 2026) across four owasp-security-audit reference files, upgrading Agentic 2026 provenance to Final-confirmed against the primary OWASP announcement
- Task 1 — Kubernetes footnote tightening
- Re-anchored the secure-coding-practices skill's provenance from the archived OWASP SCP Quick Reference Guide to a 14-row living-source crosswalk (Cheat Sheet Series / Proactive Controls 2024 / Developer Guide), without touching the existing 100+-item checklist.
- Reframed asvs.md's edition-verification note and reporting exemplar so the file no longer contradicts itself: it now honestly discloses ASVS 4.0.3 chapter/requirement numbering alongside verified ASVS 5.0.0 provenance, with the 5.0.0 V-series re-mapping named and explicitly deferred.
- Stdlib-only Python lint script (scripts/lint_skill_md.py) proving both SKILL.md files already satisfy FMT-01/FMT-02/FMT-05, giving 04-02/04-03 a re-runnable gate for their description edits
- Split the 555-line combined llm-agentic.md into single-standard references/llm.md (LLM Top 10 2025) and references/agentic.md (Agentic Apps Top 10 2026 + AG## mapping table), repointed the audit SKILL.md's two reference sites, and fixed the description's ASVS 5.0 overclaim to match asvs.md's 4.0.3-numbering disclosure
- Reworded the secure-coding-practices skill's description and its two human-facing docs so the archived OWASP Secure Coding Practices Quick Reference Guide is framed only as historical origin, with the 14-domain checklist attributed to OWASP's living sources (Developer Guide, Cheat Sheet Series, Proactive Controls).
- All nine paired vulnerable/secure example files carry topic-correct OWASP 2025 category IDs and point at surviving reference files instead of the soon-to-be-deleted legacy comprehensive guide.
- Deleted the three FMT-04 legacy files (owasp-css.instructions.md, the 900-line comprehensive guide, and its in-skill duplicate) and minimally patched install.sh's sentinel/required_files in the same commit so main stays installable.
- Bumped plugin.json to the single-canonical-source version 1.0.0, added the missing MIT LICENSE, extended discoverability metadata on both manifests, and shipped a stdlib-only `check_version_drift.py` that catches version-string drift while ignoring OWASP edition numbers.
- Self-labeling placeholder convention (D-10/QUAL-03) applied to every plausible-looking API-key and password literal across both skills' shipped example files, preserving the vulnerable/secure teaching intent.
- CONTRIBUTING.md gained a Maintenance & versioning section (plugin.json-canonical version rule, release checklist, OWASP-edition update story), a Release & discoverability subsection with the manual gh repo edit --add-topic command list, and the documented example-secret placeholder convention; DEPLOYMENT.md and TESTING.md were deleted after confirming all accurate content was salvaged.
- End-to-end `claude plugin validate` -> local-source marketplace add -> install -> discovery smoke test proved both skills load, with a byte-exact revert of the temporary marketplace.json source override enforced by an EXIT trap.
- Re-synced docs/SKILL-STRUCTURE.md's two "verbatim" SKILL.md quote blocks to the live 2025 Top 10 / 4.0.3-numbered-ASVS / 14-domain-SCP description text, closing the sole confirmed Phase-5 verification gap (QUAL-01).

---
