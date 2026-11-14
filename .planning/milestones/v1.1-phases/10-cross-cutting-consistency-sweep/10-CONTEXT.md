# Phase 10: Cross-Cutting Consistency Sweep - Context

**Gathered:** 2026-11-09
**Status:** Ready for planning

<domain>
## Phase Boundary

Make the repo tell one consistent OWASP edition story, and prove it. A reader comparing the `SKILL.md` frontmatter descriptions, the `docs/SKILL-STRUCTURE.md` verbatim mirror, the `README.md` coverage matrix and the reference files must find no contradiction and no stale ID (SWEEP-01, SWEEP-02, ROADMAP Phase 10 SC1–SC4).

The target edition set is LLM Top 10 2026, ASVS 5.0.0, Kubernetes Top 10 2022 (2025 footnoted, appendix only), MASVS 2.1.0 with MASWE v1.0.0 as companion, Top 10 2025, API Security 2023 and Agentic Applications 2026.

In scope:
1. Port the three upstream web edits back into local `main` after verifying each one.
2. Resolve the MASVS tier-label contradiction.
3. Fold in the consistency- and citation-type review leftovers listed in D-10.
4. Add a small reusable consistency checker.
5. Ship via the Phase 9 patch recipe.

Not in scope:
- Renumbering K-codes to 2025. The explicit human decision of 2026-09-18 stands: 2022 is the anchor.
- New content, scanner or snippet bug fixes, and the deferred review items.

</domain>

<decisions>
## Implementation Decisions

### Upstream web-edit port
Three edits were made directly on public `origin/main` after PR #5, and local `main` lacks them:
- `aed22b9`: SKILL.md description, "LLM Top 10 (2025)" → "(2026)".
- `5fb8919`: `kubernetes-top10.md` flannel/NetworkPolicy detection-signal wording.
- `d8f2e2b`: `asvs.md` "How to apply" step 2, "documented requirements … not always in the first section".

- **D-01:** Verify, then port. Check each edit against its OWASP source (or, for flannel, the CNI's own docs) before porting.
  - Port verbatim if the claim holds.
  - If it doesn't hold, port a corrected wording and record why.
  - Do not port blindly. The project accuracy constraint applies to the user's own edits too.
- **D-02:** Fix the stale LLM label at every occurrence, not just where the upstream edit touched. Known hits:
  - `skills/owasp-security-audit/SKILL.md:3`, the description.
  - `skills/owasp-security-audit/SKILL.md:396`, the `references/llm.md` index bullet "OWASP LLM Top 10 (2025)".
  - `docs/SKILL-STRUCTURE.md:41`, the mirror.
  - `README.md:45`, the coverage-matrix LLM row, which still says "2025 … retrieved 2026-07-22".
  - Retrieval dates in README rows must match the dates the reference banners actually carry.
- **D-03:** Ship Phase 10 the same way as Phase 9.
  - After verification passes, take `git diff <phase-10-base> main -- <product files>`.
  - Apply it as a patch on a fresh branch cut from `origin/main` (e.g. `release/v1.1-phase-10`), then open a PR.
  - Never push local `main`, and never use `read-tree main`, which would revert upstream edits.
  - PR #6 (Phase 9) should be merged first so the patch applies on top. If PR #6 is still open at ship time, branch from `origin/release/v1.1-phase-9` or ask.
  - Because D-01 brings the web edits into local `main`, the patch will contain no hunks for those lines once both sides agree. The planner must make sure the ported text is byte-identical to upstream wherever D-01 keeps it verbatim, so the patch applies cleanly. — **Reversibility:** costly — a PR to the public repo is outward-facing; re-shipping needs a follow-up PR.

### MASVS tier labels (Phase 9 review WR-01)
- **D-04:** Rename masvs.md's per-group tier subheadings, so they can't be mistaken for OWASP MAS profiles or ASVS levels:
  - `**L1**` → `**Baseline**`
  - `**L2**` → `**Hardened**`
  - `**L3**` → `**High-assurance**`
  - Tier content stays as it is.
  - Currently in masvs.md: L1/L2 in 7 groups, L3 in CRYPTO, NETWORK, CODE and PRIVACY.
- **D-05:** Change `## MASVS-RESILIENCE — Anti-Tamper (L3 / R)` to `## MASVS-RESILIENCE — Anti-Tamper (MAS-R)`.
  - Keep the `MASVS-RESILIENCE` group code and the em-dash title.
  - Any anchors or links that reference the old header must be updated. Grep for `l3--r` and similar slugs.
- **D-06:** Update the last sentence of the `## Structure` intro to name the three tiers, keeping the meaning: they are this skill's own review-depth checklist, not MASVS levels and not the MAS-L1/MAS-L2 profiles.
  - Keep the intro's profile names and the MAS Testing Profiles link exactly as Phase 9 verified them.
  - Lines must stay ≤ 80 columns.
- **D-07:** Run a recorded repo-wide grep so that no other file describes MASVS as having L1/L2/L3 levels. Covers README, SKILL.md (both skills), `docs/`, `assets/examples/` and `quick_scan.py` messages; fix any hit.
  - ASVS L1/L2/L3 are real ASVS 5.0.0 levels and must NOT be touched.
  - The README example prompt "What ASVS L2 requirements apply…" is correct.

### Leftover review findings folded in (consistency/citation items only)
- **D-08:** Phase 6 WR-01: `kubernetes-top10.md:18` "(see Sources)" points to a nonexistent `## Sources` section. Either point it at the real location of the sources (the appendix or banner) or add a minimal Sources heading. Prefer pointing at what exists.
- **D-09:** Phase 6 IN-02: reconcile the retrieval-date drift between the 2025-draft-status footnote and the 2022→2025 appendix in `kubernetes-top10.md`, so both carry one retrieval date. Re-fetch if needed.
- **D-10:** Phase 9 WR-03: add `"maswe": "https://mas.owasp.org/MASWE/"` to `_meta._indexes` in `skills/owasp-security-audit/references/owasp-urls.json`.
  - Optionally record the per-ID URL pattern `https://mas.owasp.org/MASWE/<MASVS-GROUP>/<ID>/` in `_meta`, marked `"confidence": "pattern"` per the file's own confidence policy.
  - JSON must stay valid, and no existing entry may change.
- **D-11:** Phase 9 IN-04: `skills/secure-coding-practices/references/owasp-urls.json`'s MASVS entry points to the legacy owasp.org project page. Repoint it to `https://mas.owasp.org/MASVS/`, matching the audit skill's map, and verify the URL resolves.
- **D-12:** Phase 8 WR-03: in `asvs.md`'s "Translating 4.0.3 IDs" section, the structural notes overstate how "new" V3, V9 and V10 are. Reword them to match OWASP's mapping file at the pinned commit `2b30071`. Do not invent IDs.

### Proof & drift guard
- **D-13:** SC1 and SC4 are proven by recorded greps whose exact commands and zero-hit output go into VERIFICATION.md as evidence. They must cover at least:
  - `LLM[0-9]{2}:2025` codes.
  - "LLM Top 10 (2025)" / "LLM Top 10 2025" prose.
  - Live ASVS 4.0.3 chapter references. Intentional translation guidance in `asvs.md` § "Translating 4.0.3 IDs" and the mapping-file citation in `owasp-urls.json` are allowed and must be explicitly allow-listed, not silently skipped.
  - 2025 K-codes outside `kubernetes-top10.md`'s labeled appendix.
  - MASVS + L1/L2/L3 per D-07.
  - Byte-identity of each `SKILL.md` description against `docs/SKILL-STRUCTURE.md`.
  - All searches exclude `.planning/` and `.git/`.
- **D-14:** Add a small, stdlib-only Python checker, `scripts/check_edition_consistency.py`, so drift can't silently return. QUAL-01 already happened once.
  - It checks (a) each `skills/*/SKILL.md` frontmatter description appears byte-identically in `docs/SKILL-STRUCTURE.md`, and (b) the stale-pattern denylist from D-13, with an explicit, commented allow-list.
  - It exits non-zero with readable output on failure, prints `RESULT: PASS` on success, and matches the CLI and output style of the existing `scripts/lint_skill_md.py` and `scripts/check_version_drift.py`.
  - Do NOT fold this into `check_version_drift.py`, which ignores OWASP edition strings by design.
  - Mention the new script wherever the repo documents its scripts (README or CONTRIBUTING, if such a list exists).
  - Must pass at the end of the phase.
- **D-15:** `scripts/lint_skill_md.py` and `scripts/check_version_drift.py` must still pass at the end of the phase (ROADMAP SC3).

### Claude's Discretion
- Exact wording of the D-06 intro sentence, the D-08 cross-reference fix and the D-12 rewording, within the constraints above.
- Internal structure of `check_edition_consistency.py` (regex set, allow-list format), as long as D-14's contract holds.
- Plan/wave breakdown. A sensible order: port and verify upstream edits (D-01/D-02) → content fixes (D-04–D-12) → checker plus recorded greps (D-13/D-14) last, so it validates the final state.

</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Phase scope and requirements
- `.planning/ROADMAP.md` § "Phase 10: Cross-Cutting Consistency Sweep" — goal and success criteria SC1–SC4.
- `.planning/REQUIREMENTS.md` — SWEEP-01, SWEEP-02.
- `.planning/STATE.md` § "Accumulated Context" and "Operator Next Steps" — K8s footnote-only decision, topic-based remapping rule, "two sync chains per edition edit", Phase 10 carry-overs.
- `.claude/CLAUDE.md` — accuracy constraint (every OWASP version/ID/title verified against official OWASP sources).

### Review findings folded in
- `.planning/phases/06-kubernetes-2025-crosswalk-label-correction/06-REVIEW.md` — WR-01 (dead "(see Sources)"), IN-02 (retrieval-date drift).
- `.planning/phases/08-asvs-5-0-0-v-series-remap/08-REVIEW.md` — WR-03 (V3/V9/V10 "new" overstatement).
- `.planning/phases/09-maswe-companion-addition/09-REVIEW.md` — WR-01 (tier labels), WR-03 (`_indexes.maswe`), IN-04 (secure-coding-practices MASVS link).
- `.planning/phases/07-llm-top-10-2026-refresh/07-REVIEW.md` — WR-02 (stale "LLM Top 10 (2025)" in SKILL.md).

### Upstream web edits to verify and port
- `git show aed22b9 5fb8919 d8f2e2b` (on `origin/main`) — the three edits to port per D-01.

### Files in the sync chains
- Prose chain: `skills/owasp-security-audit/SKILL.md`, `skills/secure-coding-practices/SKILL.md` → `docs/SKILL-STRUCTURE.md` (verbatim mirror) → `README.md` (coverage matrix, lines ~38–48).
- Value chain: `skills/owasp-security-audit/references/owasp-urls.json`, `skills/secure-coding-practices/references/owasp-urls.json`, `skills/owasp-security-audit/scripts/quick_scan.py`, `skills/owasp-security-audit/assets/examples/k8s-rbac.yaml`, `skills/owasp-security-audit/assets/examples/prompt-injection.txt`, `skills/owasp-security-audit/references/agentic.md` (crosswalk).
- References touched: `skills/owasp-security-audit/references/masvs.md`, `kubernetes-top10.md`, `asvs.md`, `llm.md`.

### Release recipe
- Memory/precedent: Phase 9 shipped as PR #6 via `git diff e2b3a63 main -- <files>` applied on `release/v1.1-phase-9` cut from `origin/main`. Public `origin/main` must never receive local `main` history.

</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- `scripts/lint_skill_md.py` (takes a SKILL.md path) and `scripts/check_version_drift.py`: they establish the CLI and `RESULT: PASS` output convention the new checker should match.
- Phase 9's plan gates (`.planning/phases/09-maswe-companion-addition/09-01-PLAN.md`, `<automated>` blocks): a pattern for byte-identity-outside-edited-regions checks with `git show <base>:<file>`.

### Established Patterns
- **Reference banners:** every reference carries an `**Edition verification:**` banner with source URL and `Retrieved YYYY-MM-DD`. README matrix rows repeat edition and retrieval date, so they must match the banner.
- **Confidence levels:** `owasp-urls.json` entries carry `confidence: verified | pattern | …`. Only per-item fetched sources may be `verified`.
- **Prose width:** reference prose wraps at ≤ 80 columns; table rows are exempt.
- **Planning files are ignored:** `.planning/` is gitignored, but STATE/ROADMAP/REQUIREMENTS are tracked. Commit them with a path-limited `git commit -- <paths>`, not `git add`.

### Integration Points
- Current known stale hits (scouted 2026-11-09): SKILL.md:3, SKILL.md:396, SKILL-STRUCTURE.md:41 ("LLM Top 10 (2025)"); README.md:45 (LLM row "2025 … retrieved 2026-07-22"). There are zero `LLMxx:2025` codes outside `.planning/`.
- Remaining "4.0.3" mentions are all intentional, in `asvs.md` (translation section and mapping-file citation) and `owasp-urls.json:16`. These are allow-list candidates, not fixes.
- `kubernetes-top10.md:18` holds the dead "(see Sources)".

</code_context>

<specifics>
## Specific Ideas

- Tier names fixed by the user: **Baseline / Hardened / High-assurance**.
- The new checker's name is a suggestion: `scripts/check_edition_consistency.py`.
- Treat the user's own upstream edits like any other source claim. Verify before porting.

</specifics>

<deferred>
## Deferred Ideas

These review findings are deliberately left out of Phase 10. They go to the backlog for the next milestone (v1.2) and are recorded in STATE.md's Deferred Items.

- **Scanner/snippet code bugs, most urgent because they are real defects:** Phase 7 WR-04 (`llm-exec-on-output` regex lacks a word boundary), WR-05 (literal invisible characters in the `INVISIBLE_RE` snippet), WR-06 (`strip_invisible` snippet corrupts legitimate text).
- **Larger content gaps:** Phase 8 WR-01 (ASVS V10 OAuth/OIDC and V17 WebRTC requirements not enumerated), Phase 8 WR-02 (SKILL.md tells readers to read the 1,288-line ASVS reference end-to-end), Phase 7 WR-03 (CC BY-SA 4.0 adaptation notice inside the MIT-licensed repo).
- **Wording/accuracy nits:** Phase 8 IN-01 ("about 70%" L1+L2 share) and IN-02 (80-column wraps); Phase 9 IN-01 (profile-list "namely" omits MAS-EUDIW), IN-02 (MASWE-0001's second MASVS-CRYPTO mapping), IN-03 ("catalogue" overstatement); Phase 6 IN-01 (K06/K08 omission note); Phase 7 IN-02 to IN-04.
- **Outside the milestone (not a review finding):** public `origin/main` already tracks about 102 `.planning/` and `.claude/CLAUDE.md` files, which arrived via merge `f5b7387`. Whether to remove them, or rewrite history, is a separate user decision, not Phase 10 scope.

</deferred>

---

*Phase: 10-cross-cutting-consistency-sweep*
*Context gathered: 2026-11-09*
