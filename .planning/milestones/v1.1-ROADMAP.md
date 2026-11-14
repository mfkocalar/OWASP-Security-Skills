# Roadmap: OWASP Security Skills

## Overview

v1.0 turned this repo into a credible, publicly distributable Claude Code plugin. v1.1 keeps the promise that made it credible: the reference content matches the *latest published* OWASP editions. Two months after v1.0's verification pass, four standards have moved — the LLM Top 10 published a 2026 edition, the Kubernetes Top Ten's 2025 list became data-complete (but still not formally final), ASVS 5.0.0's V-series chapter mapping is now confirmed enough to close v1.0's deliberately-deferred remap, and MASWE reached v1.0.0 as the MASVS➡MASTG bridge. Every phase here is a content/citation edit — no new dependency, script, or runtime. The work is sequenced by *risk*, not by file size: Kubernetes first because it carries the only judgment call (already resolved: footnote upgrade only, 2022 stays the anchor) plus a pre-existing mislabeling bug; LLM second as the cleanest confirmed win; ASVS third because requirement-ID fabrication is a risk this project has already hit once and deferred; MASWE is fully independent and can float; and a final cross-cutting sweep is the only backstop, since nothing in this repo catches stale cross-references automatically.

## Milestones

- ✅ **v1.0 — OWASP Security Skills Modernization** — Phases 1–5 (shipped 2026-07-29, PR #4)
- 🔄 **v1.1 — OWASP Edition Refresh** — Phases 6–10 (in progress)

## Phases

**Phase Numbering:**

- Integer phases (6, 7, 8): Planned milestone work
- Decimal phases (7.1, 7.2): Urgent insertions (marked with INSERTED)

Decimal phases appear between their surrounding integers in numeric order.

<details>
<summary>✅ v1.0 — OWASP Security Skills Modernization (Phases 1–5) — SHIPPED 2026-07-29</summary>

Full phase detail archived: [milestones/v1.0-ROADMAP.md](milestones/v1.0-ROADMAP.md) · requirements: [milestones/v1.0-REQUIREMENTS.md](milestones/v1.0-REQUIREMENTS.md)

- [x] Phase 1: Plugin/Marketplace Foundation (3/3 plans) — completed 2026-07-20
- [x] Phase 2: OWASP Top 10 Version Refresh (2/2 plans) — completed 2026-07-21
- [x] Phase 3: Remaining Standards Verification & Refresh (4/4 plans) — completed 2026-07-23
- [x] Phase 4: SKILL.md Conversion & Legacy Retirement (5/5 plans) — completed 2026-07-24
- [x] Phase 5: Packaging Validation & Credibility Polish (6/6 plans) — completed 2026-07-28

</details>

### v1.1 — OWASP Edition Refresh

- [x] **Phase 6: Kubernetes 2025 Crosswalk & Label Correction** - Fill the 2022→2025 appendix with the confirmed K01–K10 list (2022 stays the anchor) and fix the pre-existing `k8s-rbac.yaml` mislabeling (completed 2026-09-20)
- [x] **Phase 7: LLM Top 10 2026 Refresh** - Re-anchor `llm.md` to LLM01:2026–LLM10:2026 with re-fetched per-item content, sweeping all seven files that cite LLM0x by value (completed 2026-10-04)
- [x] **Phase 8: ASVS 5.0.0 V-Series Remap** - Close v1.0's deferred remap: 4.0.3 chapter numbering → the confirmed 17-chapter 5.0.0 V-series, with requirement IDs checked against the official mapping YAML (completed 2026-10-04)
- [x] **Phase 9: MASWE Companion Addition** - Add a proper MASWE v1.0.0 section to `masvs.md` naming the MASVS➡MASWE➡MASTG pipeline, with MASVS itself staying at 2.1.0 (completed 2026-11-09)
- [x] **Phase 10: Cross-Cutting Consistency Sweep** - Prove one consistent edition story repo-wide: zero stale IDs, and the SKILL.md/SKILL-STRUCTURE.md/README trio re-synced (completed 2026-11-09)

## Phase Details

### Phase 6: Kubernetes 2025 Crosswalk & Label Correction

**Goal**: An auditor reading the Kubernetes reference sees a complete, honestly-labeled 2022→2025 crosswalk instead of `[?]` placeholders — and the RBAC example's category labels finally agree with the scanner's
**Depends on**: Nothing (first phase of v1.1; builds on shipped v1.0 content)
**Requirements**: K8S-01, K8S-02
**Success Criteria** (what must be TRUE):

  1. `grep -n '\[?\]' skills/owasp-security-audit/references/kubernetes-top10.md` returns zero hits — all five placeholders (lines 17, 321, 514, 589, 598 at roadmap time) are replaced with resolved content
  2. The 2022→2025 appendix names all ten 2025 categories including the two net-new ones (K06 Overly Exposed Kubernetes Components, K08 Cluster To Cloud Lateral Movement), and every crosswalk row is explicitly labeled repo-inferred rather than OWASP-sourced — with the two ambiguous rows (2022 K02 Supply Chain fold-in target, the K06/K08 net-new boundary) called out as spot-checked against the 2025 per-category source text
  3. 2022 remains the primary citation: the file's category headers and edition-verification banner still carry 2022 numbering, and every 2025 K-code appears only inside the labeled appendix — a reader cannot mistake the 2025 list for this skill's active taxonomy
  4. A grep of `assets/examples/k8s-rbac.yaml` and `scripts/quick_scan.py` for K0x labels shows both agreeing on the same two topics: wildcard RBAC → K03, plaintext secrets → K08 (2022 numbering), fixing the example's pre-existing K02/K03 mislabels

**Plans**: 2/2 plans executed
**Wave 1**

- [x] 06-01-PLAN.md — Fill in the 2022→2025 crosswalk Appendix (3 tables + provenance intro) and resolve all five uncertainty markers in `kubernetes-top10.md`, with 2022 kept as the anchor edition (K8S-01)

**Wave 2** *(blocked on Wave 1 completion)*

- [x] 06-02-PLAN.md — Correct the four stale K-code labels in `k8s-rbac.yaml` so the example agrees with `quick_scan.py`: wildcard RBAC → K03, plaintext secrets → K08 (K8S-02)

### Phase 7: LLM Top 10 2026 Refresh

**Goal**: A prompt/LLM audit produced by this skill cites the 2026 edition end-to-end, with no 2025 code surviving anywhere in the loaded skill path
**Depends on**: Nothing hard — sequenced after Phase 6 so the Kubernetes finality call is already settled before other edition wording is touched
**Requirements**: LLM-01, LLM-02, LLM-03, LLM-04
**Success Criteria** (what must be TRUE):

  1. `llm.md`'s ten category headers read LLM01:2026–LLM10:2026 with the confirmed 2026 names and rank order — Excessive Agency at #3, Supply Chain at #4, Unbounded Consumption at #6, Improper Output Handling dropped to #10 — including the LLM08 rename from "System Prompt Leakage" to "Hidden Context Exposure"
  2. Each of the ten 2026 entries carries detection-signal and mitigation content re-fetched from its own official per-category source (not the 2025 body relabeled with a new number), matching the per-item structure the 2025 file already used
  3. `grep -rn 'LLM0[0-9]:2025\|LLM10:2025' skills/` returns zero hits, and every LLM0x citation in `quick_scan.py`, `owasp-urls.json`, `agentic.md`'s AG##→LLM0x crosswalk, `vulnerable-patterns.md`, and `assets/examples/prompt-injection.txt` resolves to its **topic-correct** 2026 code (remapped by topic, never by index shift)
  4. `llm.md`'s edition-verification banner names the 2026 edition, its publish date, the official genai.owasp.org URL, a retrieval date, and the 2026 hybrid scoring methodology (75% practitioner vote / 25% real-incident data)

**Plans**: 3/3 plans complete
**Wave 1**

- [x] 07-01-PLAN.md — Re-anchor `llm.md` to the 2026 edition: banner (publish date, resource page, pinned OWASP source, 75/25 methodology), ten LLM01:2026–LLM10:2026 headers in rank order, LLM01–LLM05 rewritten from pinned per-item files (LLM-01, LLM-02, LLM-04)
- [x] 07-02-PLAN.md — Sweep the six other citing files to topic-correct 2026 codes: `quick_scan.py`, `owasp-urls.json` (ten 2026 keys + 2026 index), the SKILL.md example, `agentic.md` AG table, `vulnerable-patterns.md`, `prompt-injection.txt` (LLM-03)

**Wave 2** *(blocked on Wave 1 completion)*

- [x] 07-03-PLAN.md — Rewrite LLM06–LLM10 (LLM08 Hidden Context Exposure broadened), add the 2025→2026 crosswalk appendix, and run the full Phase 7 gate suite across all seven files (LLM-01–LLM-04)

### Phase 8: ASVS 5.0.0 V-Series Remap

**Goal**: An auditor reading `asvs.md` gets real 5.0.0 chapter structure — v1.0's "5.0.0 banner over a 4.0.3 body" disclosure is gone because the contradiction is gone, not because it was reworded
**Depends on**: Nothing hard — sequenced after Phase 7 so the "check the official source, never infer an ID" discipline is re-established on two lower-risk refreshes first
**Requirements**: ASVS-01, ASVS-02, ASVS-03
**Success Criteria** (what must be TRUE):

  1. `grep -n '^## Chapter [0-9]' skills/owasp-security-audit/references/asvs.md` returns zero hits — every chapter header is a 5.0.0 V-series chapter, with Authentication→V6, Session Management→V7, Access Control→Authorization→V8, Cryptography→V11, Configuration→V13, old V5 split into new V1/V2, and V1 Architecture no longer present as a standalone chapter
  2. The file describes the 5.0.0 17-chapter structure and no longer carries the v1.0 "4.0.3-numbered body / V-series remap deferred" disclosure anywhere
  3. Every specific requirement ID the file cites inline (including whatever replaces the current `V2.1.5` exemplar) is traceable to the official raw `mapping_v5.0.0_to_v4.0.3.yml`, which is named as the source — and any ID the mapping cannot confirm is either dropped or explicitly marked unverified rather than inferred from a secondary source
  4. `SKILL.md`'s frontmatter description, its reference-file index, `docs/SKILL-STRUCTURE.md`'s mirror, and `README.md`'s coverage matrix all describe ASVS as 5.0.0-numbered; a grep for "4.0.3" across those four files hits only historical/changelog context, never a live claim about current numbering

**Plans**: 3/3 plans complete
**Wave 1**

- [x] 08-01-PLAN.md — Rebuild `asvs.md` on the 5.0.0 V1–V17 structure: pinned banner (commit 2b30071, mapping file + sha256), 5.0.0 levels, CSV-exact 17-chapter table, 17 V-series sections, V1/V2/V6/V7/V8 complete, `v5.0.0-7.5.3` exemplar, single "Translating 4.0.3 IDs" section (ASVS-01, ASVS-02, ASVS-03)

**Wave 2** *(blocked on Wave 1 completion; 08-02 and 08-03 share no files and may run in parallel)*

- [x] 08-02-PLAN.md — Append complete official requirement groups to V3, V4, V5, V9, V11–V16 (175 bullets, 297 total), append-only against the 08-01 skeleton (ASVS-01, ASVS-03)
- [x] 08-03-PLAN.md — Sync SKILL.md description + index entry, byte-identical `docs/SKILL-STRUCTURE.md` mirror, README ASVS row, and `owasp-urls.json` (`_meta.asvs_5_0_0_source`, retrieval date) to the asvs.md banner; run research V1–V10 gate suite (ASVS-02)

### Phase 9: MASWE Companion Addition

**Goal**: A mobile-app auditor using the skill learns that MASWE exists, what it contains, and how it bridges MASVS requirements to MASTG tests
**Depends on**: Nothing (fully independent — may run in parallel with Phases 6–8)
**Requirements**: MASVS-01, MASVS-02
**Success Criteria** (what must be TRUE):

  1. `masvs.md` carries a "Related: MASWE" section naming the MASVS➡MASWE➡MASTG pipeline, MASWE v1.0.0's release date, and its 78-weakness / 8-domain structure, cited with the official `mas.owasp.org/MASWE/` URL and a retrieval date in the file's existing edition-verification style
  2. 1–2 concrete `MASWE-00NN` IDs are cross-linked to the MASVS groups they belong under, rendered in the same table shape as the file's existing MASVS-group table (so the addition reads native, not bolted on)
  3. MASVS itself still reads `v2.1.0` (published 2024-01-18) as the cited edition — grep confirms no MASWE version string has displaced or blurred the MASVS edition banner, and all eight `MASVS-*` group headers are unchanged

**Plans**: 1/1 plans complete
**Wave 1**

- [x] 09-01-PLAN.md — Tracer wires MASWE-0001 (MASVS-STORAGE) end to end through a new `## Related: MASWE` section in `masvs.md` (pipeline, own MASWE v1.0.0 banner, fixed-width ID table), `owasp-urls.json`, the SKILL.md index and the README MASVS row; then adds MASWE-0026 (MASVS-NETWORK) with a live OWASP title check, and rewords the `## Structure` level framing to the MAS Testing Profiles (D-12); MASVS stays 2.1.0 (MASVS-01, MASVS-02)

### Phase 10: Cross-Cutting Consistency Sweep

**Goal**: The repo tells one consistent edition story — a reader comparing the skill description, the structure doc, the README, and the reference files finds no contradiction and no stale ID
**Depends on**: Phases 6, 7, 8, 9 (all content edits must exist before they can be swept)
**Requirements**: SWEEP-01, SWEEP-02
**Success Criteria** (what must be TRUE):

  1. A recorded repo-wide grep shows zero hits for stale `LLM0x:2025` codes and zero live 4.0.3 ASVS chapter references outside `.planning/` history and intentionally-labeled historical context — with the exact grep commands and their zero-hit output captured as verification evidence
  2. Every K0x label across `quick_scan.py`, `vulnerable-patterns.md`, `k8s-rbac.yaml`, `owasp-urls.json`, and `SKILL.md` is consistent with the 2022 anchor, and 2025 K-codes appear only inside `kubernetes-top10.md`'s labeled appendix — this sweep must **not** renumber K-codes to 2025 (that promotion is explicitly out of scope)
  3. `SKILL.md`'s frontmatter description, `docs/SKILL-STRUCTURE.md`'s verbatim quote blocks, and `README.md`'s coverage matrix all name the same set of editions with matching retrieval dates — LLM 2026, ASVS 5.0.0, Kubernetes 2022 (2025 footnoted), MASVS 2.1.0 with MASWE v1.0.0 as companion, Top 10 2025, API 2023, Agentic 2026 — and `scripts/lint_skill_md.py` still passes
  4. `docs/SKILL-STRUCTURE.md`'s SKILL.md quote blocks are byte-identical to the live SKILL.md descriptions, proving v1.0's QUAL-01 drift (a "verbatim" mirror that had silently gone stale) has not recurred

**Plans**: 3/3 plans complete
**Wave 1**

- [x] 10-01-PLAN.md — Verify and port the three upstream web edits as a standalone patch-base commit, re-sync the SKILL-STRUCTURE mirror, carry the LLM 2026 label to the SKILL.md index and README row, and add `scripts/check_edition_consistency.py` (mirror byte-identity, stale-pattern denylist with commented allow-list, README-matrix vs banners) with a ship dry-run onto origin/main (SWEEP-01, SWEEP-02)

**Wave 2** *(blocked on Wave 1 completion)*

- [x] 10-02-PLAN.md — MASVS tiers renamed Baseline/Hardened/High-assurance with header (MAS-R) and intro (D-04..D-07); K8s Sources pointer and one re-fetched 2025-status date (D-08/D-09); MASWE `_indexes` key (D-10); SCP MASVS link (D-11); ASVS structural notes matched to the pinned mapping (D-12); each guarded by a checker rule, 2022 K-anchor proven (SWEEP-01)

**Wave 3** *(blocked on Wave 2 completion)*

- [x] 10-03-PLAN.md — Description names MASVS 2.1.0 with its MASWE companion (mirror in the same commit), README Top 10 gap labels moved to 2025, checker documented in README and CONTRIBUTING, then the phase gate: exact 25-FAIL red set at the port commit, mutation probes, recorded D-13 greps with positive controls, scope gate, ship dry-run and the post-verification ship recipe (SWEEP-01, SWEEP-02)

## Progress

**Execution Order:**
Phases execute in numeric order: 6 → 7 → 8 → 9 → 10 (Phase 9 is independent and may be pulled earlier)

| Phase | Milestone | Plans | Status | Completed |
|-------|-----------|-------|--------|-----------|
| 1. Plugin/Marketplace Foundation | v1.0 | 3/3 | Complete | 2026-07-20 |
| 2. OWASP Top 10 Version Refresh | v1.0 | 2/2 | Complete | 2026-07-21 |
| 3. Remaining Standards Verification & Refresh | v1.0 | 4/4 | Complete | 2026-07-23 |
| 4. SKILL.md Conversion & Legacy Retirement | v1.0 | 5/5 | Complete | 2026-07-24 |
| 5. Packaging Validation & Credibility Polish | v1.0 | 6/6 | Complete | 2026-07-28 |
| 6. Kubernetes 2025 Crosswalk & Label Correction | v1.1 | 0/TBD | Complete    | 2026-09-20 |
| 7. LLM Top 10 2026 Refresh | v1.1 | 0/TBD | Complete    | 2026-10-04 |
| 8. ASVS 5.0.0 V-Series Remap | v1.1 | 0/3 | Complete    | 2026-10-04 |
| 9. MASWE Companion Addition | v1.1 | 0/1 | Complete    | 2026-11-09 |
| 10. Cross-Cutting Consistency Sweep | v1.1 | 3/3 | Complete    | 2026-11-09 |

## Requirement Coverage (v1.1)

| Requirement | Phase |
|-------------|-------|
| K8S-01 | Phase 6 |
| K8S-02 | Phase 6 |
| LLM-01 | Phase 7 |
| LLM-02 | Phase 7 |
| LLM-03 | Phase 7 |
| LLM-04 | Phase 7 |
| ASVS-01 | Phase 8 |
| ASVS-02 | Phase 8 |
| ASVS-03 | Phase 8 |
| MASVS-01 | Phase 9 |
| MASVS-02 | Phase 9 |
| SWEEP-01 | Phase 10 |
| SWEEP-02 | Phase 10 |

**Coverage:** 13/13 v1.1 requirements mapped, each to exactly one phase. No orphans, no duplicates.

## Roadmap Notes

- **Kubernetes promotion is decided, not open.** The human decision (2026-09-18) is *footnote upgrade only* — 2022 stays the anchor citation. Phase 6 fills in the 2025 data; it does not promote it. Phase 10 guards against a well-meaning sweep renumbering K-codes to 2025.
- **Topic-based remapping, never numeric substitution.** None of the three renumbering transitions is 1:1 (LLM 2026 re-ranks six categories and renames one; Kubernetes 2025 adds two and merges two; ASVS 5.0.0 goes 14→17 chapters with splits, merges, and one removal). This is the same landmine the v1.0 Top 10 refresh navigated.
- **Two sync chains per edit, not one.** Value-citing files (`owasp-urls.json`, `quick_scan.py`, `k8s-rbac.yaml`, `agentic.md`'s crosswalk, `prompt-injection.txt`) and prose-restating files (`SKILL.md` frontmatter → `docs/SKILL-STRUCTURE.md` mirror → `SKILL.md` reference index → `README.md` matrix) both go stale silently. `check_version_drift.py` ignores OWASP edition strings by design and will not catch any of it.
- **Phase 9 may float.** MASWE is additive and independent; pull it earlier or run it in parallel if convenient. Only Phase 10's position is structurally fixed.
- **Research flags for planning:** Phase 6 (inferred crosswalk, two ambiguous rows), Phase 7 (per-category source fetches not done in research), and Phase 8 (requirement-ID-level precision unverified) all warrant a research pass. Phase 9 does not — its facts are HIGH-confidence primary-source.
