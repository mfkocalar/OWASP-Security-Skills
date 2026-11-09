# Requirements: OWASP Security Skills — v1.1 OWASP Edition Refresh

**Defined:** 2026-09-18
**Core Value:** A security engineer or developer can install the collection into Claude Code and get accurate, current, OWASP-grounded security review — with the reference content matching the *latest* published OWASP editions.

## v1 Requirements

Requirements for the v1.1 milestone. Each maps to a roadmap phase.

### LLM Top 10 (2025 → 2026 edition)

- [x] **LLM-01**: `references/llm.md`'s category IDs, names, and rank order are refreshed from LLM01:2025–LLM10:2025 to LLM01:2026–LLM10:2026 (full re-rank + the LLM08 "Hidden Context Exposure" rename, confirmed against genai.owasp.org)
- [x] **LLM-02**: Each 2026 category's per-item detection-signal/mitigation content is re-fetched and rewritten, mirroring the existing 2025 file's per-item structure
- [x] **LLM-03**: Every other file that cites an LLM0x code by value (`quick_scan.py`, `owasp-urls.json`, `agentic.md`'s AG##→LLM0x crosswalk, `vulnerable-patterns.md`, `prompt-injection.txt`) is swept to the 2026 numbering in the same phase
- [x] **LLM-04**: `llm.md`'s edition-verification banner notes the 2026 edition's hybrid scoring methodology (75% practitioner vote / 25% real-incident-data weighting)

### Kubernetes Top Ten (2022 anchor, 2025 footnote upgrade)

- [x] **K8S-01**: `kubernetes-top10.md`'s 2022→2025 appendix is filled in with the confirmed 2025 K01–K10 list and a topic-based crosswalog, replacing the current `[?]` placeholders — 2022 stays the primary/anchor citation (2025 is not promoted; see Out of Scope)
- [x] **K8S-02**: The pre-existing `k8s-rbac.yaml` mislabeling (wildcard-RBAC tagged K02 instead of K03; plaintext-secrets tagged K03 instead of K08, against the *current* 2022 numbering) is fixed — found during research, independent of the 2025 edition question

### ASVS (5.0.0 V-series remap)

- [x] **ASVS-01**: `asvs.md`'s chapter headers are re-anchored from 4.0.3 numbering to the confirmed 5.0.0 V-series (14→17 chapters; V1 Architecture removed/redistributed; Authentication→V6, Session Management→V7, Access Control→Authorization→V8, Cryptography→V11, Configuration→V13, old V5 split into new V1/V2, plus the remaining chapters)
- [x] **ASVS-02**: `SKILL.md`'s frontmatter/reference-index, `docs/SKILL-STRUCTURE.md`'s mirror, and `README.md` are updated to describe the remap's closure instead of the previously-documented "4.0.3-numbered, deferred" gap
- [x] **ASVS-03**: Any specific requirement ID the refreshed `asvs.md` cites inline (e.g. an updated `V2.1.5`-style example) is spot-checked against the official raw `mapping_v5.0.0_to_v4.0.3.yml`, not inferred from secondary sources

### MASVS / MASWE

- [x] **MASVS-01**: `masvs.md` gets a proper "Related: MASWE" section naming the MASVS➡MASWE➡MASTG pipeline, the v1.0.0 release date, and the 78-weakness/8-domain structure — MASVS itself stays at 2.1.0
- [x] **MASVS-02**: 1-2 illustrative `MASWE-00NN` example IDs are cross-linked to existing MASVS groups in `masvs.md`, mirroring the file's existing MASVS-group table shape

### Cross-Cutting Consistency Sweep

- [x] **SWEEP-01**: A repo-wide grep confirms zero stale references to the old LLM0x codes, old K0x codes, or 4.0.3 ASVS chapter numbers remain outside intentionally-archived history
- [x] **SWEEP-02**: `SKILL.md`'s frontmatter description, `docs/SKILL-STRUCTURE.md`'s verbatim mirror, and `README.md`'s coverage matrix are re-synced to the newly-refreshed editions

## Out of Scope

Explicitly excluded. Documented to prevent scope creep.

| Feature | Reason |
|---------|--------|
| Promoting Kubernetes Top Ten 2025 to primary/sole citation | OWASP's own project page still reads "feedback welcome," the project has no release-tag mechanism to signal finality, and this repo's own constraint is to cite stable editions and footnote drafts — explicit human decision (2026-09-18): footnote upgrade only, keep 2022 as anchor |
| Publishing a from-scratch, OWASP-official 2022→2025 Kubernetes crosswalk document | No such document exists upstream; this milestone's crosswalk is repo-internal and explicitly labeled as inferred, not an OWASP-sourced artifact |
| Deep per-item CWE/incident-data mapping for each LLM 2026 category beyond detection-signal/mitigation content | Requires a much larger per-item research pass; LLM-02 covers the standard level of per-item depth the 2025 file already has |
| Re-verifying OWASP Top 10 (web), API Security Top 10, or Agentic Applications Top 10 | Already confirmed current during this milestone's initial analysis (Top 10 2025 Final, API 2023, Agentic 2026) — no update needed |

## Traceability

Which phases cover which requirements. Updated during roadmap creation.

| Requirement | Phase | Status |
|-------------|-------|--------|
| K8S-01 | Phase 6 | Complete |
| K8S-02 | Phase 6 | Complete |
| LLM-01 | Phase 7 | Complete |
| LLM-02 | Phase 7 | Complete |
| LLM-03 | Phase 7 | Complete |
| LLM-04 | Phase 7 | Complete |
| ASVS-01 | Phase 8 | Complete |
| ASVS-02 | Phase 8 | Complete |
| ASVS-03 | Phase 8 | Complete |
| MASVS-01 | Phase 9 | Complete |
| MASVS-02 | Phase 9 | Complete |
| SWEEP-01 | Phase 10 | Complete |
| SWEEP-02 | Phase 10 | Complete |

**Coverage:**

- v1 requirements: 13 total
- Mapped to phases: 13 ✓ (each to exactly one phase)
- Unmapped: 0

**Phase distribution:** Phase 6 (2) · Phase 7 (4) · Phase 8 (3) · Phase 9 (2) · Phase 10 (2). Phase numbering continues from v1.0, which ended at Phase 5. See ROADMAP.md for phase goals and success criteria.

---
*Requirements defined: 2026-09-18*
*Last updated: 2026-09-18 after roadmap creation (traceability mapped to Phases 6–10)*
