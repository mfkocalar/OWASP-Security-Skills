# Phase 9: MASWE Companion Addition - Context

**Gathered:** 2026-10-31
**Status:** Ready for planning

<domain>
## Phase Boundary

Add a "Related: MASWE" section to `skills/owasp-security-audit/references/masvs.md` so a mobile auditor learns that OWASP MASWE v1.0.0 exists, what it contains (weakness count, 8 MASVS domains, stable `MASWE-00NN` IDs), and how it bridges MASVS controls to MASTG tests (MASVS ➡ MASWE ➡ MASTG). Cross-link 2 concrete `MASWE-00NN` IDs to their MASVS groups in a table shaped like the file's existing MASVS-group table.

MASVS itself stays cited at **v2.1.0 (2024-01-18)**; MASWE is a separate, complementary OWASP project, never a new MASVS version. Requirements: MASVS-01, MASVS-02.

Phase 9 also carries the MASWE citation into three value/prose files (see D-08..D-10) and makes one small accuracy fix to the `masvs.md` Structure intro (D-11..D-12). Everything else (frontmatter trio, repo-wide stale-ID sweep) stays with Phase 10.

</domain>

<decisions>
## Implementation Decisions

### Section placement & depth
- **D-01:** The "Related: MASWE" section goes in `masvs.md` **between the `## Structure` table and `## How to apply`**, so the pipeline is explained before the per-group detail and the MASWE ID table sits directly under the MASVS-group table it mirrors.
- **D-02:** Depth is limited to: a short pipeline paragraph (MASVS = control, MASWE = weakness that indicates the control failed, MASTG = test that detects it) + a MASWE edition-verification banner + a 2-row ID table. **No** per-domain weakness counts, **no** new "how to cite MASWE in findings" guidance.
- **D-03:** The MASWE section carries its **own** bold `**Edition verification:**` paragraph in the same style as the top-of-file MASVS banner (version, release date, weakness count / 8 domains, `https://mas.owasp.org/MASWE/` URL, retrieval date). The existing top MASVS 2.1.0 banner (lines ~10-14) and all eight `## MASVS-*` group headers are **not** edited.

### MASWE IDs & sourcing
- **D-04:** Cite exactly **2** MASWE IDs: one belonging to **MASVS-STORAGE** (ties to the Keychain/Keystore patterns in `vulnerable-patterns.md`) and one from a **different** MASVS group. The researcher picks the specific IDs.
- **D-05:** Each cited ID's number, title, and parent MASVS group must come from **its own per-ID page** (`mas.owasp.org/MASWE/...` or its file in `github.com/OWASP/maswe`), with a retrieval date. If an ID's page can't be fetched, pick a different ID; never cite an ID as "unverified". The research's example IDs (`MASWE-0005`, `MASWE-0066`) have no special status. **Why:** carried-forward rule that confidence labels must match what was actually fetched (v1.0 WR-01).
- **D-06:** **Primary-source Final gate before writing content.** The researcher confirms the v1.0.0 release date, the weakness count, and Final (not beta/RC) status from OWASP's own channels (the mas.owasp.org release announcement and/or the `OWASP/maswe` GitHub `v1.0.0` release/tag). The NowSecure blog may corroborate but must not be the source of record.
- **D-07:** If primary sources contradict the research (`.planning/research/FEATURES.md` §4: 2026-08-17, 78 weaknesses), **the primary source wins**. Write what OWASP states, record the discrepancy in the plan SUMMARY, and amend MASVS-01 / ROADMAP Phase 9 success criterion 1 wording to match.

### Propagation boundary (vs Phase 10)
- **D-08:** `skills/owasp-security-audit/references/owasp-urls.json` gains a `"MASWE"` entry (title, edition `1.0.0`, URL, retrieval_date, confidence) **and** one key per cited `MASWE-00NN` with its per-ID URL and `"confidence": "verified"`, following the existing `MASVS` / `MASVS-*` entry shape.
- **D-09:** `skills/owasp-security-audit/SKILL.md` reference-file index entry for `references/masvs.md` (~line 389) gets a short "see also MASWE v1.0.0" clause, similar to how the LLM/agentic references point to each other.
- **D-10:** The `README.md` coverage-matrix **OWASP MASVS** row keeps `2.1.0` as the edition; only its Scope/caveat cell gains a MASWE companion note.
- **D-11 (scope exclusions):** The `SKILL.md` frontmatter `description:` and its `docs/SKILL-STRUCTURE.md` verbatim mirror are **not** touched (the description is length-linted and MASWE is a companion resource, not a covered standard). `skills/secure-coding-practices/references/owasp-urls.json` intentionally gets **no** MASWE entry. That divergence is deliberate and Phase 10 must not flag it as drift.

### Existing L1/L2/L3 level framing
- **D-12:** The researcher verifies whether MASVS v2.x moved verification levels out of the standard into the MAS Testing Profiles (MAS-L1 / MAS-L2 / MAS-R), and whether "L3" ever existed (v1 used L1 / L2 / R). **If confirmed:** reword only the `## Structure` intro paragraph (`masvs.md` ~lines 18-22) so it no longer presents levels as MASVS-native and points to the testing profiles. The ~20 per-group `**L1**` / `**L2**` / `**L3**` subheadings are left untouched (see Deferred).
- **D-13:** **If the researcher finds the current framing is accurate** (MASVS 2.1.0 does define these levels), make **no** level edits and record in RESEARCH.md that the framing was checked and holds.

### Claude's Discretion
- Exact wording of the pipeline paragraph and the README/SKILL.md cross-mention clauses.
- Column set of the 2-row MASWE table, as long as it reads as the same shape as the MASVS-group table (e.g. `MASWE ID | Title | MASVS group`).
- Exact JSON key naming for per-ID entries in `owasp-urls.json` (e.g. `"MASWE-0006"`), consistent with existing keys.

</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Phase scope & requirements
- `.planning/ROADMAP.md` §"Phase 9: MASWE Companion Addition": goal and 3 success criteria
- `.planning/REQUIREMENTS.md` §"MASVS / MASWE": MASVS-01, MASVS-02

### MASWE research (prior milestone research; facts still to be re-verified per D-06)
- `.planning/research/FEATURES.md` §4 "OWASP MASWE v1.0.0" (~lines 234-256): pipeline framing, v1.0.0 date, 78 weaknesses, stable IDs, 8 domains, official source URLs
- `.planning/research/ARCHITECTURE.md` §4 "`references/masvs.md`" (~lines 126-135): per-file propagation table (SKILL.md index, README row, SKILL-STRUCTURE, owasp-urls.json, vulnerable-patterns.md)
- `.planning/research/PITFALLS.md`: Pitfall 1 (draft-vs-Final trap), the MASWE-vs-MASVS integration row (~line 176), the MASWE checklist item (~line 190)
- `.planning/research/SUMMARY.md` §"Phase 4: MASVS/MASWE Addition" and Sources

### Files edited by this phase
- `skills/owasp-security-audit/references/masvs.md`: target. Banner ~lines 10-14, Structure intro ~18-22, MASVS-group table ~24-33, How to apply ~35
- `skills/owasp-security-audit/references/owasp-urls.json`: `MASVS` / `MASVS-*` entries ~lines 13, 76-84 (shape to mirror)
- `skills/owasp-security-audit/SKILL.md`: reference-file index, `references/masvs.md` entry ~lines 389-391
- `README.md`: coverage matrix OWASP MASVS row ~line 42

### External primary sources (to fetch)
- <https://mas.owasp.org/MASWE/>: living MASWE reference and per-ID pages
- <https://mas.owasp.org/news/2026/08/17/maswe-v100-release/>: v1.0.0 release announcement
- <https://github.com/OWASP/maswe>: source repo, README pipeline statement, releases/tags
- <https://mas.owasp.org/MASVS/> and MAS Testing Profiles docs: for the D-12 level-framing check

</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- `masvs.md` top banner: the `**Edition verification:** … Source: <url> … Retrieved YYYY-MM-DD.` paragraph is the template for the MASWE banner (D-03).
- `masvs.md` MASVS-group table (`| Code | Group | Focus |`, fixed-width columns): the shape the MASWE ID table mirrors.
- `owasp-urls.json` `MASVS` entry (`title`, `edition`, `url`, `retrieval_date`, `confidence`): the shape for the new `MASWE` and `MASWE-00NN` keys.

### Established Patterns
- Companion-standard cross-mention: `README.md` Agentic row ("tracked as its own standard, distinct from the LLM Top 10 row above") and the LLM/agentic reference-index entries. This is the model for presenting MASWE as complementary rather than a replacement.
- Confidence vocabulary in `owasp-urls.json`: `verified` vs `index-fallback`. Per D-05, MASWE per-ID keys must be `verified`.
- Prose wrap: reference files wrap at ~70-80 columns (Phase 8 review IN-02 flagged breaks), so the new section should match.
- `scripts/check_version_drift.py` ignores OWASP edition strings by design and will not catch MASWE propagation gaps. Verification must grep explicitly.

### Integration Points
- `masvs.md` is loaded by `SKILL.md`'s router for mobile reviews; the index line (D-09) is how the router learns MASWE content exists.
- `vulnerable-patterns.md` iOS Keychain / Android EncryptedSharedPreferences sections (tagged `MASVS-STORAGE`) are the natural anchor for the STORAGE MASWE ID (D-04). They are referenced, not edited.

</code_context>

<specifics>
## Specific Ideas

- The section heading should literally be "Related: MASWE" (roadmap success criterion 1 wording).
- Grep-checkable acceptance: `MASVS 2.1.0` / `v2.1.0` banner unchanged; all eight `## MASVS-*` headers unchanged; no `MASWE` version string inside the top banner.

</specifics>

<deferred>
## Deferred Ideas

- **Relabel per-group L1/L2/L3 subheadings in `masvs.md`** to MAS Testing Profile terminology (MAS-L1 / MAS-L2 / MAS-R), removing "L3". About 20 subheadings across all 8 groups. Only relevant if D-12's verification confirms the framing is outdated. Backlog item, not Phase 9 or 10 scope.
- **Unresolved Phase 8 review findings** (`08-REVIEW.md` WR-01..03, IN-01..02) remain open. They're unrelated to this phase and were noted at resume time.

</deferred>

---

*Phase: 09-maswe-companion-addition*
*Context gathered: 2026-10-31*
