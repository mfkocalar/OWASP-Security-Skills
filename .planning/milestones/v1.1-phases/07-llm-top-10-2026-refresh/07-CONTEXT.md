# Phase 7: LLM Top 10 2026 Refresh - Context

**Gathered:** 2026-10-02
**Status:** Ready for planning

<domain>
## Phase Boundary

Re-anchor `skills/owasp-security-audit/references/llm.md` from LLM01:2025–LLM10:2025 to LLM01:2026–LLM10:2026, and sweep every other file under `skills/` that cites an LLM code by value, so that `grep -rn 'LLM0[0-9]:2025\|LLM10:2025' skills/` returns zero hits.

Rank order and names are fixed by the roadmap/research (not up for discussion): LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM03 Excessive Agency, LLM04 Supply Chain, LLM05 Data and Model Poisoning, LLM06 Unbounded Consumption, LLM07 Misinformation, LLM08 Hidden Context Exposure (renamed from System Prompt Leakage), LLM09 Vector and Embedding Weaknesses, LLM10 Improper Output Handling. Source of record: `.planning/research/FEATURES.md` lines 40-49.

Files that cite LLM codes by value (the sweep set): `llm.md`, `scripts/quick_scan.py`, `references/owasp-urls.json`, `references/agentic.md`, `references/vulnerable-patterns.md`, `assets/examples/prompt-injection.txt`, plus the one example citation in `SKILL.md`.

</domain>

<decisions>
## Implementation Decisions

### Code format in citing files
- **D-01:** Every LLM code outside `llm.md` is written with the `:2026` suffix (e.g. `LLM03:2026`), including compact table cells in `agentic.md` and `vulnerable-patterns.md` and the code field in `quick_scan.py` rules. Bare `LLM0x` is no longer used. **Why:** bare codes are now silently ambiguous (LLM05 meant Output Handling in 2025, Data and Model Poisoning in 2026), and the suffix style matches existing `API2:2023` usage and makes a "no bare code left" grep possible. — **Reversibility:** reversible — text edits only.
- **D-02:** All remapping is by topic, never by index shift. Notable moves: Excessive Agency LLM06→LLM03, Supply Chain LLM03→LLM04, Data and Model Poisoning LLM04→LLM05, Unbounded Consumption LLM10→LLM06, Improper Output Handling LLM05→LLM10; LLM01/LLM02 unchanged. Concretely: `quick_scan.py` `llm-exec-on-output` LLM05→LLM10:2026; `llm-prompt-fstring` LLM01→LLM01:2026; `prompt-injection.txt` sections LLM01/05/06/10 → LLM01/10/03/06:2026; `vulnerable-patterns.md` row `LLM01/LLM05/LLM06/LLM10` → `LLM01:2026/LLM10:2026/LLM03:2026/LLM06:2026`.

### Agentic crosswalk
- **D-03:** `agentic.md`'s AG01–AG10 → LLM table is remapped by topic only: each row keeps its meaning and its LLM target moves to that topic's 2026 code. No new rows, no re-judging of fold-ins, no re-validation of pairings beyond the code change. The intro note referencing `LLM01`–`LLM10` also gets the 2026 form.

### SKILL.md example
- **D-04:** Fix only the single example citation (`LLM05:2025`, SKILL.md line ~175) to a topic-correct 2026 code so the Phase 7 grep passes. Leave all other SKILL.md / SKILL-STRUCTURE.md / README edition prose to Phase 10.

### 2025 history inside llm.md
- **D-05:** `llm.md` ends with a 2025→2026 crosswalk appendix: one row per 2026 item naming its 2025 predecessor **by name and old rank** (e.g. "2025 #6: Excessive Agency"), with no `LLM0x:2025` strings anywhere, so the roadmap grep stays at zero. The appendix is modeled on the Phase 6 K8s appendix.
- **D-06:** Each appendix row carries a status column: `OWASP-stated` where the official 2026 page or announcement names the predecessor/rename, `repo-inferred` otherwise. Consistent with the Phase 6 provenance convention.

### Per-item content depth
- **D-07:** For each of the ten items, re-fetch the official 2026 page, then re-verify the existing 2025 body: keep code mitigations and detection bullets the 2026 text still supports, rewrite anything it changed or dropped, add new 2026 points. The entry must not be the 2025 body merely relabeled. Per-item structure stays as in the existing file (Source line, summary paragraph, Detection signals, Mitigations).
- **D-08:** If an official 2026 per-item page is thin, missing, or unreachable, fall back to the 2026 index page or PDF for that item, mark the item's Source line and its `owasp-urls.json` entry lower-confidence, and note it in the edition banner. Do not infer content from secondary sources.
- **D-09:** LLM08:2026 Hidden Context Exposure follows the full broadened scope as defined on its official page (not just system-prompt leakage). The entry's first paragraph notes the rename and the broadening.

### Edition banner
- **D-10:** The banner names the 2026 edition, its publish date (2026-08-03/04 per research; re-confirm at fetch), the official genai.owasp.org URL, a retrieval date, and the hybrid scoring methodology (75% practitioner vote / 25% real-incident data). It replaces the current "2025 confirmed current / no 2026 edition found" text entirely. This is requirement LLM-04.

### owasp-urls.json
- **D-11:** Delete all ten `LLM0x:2025` entries and add `LLM01:2026`–`LLM10:2026` with `edition: "2026"`. No 2025 history is kept in this file.
- **D-12:** Each `:2026` entry uses the item's own genai.owasp.org per-item URL only if it was actually fetched and confirmed; otherwise it uses the 2026 index URL with confidence `index-only`. `retrieval_date` is the day each URL is actually fetched during this phase. The existing "generic index fallback" pattern from the 2025 entries is retained for items that lack a verified deep link.

### Claude's Discretion
- Section order inside `llm.md`: headers follow 2026 rank order (required by roadmap criterion #1). Section order inside `prompt-injection.txt` may follow either 2026 numeric order or the file's existing flow, whichever keeps the example readable.
- Exact wording of the appendix note column and of the LLM08 rename/broadening sentence.
- Exact `confidence` label spelling for lower-confidence entries, as long as it is consistent with labels already in `owasp-urls.json`.

</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Phase requirements and decisions
- `.planning/ROADMAP.md` §"Phase 7: LLM Top 10 2026 Refresh" — the four numbered success criteria (grep-checkable) the plan must satisfy verbatim.
- `.planning/REQUIREMENTS.md` §"LLM Top 10 (2025 → 2026 edition)" — LLM-01 to LLM-04, and Out of Scope row excluding deep per-item CWE/incident-data mapping.
- `.planning/research/FEATURES.md` lines 36-75 — confirmed 2026 ranked list, 2025→2026 mapping table, LLM08 scope-broadening note, scoring methodology.
- `.planning/research/SUMMARY.md` — phase delivery notes for the LLM refresh.
- `.planning/STATE.md` §Blockers/Concerns (Phase 7 bullet) and "Topic-based remapping, never numeric substitution" decision.
- `.planning/phases/06-kubernetes-2025-crosswalk-label-correction/06-CONTEXT.md` — provenance-column and appendix conventions this phase mirrors (D-01, D-04).

### Files this phase edits
- `skills/owasp-security-audit/references/llm.md` — headers, banner, ten entries, new appendix.
- `skills/owasp-security-audit/scripts/quick_scan.py` (lines ~170-181) — two LLM rule codes.
- `skills/owasp-security-audit/references/owasp-urls.json` (lines 51-60) — ten LLM entries.
- `skills/owasp-security-audit/references/agentic.md` (lines ~29, 252-263) — intro note and AG→LLM table.
- `skills/owasp-security-audit/references/vulnerable-patterns.md` (line 25) — example-file table row.
- `skills/owasp-security-audit/assets/examples/prompt-injection.txt` (section headers at lines ~8, 81, 132, 215).
- `skills/owasp-security-audit/SKILL.md` (line ~175) — single example citation only.

### Official sources (fetch fresh; do not rely on training memory)
- https://genai.owasp.org/llm-top-10/ — 2026 index; per-item pages follow `genai.owasp.org/llmrisk/llm0X2026-...` per STATE.md.

</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- `llm.md` 2025 per-item entries (Source line, summary, Detection signals, Mitigations with code blocks) — the structure to mirror and the body to re-verify and selectively keep (D-07).
- Phase 6 K8s appendix in `references/kubernetes-top10.md` — table layout and status-column convention to copy for the llm.md crosswalk.

### Established Patterns
- Citation-hardening: every edition/ID claim carries source URL + retrieval date + confidence label.
- Topic-based remapping, never index shifts (v1.0 Phase 2/4; reaffirmed in STATE.md).
- Two sync chains: value-citing files (this phase) vs prose-restating files (SKILL.md / SKILL-STRUCTURE.md / README, Phase 10). Phase 7 touches the second chain only for the SKILL.md example (D-04).

### Integration Points
- `quick_scan.py` rule codes flow into scan output that auditors cite; the `owasp-urls.json` keys must resolve for every code the scanner can emit (`LLM01:2026`, `LLM10:2026`).
- SKILL.md instructs auditors to resolve each cited code through `owasp-urls.json`, so key format `LLM0x:2026` must match the suffix style in D-01.

</code_context>

<specifics>
## Specific Ideas

No external references beyond mirroring the Phase 6 appendix pattern.

</specifics>

<deferred>
## Deferred Ideas

- Re-validating each AG→LLM pairing against 2026 category text (e.g. whether Hidden Context Exposure fits an AG row) — considered and declined for this phase; could be revisited in Phase 10's sweep if a mismatch surfaces.
- Broader SKILL.md / SKILL-STRUCTURE.md / README edition-prose sync — belongs to Phase 10.

</deferred>

---

*Phase: 7-LLM Top 10 2026 Refresh*
*Context gathered: 2026-10-02*
