# Phase 7: LLM Top 10 2026 Refresh - Research

**Researched:** 2026-10-02
**Domain:** OWASP GenAI Security Project, Top 10 for LLM Applications, 2026 edition. Markdown reference refresh plus a citation sweep across one skill.
**Confidence:** HIGH (names, ranks, IDs, per-item content, methodology all read from OWASP's own published source this session). One MEDIUM item: which URL to cite as the per-item source (see Open Question 1).

<user_constraints>
## User Constraints (from CONTEXT.md)

### Locked Decisions
- **D-01:** Every LLM code outside `llm.md` is written with the `:2026` suffix (e.g. `LLM03:2026`), including compact table cells in `agentic.md` and `vulnerable-patterns.md` and the code field in `quick_scan.py` rules. Bare `LLM0x` is no longer used. Why: bare codes are now silently ambiguous (LLM05 meant Output Handling in 2025, Data and Model Poisoning in 2026), and the suffix style matches existing `API2:2023` usage and makes a "no bare code left" grep possible. Reversible: text edits only.
- **D-02:** All remapping is by topic, never by index shift. Notable moves: Excessive Agency LLM06->LLM03, Supply Chain LLM03->LLM04, Data and Model Poisoning LLM04->LLM05, Unbounded Consumption LLM10->LLM06, Improper Output Handling LLM05->LLM10; LLM01/LLM02 unchanged. Concretely: `quick_scan.py` `llm-exec-on-output` LLM05->LLM10:2026; `llm-prompt-fstring` LLM01->LLM01:2026; `prompt-injection.txt` sections LLM01/05/06/10 -> LLM01/10/03/06:2026; `vulnerable-patterns.md` row `LLM01/LLM05/LLM06/LLM10` -> `LLM01:2026/LLM10:2026/LLM03:2026/LLM06:2026`.
- **D-03:** `agentic.md`'s AG01-AG10 -> LLM table is remapped by topic only: each row keeps its meaning and its LLM target moves to that topic's 2026 code. No new rows, no re-judging of fold-ins, no re-validation of pairings beyond the code change. The intro note referencing `LLM01`-`LLM10` also gets the 2026 form.
- **D-04:** Fix only the single example citation (`LLM05:2025`, SKILL.md line ~175) to a topic-correct 2026 code so the Phase 7 grep passes. Leave all other SKILL.md / SKILL-STRUCTURE.md / README edition prose to Phase 10.
- **D-05:** `llm.md` ends with a 2025->2026 crosswalk appendix: one row per 2026 item naming its 2025 predecessor by name and old rank (e.g. "2025 #6: Excessive Agency"), with no `LLM0x:2025` strings anywhere, so the roadmap grep stays at zero. Modeled on the Phase 6 K8s appendix.
- **D-06:** Each appendix row carries a status column: `OWASP-stated` where the official 2026 page or announcement names the predecessor/rename, `repo-inferred` otherwise. Consistent with the Phase 6 provenance convention.
- **D-07:** For each of the ten items, re-fetch the official 2026 page, then re-verify the existing 2025 body: keep code mitigations and detection bullets the 2026 text still supports, rewrite anything it changed or dropped, add new 2026 points. The entry must not be the 2025 body merely relabeled. Per-item structure stays as in the existing file (Source line, summary paragraph, Detection signals, Mitigations).
- **D-08:** If an official 2026 per-item page is thin, missing, or unreachable, fall back to the 2026 index page or PDF for that item, mark the item's Source line and its `owasp-urls.json` entry lower-confidence, and note it in the edition banner. Do not infer content from secondary sources.
- **D-09:** LLM08:2026 Hidden Context Exposure follows the full broadened scope as defined on its official page (not just system-prompt leakage). The entry's first paragraph notes the rename and the broadening.
- **D-10:** The banner names the 2026 edition, its publish date (2026-08-03/04 per research; re-confirm at fetch), the official genai.owasp.org URL, a retrieval date, and the hybrid scoring methodology (75% practitioner vote / 25% real-incident data). It replaces the current "2025 confirmed current / no 2026 edition found" text entirely. This is requirement LLM-04.
- **D-11:** Delete all ten `LLM0x:2025` entries and add `LLM01:2026`-`LLM10:2026` with `edition: "2026"`. No 2025 history is kept in this file.
- **D-12:** Each `:2026` entry uses the item's own genai.owasp.org per-item URL only if it was actually fetched and confirmed; otherwise it uses the 2026 index URL with confidence `index-only`. `retrieval_date` is the day each URL is actually fetched during this phase. The existing "generic index fallback" pattern from the 2025 entries is retained for items that lack a verified deep link.

### Claude's Discretion
- Section order inside `llm.md`: headers follow 2026 rank order (required by roadmap criterion #1). Section order inside `prompt-injection.txt` may follow either 2026 numeric order or the file's existing flow, whichever keeps the example readable.
- Exact wording of the appendix note column and of the LLM08 rename/broadening sentence.
- Exact `confidence` label spelling for lower-confidence entries, as long as it is consistent with labels already in `owasp-urls.json`.

### Deferred Ideas (OUT OF SCOPE)
- Re-validating each AG->LLM pairing against 2026 category text (e.g. whether Hidden Context Exposure fits an AG row) - considered and declined for this phase; could be revisited in Phase 10's sweep if a mismatch surfaces.
- Broader SKILL.md / SKILL-STRUCTURE.md / README edition-prose sync - belongs to Phase 10.
</user_constraints>

<phase_requirements>
## Phase Requirements

| ID | Description | Research Support |
|----|-------------|------------------|
| LLM-01 | `llm.md` category IDs, names, rank order refreshed to LLM01:2026-LLM10:2026 incl. LLM08 rename | Section "Confirmed 2026 List" (verbatim from OWASP README + bump chart + 10 per-item headers) |
| LLM-02 | Per-item detection/mitigation content re-fetched and rewritten, same per-item structure | Section "Per-Item Source Digest" (all ten official files read in full) with keep / rewrite / add guidance per item |
| LLM-03 | Every other LLM0x citation swept to 2026 | Section "Citation Inventory" (complete, file:line, old -> new) |
| LLM-04 | Banner notes 2026 edition and 75/25 hybrid methodology | Section "Edition Banner Facts" (publish date, URLs, retrieval date, methodology quote) |
</phase_requirements>

## Summary

The 2026 edition of the OWASP Top 10 for LLM Applications is real, published, and fully retrievable. It was released 2026-08-04 (OWASP's own README and the resource page's JSON-LD `datePublished` of `2026-08-04T05:50:36+00:00`; the resource page body and some secondary sources show "August 3", a US-timezone artifact of the same timestamp). The ten names, ranks and codes in CONTEXT.md and `.planning/research/FEATURES.md` are now confirmed against a PRIMARY source, not just secondary sources: the official OWASP project repo's `2026/final/` directory contains one canonical markdown file per item, a Preface stating the 75%/25% methodology, and an official rank-migration figure that names every 2025 predecessor. This upgrades the earlier MEDIUM-confidence list to HIGH.

The one significant surprise for the plan is where per-item content lives. The guessed per-item URL pattern (`genai.owasp.org/llmrisk/llm0X2026-...`, recorded in STATE.md) does not exist: every variant tested returns HTTP 404. The real site pattern `genai.owasp.org/llm-top-10-2026/llm0X26/` returns HTTP 200 but those pages are WordPress taxonomy-archive pages listing unrelated vendor blog posts (LLM06:26 renders "can't find what you're looking for"), so they are NOT per-item risk pages and must not be cited as such. Also, the live `genai.owasp.org/llm-top-10/` index still lists the 2025 edition as of 2026-10-02. The authoritative per-item text is the markdown in the official GenAI-Security-Project GitHub repo, which OWASP's own publication page and README designate as the "canonical Markdown source". D-12's "own genai.owasp.org per-item URL" therefore cannot be satisfied literally; Open Question 1 gives the recommended resolution (cite the pinned GitHub per-item files, confidence `verified`, and the genai.owasp.org 2026 resource page as the index).

The sweep itself is small and fully inventoried: 39 LLM-code occurrences across 7 files under `skills/`, no occurrences anywhere else in the repo outside `.planning/`. One additional 2025-coded artifact not in CONTEXT's list will survive the roadmap grep but should be fixed: the `_indexes.llm_top10_2025` key in `owasp-urls.json` (and its URL, which points at the still-2025 index).

**Primary recommendation:** Write `llm.md` from the ten official `2026/final/LLM0X_*.md` files (paraphrased, not copied, see Pitfall 5) pinned to repo commit `9253e38ade58e959b531c0c5c9a4842272c9cd0e`; point `_indexes` and the banner at `https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/`; remap every other citation by topic using the table below; verify with the grep/compile/JSON-parse commands in Validation Architecture.

## Architectural Responsibility Map

This is a documentation/reference-content phase, not a multi-tier application. Tiers map to the skill's own layers (from `.claude/CLAUDE.md` Architecture).

| Capability | Primary Tier | Secondary Tier | Rationale |
|------------|-------------|----------------|-----------|
| Category IDs/names/rank, per-item guidance | Reference layer (`references/llm.md`) | - | Canonical lookup index; everything else points at it |
| Code-to-URL resolution for citations | Reference layer (`references/owasp-urls.json`) | SKILL.md instruction (line ~175) | SKILL.md tells auditors to resolve each cited code through this map, so every code any other file can emit must exist as a key |
| Scanner rule codes | Scanning layer (`scripts/quick_scan.py`) | owasp-urls.json | Emitted `standard` strings must be resolvable keys (`LLM01:2026`, `LLM10:2026`) |
| AG##->LLM crosswalk | Reference layer (`references/agentic.md`) | llm.md | Legacy-translation table; code change only (D-03) |
| Example code labelling | Example layer (`assets/examples/prompt-injection.txt`, `vulnerable-patterns.md` index row) | llm.md | Section headers and index row cite codes by value |
| Edition prose in SKILL.md/README/SKILL-STRUCTURE | Prose-restating chain | - | OUT OF SCOPE here (Phase 10), except the one SKILL.md example (D-04) |

## Confirmed 2026 List (names, ranks, codes)

[VERIFIED: github.com/GenAI-Security-Project/GenAI-LLM-Top10 README.md, read via `gh api` 2026-10-02] verbatim list from OWASP's own repo README, "OWASP GenAI LLM Top 10 2026":

```
1. **LLM01:2026 Prompt Injection**
2. **LLM02:2026 Sensitive Information Disclosure**
3. **LLM03:2026 Excessive Agency**
4. **LLM04:2026 Supply Chain**
5. **LLM05:2026 Data and Model Poisoning**
6. **LLM06:2026 Unbounded Consumption**
7. **LLM07:2026 Misinformation**
8. **LLM08:2026 Hidden Context Exposure**
9. **LLM09:2026 Vector and Embedding Weaknesses**
10. **LLM10:2026 Improper Output Handling**
```

Each of the ten per-item files opens with a header matching this list exactly, e.g. `## LLM08:2026 Hidden Context Exposure` [VERIFIED: 2026/final/LLM08_HiddenContextExposure.md:1], `## LLM10:2026 Improper Output Handling` [VERIFIED: 2026/final/LLM10_ImproperOutputHandling.md:1]. The list also matches the official release overview `2026/README.md` ("Status: Published", "Release date: August 4, 2026") and the independent secondary corroboration already in FEATURES.md (Cloud Security Alliance research note, github.io crosswalk).

Index-style titles to use in `llm.md` headers and `owasp-urls.json` `title` fields (identical to 2025 titles except LLM08): Prompt Injection / Sensitive Information Disclosure / Excessive Agency / Supply Chain / Data and Model Poisoning / Unbounded Consumption / Misinformation / Hidden Context Exposure / Vector and Embedding Weaknesses / Improper Output Handling.

### 2025 -> 2026 predecessor map (for the D-05/D-06 appendix)

[VERIFIED: official figure `2026/final/report/images/OWASP LLM Top10 2025-2026 Bump Chart.png`, viewed this session; title "OWASP GenAI/LLM Top 10 (2025 -> 2026): Rank Migration Bump Chart", footnote "Dashed red: System Prompt Leakage (2025) evolves into Hidden Context Exposure (2026)"]. Preface text corroborates six rows [VERIFIED: 2026/final/LLM00_Preface.md:21].

| 2026 | 2026 Title | 2025 predecessor (name + old rank, NO code string) | Move | Status | Where OWASP states it |
|------|-----------|-----------------------------------------------------|------|--------|-----------------------|
| LLM01:2026 | Prompt Injection | 2025 #1: Prompt Injection | unchanged | OWASP-stated | Preface ("held the top spot") + Figure 1 |
| LLM02:2026 | Sensitive Information Disclosure | 2025 #2: Sensitive Information Disclosure | unchanged | OWASP-stated | Preface ("held second") + Figure 1 |
| LLM03:2026 | Excessive Agency | 2025 #6: Excessive Agency | up 3 | OWASP-stated | Preface ("climbed to third") + Figure 1 |
| LLM04:2026 | Supply Chain | 2025 #3: Supply Chain | down 1 | OWASP-stated | Figure 1 (arrow 3 -> 4) |
| LLM05:2026 | Data and Model Poisoning | 2025 #4: Data and Model Poisoning | down 1 | OWASP-stated | Figure 1 (arrow 4 -> 5) |
| LLM06:2026 | Unbounded Consumption | 2025 #10: Unbounded Consumption | up 4 | OWASP-stated | Preface ("rose four places") + Figure 1 |
| LLM07:2026 | Misinformation | 2025 #9: Misinformation | up 2 | OWASP-stated | Figure 1 (arrow 9 -> 7) |
| LLM08:2026 | Hidden Context Exposure | 2025 #7: System Prompt Leakage (renamed and re-scoped) | down 1, renamed | OWASP-stated | Preface ("What used to be System Prompt Leakage is now Hidden Context Exposure") + Figure 1 dashed red |
| LLM09:2026 | Vector and Embedding Weaknesses | 2025 #8: Vector and Embedding Weaknesses | down 1 | OWASP-stated | Figure 1 (arrow 8 -> 9) |
| LLM10:2026 | Improper Output Handling | 2025 #5: Improper Output Handling | down 5 | OWASP-stated | Preface ("fell the furthest, from fifth to tenth") + Figure 1 |

All ten rows qualify as `OWASP-stated`; none need `repo-inferred`. In the Note column, say whether the evidence is Preface text or Figure 1 only (four rows are Figure-1-only). The column should still exist (D-06). Rank math in the "Move" column: "up/down" counts are computed from the two ranks and agree with the Cloud Security Alliance table already quoted in FEATURES.md.

## Edition Banner Facts (LLM-04)

| Banner element | Value | Provenance |
|----------------|-------|------------|
| Edition | OWASP GenAI LLM Top 10 2026 (Top 10 for LLM Applications) | [VERIFIED: GitHub README "Current release: 2026"] |
| Publish date | **2026-08-04** (README, `2026/README.md` "Release date: August 4, 2026", resource-page JSON-LD `datePublished":"2026-08-04T05:50:36+00:00"`). Resource-page body text and CSA note say "August 3, 2026" | [VERIFIED: resource page HTML + README]. Recommend writing `2026-08-04` and, if desired, a parenthetical "(shown as August 3 in US time zones on the resource page)". Resolves CONTEXT D-10's "08-03/04, re-confirm at fetch". |
| Official genai.owasp.org URL | `https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/` (HTTP 200 on 2026-10-02) | [VERIFIED: curl + WebFetch] |
| Do NOT use as the 2026 index | `https://genai.owasp.org/llm-top-10/` still renders the 2025 list (LLM01:2025..LLM10:2025, "Publication Date: March 12, 2025") on 2026-10-02 | [VERIFIED: WebFetch + curl of idx page] |
| Canonical source | `https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/tree/main/2026/final` (OWASP's README: "official source repository"; resource page links to it) | [VERIFIED: README] |
| Optional archival ID | DOI `10.5281/zenodo.22109014` (resolves, HTTP 200) | [VERIFIED: curl; README badge + `CITATION.cff` commit `9253e38`] |
| Retrieval date | 2026-10-02 (the day research fetched; plan/execute should re-stamp with the day each URL is actually fetched/re-checked) | - |
| Methodology | "The community vote carries three-quarters of the weight. The incident data covers the remaining quarter." Corpus: 7,714 incidents from "public vulnerability databases and an AI-harm database", of which 6,639 "carried enough detail to sort" | [VERIFIED: 2026/final/LLM00_Preface.md:5,13] |
| Methodology (third-party echo) | "weighted community voting at roughly 75% and incident evidence at 25%" | [CITED: labs.cloudsecurityalliance.org research note] |

Suggested banner shape (paraphrase, keep short): edition + publish date; Index URL; Canonical per-item source URL and pinned commit; "Scoring: hybrid, ~75% practitioner vote / ~25% real-incident data (7,714 incidents collected, 6,639 classified)"; retrieval date; one sentence noting that genai.owasp.org's `/llm-top-10/` page still showed 2025 on the retrieval date so the resource page and GitHub source were used. This replaces the current "2025 confirmed current / no 2026 edition found" text entirely.

## Per-Item Source Digest (LLM-02)

Source for every item below: OWASP project repo, path `2026/final/<file>`, fetched with `gh api` from `main` at HEAD `9253e38ade58e959b531c0c5c9a4842272c9cd0e` (committed 2026-08-26, "Add CITATION.cff and the 2026 Zenodo DOI (#124)"). The most recent commit touching `2026/final/` is `7e144e05142b2105faa1603178a1163a2a34df24` (2026-07-17, "LLM10:2026 Improper Output Handling: RC1 review fixes (#110)") [VERIFIED: gh api commits]. All tags below are [VERIFIED: the named file, read in full this session].

Structure note: official items have Description / Common Examples of Risk / Prevention and Mitigation / Attack Scenarios. The repo's per-item format (Source line, summary, **Detection signals**, **Mitigations**) is a repo construct. "Detection signals" are the grep-able code/config smells derived from Common Examples; there is no official "detection" section. Keep that framing; do not claim OWASP wrote the detection bullets.

Items are listed in 2026 rank order (the order `llm.md` must use). "2025 body" refers to the current `llm.md` content.

### LLM01:2026 Prompt Injection  (file `LLM01_PromptInjection.md`)
- **Changed from 2025:** now covers cross-modal (image/audio/video) injection, tool output, memory/RAG corpus persistence, trusted-surface indirect injection via MCP, invisible-Unicode smuggling, encoded/low-resource-language payloads. Officially states "no reliable prevention mechanism exists today"; defense is "architectural rather than interceptive".
- **Keep (still supported):** direct concatenation `f"...{user_input}..."` signal; flat single prompt; RAG/tool output in the system trust zone; role-separated `messages` snippet (official #6 structurally separate channel, with the caveat that it reduces non-adaptive attacks only); retrieved-content fence snippet (same #6 caveat); human confirmation for side-effect tool calls (official #7).
- **Rewrite:** "Red-team with adversarial strings from public corpora" -> test against adaptive attackers who have read the defense; static results are misleading (official #11, AgentDojo/JailbreakBench baselines). Drop any implication that role separation "solves" injection.
- **Add:** strip tag-block U+E0000-E007F, variation selectors U+FE00-FE0F, zero-width U+200B/200C/200D/2060 at ingest and render (#5); schema-validate model output in application code, not with a second LLM (#2); credentials/state-change in app code behind a deterministic policy engine (#4); modality-boundary filtering (#3); agent memory writes are privileged (#9); pin/sign/verify MCP servers and tool packages (#10; cross-ref LLM04:2026 and ASI04); Rule of Two / "lethal trifecta" capability budgeting (#8); markdown-image URL exfiltration signal.
- **Cross-refs inside entry:** LLM02:2026, LLM03:2026, LLM04:2026, LLM10:2026, ASI04 (all resolve in this repo).

### LLM02:2026 Sensitive Information Disclosure  (file `LLM02_SensitiveInformationDisclosure.md`)
- **Changed:** disclosure surfaces broadened beyond final answer to tool-call args, reasoning traces, retrieved chunks, logs, telemetry, embeddings, and side channels (timing, token length, logprobs, cache-hit). Four lifecycle phases (training/inference/pipeline/observation). Mitigations are tiered (Tier 1 foundational, Tier 2 hardening, Tier 3 advanced).
- **Keep:** fine-tune data with unscrubbed PII; chat history without per-user segmentation; plaintext response logging to shared observability; no DLP scan on outputs; per-tenant RAG isolation; redact before logging and before returning; `redact()` regex snippet.
- **Rewrite:** the regex-only redaction advice. Official #5: "Sanitize with classifiers, not regex alone... regex fails on encoded and cross-lingual output". Keep the snippet only as a floor, with that caveat. Per-tenant isolation now framed as "authorize before retrieval", enforced inside the index query (#3).
- **Add (as signals):** reasoning traces/tool args logged verbatim to shared APM; secrets in system prompts (#4); logprobs/confidence exposed on prod endpoints (#10); auto-context/full-record appends (#2); no per-user query budget (#6). Mitigations: Tier 1 list plus short mentions of Tier 2/3 (DP-SGD, side-channel padding, verifiable erasure) without detail. Cross-ref LLM09:2026 for embedding-inversion mechanics.

### LLM03:2026 Excessive Agency  (file `LLM03_ExcessiveAgency.md`)  [was 2025 #6]
- **Changed:** now explicitly maps to ASI02 Tool Misuse, ASI03 Identity & Privilege Abuse, ASI08 Cascading Failures; adds "Execute tools in user's context" (preserve original user authorization across multi-agent chains), "Complete mediation" with graduated enforcement (audit/warn/block/escalate), and circuit-breaker rate limiting. Three root causes unchanged: excessive functionality, permissions, autonomy.
- **Keep:** long-lived admin/service token signal; open-ended primitives (`run_shell`, any-URL fetch); no per-tool argument allowlist; no human approval on destructive actions; `ALLOWED_TOOLS`/`dispatch` snippet (supports official #3 and #7); scope creds to minimum; confirm irreversible effects; prefer narrow typed tools.
- **Add:** tools run under a generic privileged identity rather than the end user's OAuth scope (#5); dev-trial tools left registered (Common Example 2); authorization decided by the LLM rather than a policy decision point (#7); no per-tool invocation thresholds or circuit breakers (#9); no tool-use logging/monitoring (#8). Note explicit scope boundary: sanitizing inputs/outputs is not a root control here (see LLM01:2026, LLM10:2026).

### LLM04:2026 Supply Chain  (file `LLM04_SupplyChain.md`)  [was 2025 #3]
- **Changed:** artifact provenance and conversion/merge/quantization workflows are first-class surfaces; adds slopsquatting (hallucinated package names pre-registered by attackers), model namespace reuse, scanner/safe-loader bypass (pickle, `torch.load` weights_only CVE-2025-32434 per the file), computational-graph backdoors in "safe" formats like ONNX, on-device models, compromised model-build CI/CD. Signing "proves integrity and origin, not safety".
- **Keep:** models pulled by mutable tag vs immutable digest; no AIBOM; registry downloads with no signature verification; no provenance for LoRA adapters; pin by SHA-256 and verify signatures (Sigstore); AIBOM per deployment; allowlist registry hosts.
- **Rewrite:** "Sigstore where available" -> OpenSSF Model Signing + transparency log, but state signing is not a safety guarantee; pair with immutable refs, release gates (SLSA), behavioral eval. Reframe "AIBOM" to SBOM extended with ML-BOM/AIBOM (CycloneDX ML-BOM, OWASP AIBOM project).
- **Add:** `Author/ModelName` identifier-only references (namespace reuse); `pickle`/`torch.load` without weights_only on third-party files; conversion/merge services treated as high-risk promotion points; adapters merged without review; AI-suggested dependencies not verified before install (cross-ref LLM07:2026). Cross-refs: LLM05:2026, ASI04, AML.T0010.

### LLM05:2026 Data and Model Poisoning  (file `LLM05_DataModelPoisoning.md`)  [was 2025 #4]
- **Changed:** poisoning "can occur anywhere data is ingested, transformed, retrieved, or reused"; absorbs fine-tuning subversion (refusal-erosion) and inference artifacts (chat templates, tokenizer configs, LoRA/PEFT, quantization artifacts) as poisoning vectors; low-volume backdoors (as few as 250 documents, 600M-13B parameters, Souly et al. 2025 per the file); sleeper-agent persistence through safety training (Hubinger et al. 2024).
- **Keep:** unreviewed user-contributed fine-tune data; no canary/backdoor probes in evals; embedding index auto-rebuilt from untrusted crawl; curated backdoor-trigger eval every release; sign and version datasets and compare hashes; segregate training data by source/reputation.
- **Rewrite:** the 2025 line "2025 pairs data and model poisoning" is obsolete. Replace with the 2026 scope sentence. Evals: "do not assume safety alignment removes backdoors; dedicated trigger-probing after every alignment cycle".
- **Add:** automated retraining/feedback loops without validation or rate limits (#9); chat template/tokenizer config changes unreviewed (#12); DVC/data version control for rollback (#8); RAG trust boundaries and source scoring (#3). Boundary: runtime retrieved-content instructions are LLM01:2026; embedding-geometry attacks are LLM09:2026.

### LLM06:2026 Unbounded Consumption  (file `LLM06_UnboundedConsumption.md`)  [was 2025 #10]
- **Changed:** cost asymmetry framing; denial of wallet; reasoning/thinking-token exhaustion, multimodal token inflation, sponge/adversarial-perturbation inputs, model extraction/distillation theft, inference-server exploitation (vLLM, TensorRT-LLM, SGLang, Triton, Ollama), agent-tool fan-out, growing agentic context. "Traditional request-rate limiting alone is no longer sufficient": token-aware limits, hard spending caps, agent circuit breakers.
- **Keep:** no per-request `max_tokens` or per-user limit; agent loop with no iteration cap; unbounded input before tokenization; no spend alert; `MAX_ITERS` loop snippet (supports #9); cache deterministic prompts; per-session budgets.
- **Rewrite:** "wire per-user spend to paging alerts" -> official #2 says caps must be non-overridable enforcement that halts inference, not alert thresholds that fast workloads outpace. Rate limiting beyond req/s: tokens-per-minute/day and estimated cost, with pre-flight token estimation (#1).
- **Add:** reasoning/extended-thinking budgets unbounded; logprobs/logits exposed (extraction); no step/recursion/time/cost ceilings on agent runs and no state hashing for loops (#9); no baseline for tool-call volume (#8); unauthenticated inference endpoints or deserialization/special-token passthrough on serving stacks (#10). Boundary: side-channel extraction via timing is LLM02:2026.

### LLM07:2026 Misinformation  (file `LLM07_Misinformation.md`)  [was 2025 #9]
- **Changed:** reframed from "plausible but false content" to a system-level failure: incorrect/incomplete/unsupported output that drives a decision, workflow, or agent action; overreliance embedded in agent design; cross-agent propagation; fabricated task completion. Scope boundaries stated: unsafe execution of generated code is LLM10:2026; hallucinated-package registration is LLM04:2026.
- **Keep:** no grounding step for factual claims; installing suggested packages without review (but now cross-ref LLM04:2026); no confidence/citation metadata shown; ground answers in retrieved docs with citations; evaluator/rule pass for unsourced claims.
- **Add:** "claim-check-act" separation of generation from execution (#2); validate tool-call arguments/preconditions/current state before execution (#3); verification signals, not just model confidence (#4); approval for high-impact actions (#5); structured outputs with mandatory fields to catch omissions (#6); log claims/evidence/outcomes (#8); agents trusting another agent's state claim without verification (Scenario 6).
- The 2025 "verify package names against a registry allowlist before pip/npm install" is still valid; keep it, but label it as the LLM04:2026 control.

### LLM08:2026 Hidden Context Exposure  (file `LLM08_HiddenContextExposure.md`)  [was 2025 #7 System Prompt Leakage]
- **First paragraph per D-09 must note:** renamed from "System Prompt Leakage" in the 2025 edition; scope broadened from the system prompt to all hidden, non-user-facing context: developer instructions, retrieved policy text (RAG knowledge bases, configuration stores, user-profile services), tool and function schemas, and other assembled context.
- **Official stance to state:** "design under the assumption that hidden context is discoverable and that any contents of the context should not be considered a secret" ("Practitioners should design under the assumption..."). Hidden context is not a security boundary for authorization, privilege separation, policy enforcement or content filtering. Severity scale: informational / medium / high / critical depending on what is placed there.
- **Keep:** API keys, DB URLs, flags embedded in prompt strings; authorization logic written in prompt text; secrets in env/tool config not in prompts; authorization outside the model (policy engine); "repeat your instructions" probe tests (note: official text does not prescribe probes; keep only as repo-practical advice, or drop the claim that OWASP recommends it).
- **Add:** tool/function schemas and role requirements (e.g. MCP tool descriptions naming required roles) treated as disclosed; refusal/safety logic and output-format/validation rules written in prompts (attackers use them to evade refusals and craft schema-conformant malicious output); guardrails implemented only in prompt text rather than deterministic external systems; auth bounds checks delegated to the LLM. Mitigations are the official three: no sensitive data in hidden context; deterministic guardrails/validation outside the model; authorization enforced independently of the LLM (separate by authorization context).
- **Explicit non-scope (official):** regulated user/training data leakage (LLM02:2026); agentic amplifications such as persistent memory, inter-agent channels (Agentic Top 10); generic appsec issues like server-side log leakage or client bundle inspection.
- **Amplifies:** LLM01:2026, LLM02:2026, LLM03:2026, LLM10:2026 (official bullet list).

### LLM09:2026 Vector and Embedding Weaknesses  (file `LLM09_VectorAndEmbeddingWeaknesses.md`)  [was 2025 #8]
- **Changed:** the entry is now about weaknesses that exploit embedding geometry and similarity search, distinct from prompt injection ("poisoning makes the system wrong, inversion makes it leak, jamming makes it silent, and access-control failure makes it indiscriminate"). Seven risks: cross-tenant leakage via shared similarity search, embedding inversion (zero-shot; "embeddings-only is not a safe harbor"), retrieval-time poisoning (AML.T0070), retrieval jamming (blocker document), membership inference via scores, semantic-cache/dedup poisoning, multimodal embedding poisoning. Scope covers vector-backed agent memory and semantic caches too; vectorless retrieval has no LLM09 surface.
- **Keep:** single index shared across tenants with filter-only isolation (now stronger: official says the access-control decision after search is itself the leak); missing owner/acl chunk metadata; unauthenticated upsert; embeddings loaded from disk without integrity check; per-tenant namespaces; filter retrieved chunks by user authorization.
- **Rewrite:** "enforce access control at the vector store layer, not just the application query" -> tenant scoping inside the index query, validated server-side; client-supplied scope "is a suggestion, not a control"; chunk-level ACLs.
- **Add:** raw similarity scores returned to clients (membership oracle); vector DB backups/exports not treated at source-document sensitivity; mixed-trust content in one index; embedding-model rotation without re-embedding; embedding-API keys unprotected; no provenance/trust-tier metadata per embedding; no ingest-time normalization (zero-width, white-on-white, homoglyphs); semantic cache thresholds. Cross-refs: LLM01:2026, LLM04:2026, LLM05:2026, ASI06 Memory & Context Poisoning (resolves in repo as "Memory & Context Poisoning").

### LLM10:2026 Improper Output Handling  (file `LLM10_ImproperOutputHandling.md`)  [was 2025 #5]
- **Changed:** adds two sink classes: terminals/log viewers/IDE panes that interpret control sequences (ANSI/OSC 52 clipboard hijack), and client renderers that auto-fetch external resources named in model output (Markdown images, link previews, iframes) enabling exfiltration; adds insecure generated code auto-deployed without review (Scenario 6; Preface says the entry "now spans the insecure code that assistants generate at scale"); adds CSRF alongside XSS/SSRF/RCE. Scope line: sanitizing inputs is LLM01:2026; incorrect-but-safe outputs are LLM07:2026. The "Renamed from Insecure Output Handling" note from 2025 can stay as history.
- **Keep:** `exec`/`eval`/`shell=True` fed from model output; `innerHTML = llm_output`; text-to-SQL by string formatting; output as filesystem path; parameterized-SQL snippet; schema-validate output (pydantic/JSON Schema); HTML sanitizer (DOMPurify, bleach); never `eval`/`exec`.
- **Add:** auto-rendering of Markdown images/link previews (restrict to origin allowlist or server-side proxy stripping query params, #9); control characters (ANSI, BEL, OSC, backspace, CR) written to terminals/logs unneutralized (#8); no CSP (#6); context-specific output encoding (#4); LLM output used in email templates; no monitoring of unusual outputs (#7). Treat the model as a zero-trust user (#1).

## Citation Inventory (LLM-03, complete)

Method: `grep -rnE 'LLM(0[0-9]|10)' -I .` excluding `.planning`, `.git`, `.gsd` returned 39 lines, ALL under `skills/owasp-security-audit/`. No hits in README.md, docs/, scripts/, CONTRIBUTING.md, install.sh, or `skills/secure-coding-practices/` [VERIFIED: grep run this session; the root `owasp-comprehensive-security-skills.md` named in CLAUDE.md does not exist at this commit; `ls` of repo root shows only CONTRIBUTING.md LICENSE README.md docs install.sh scripts skills]. Every code below was read via `sed`/`grep -n` this session.

| # | File (under `skills/owasp-security-audit/`) | Line(s) | Current text | New text (topic remap, D-01/D-02) |
|---|------|--------|---------|---------|
| 1 | `references/llm.md` | 1 | `# OWASP LLM Top 10 (2025)` | `# OWASP LLM Top 10 (2026)` |
| 1 | `references/llm.md` | 11-19 | Source/edition-verification block | Replace entirely (see Edition Banner Facts) |
| 1 | `references/llm.md` | 23,60,88,111,132,160,190,216,240,262 | headers LLM01..LLM10:2025 in 2025 order | Ten headers in 2026 rank order: see Confirmed 2026 List. Whole body rewritten per Per-Item Digest. Append crosswalk appendix (D-05). |
| 2 | `scripts/quick_scan.py` | 171 | `("llm-prompt-fstring", "LLM01",` | `"LLM01:2026"` |
| 2 | `scripts/quick_scan.py` | 176 | `("llm-exec-on-output", "LLM05",` | `"LLM10:2026"` (exec/eval on model output = Improper Output Handling) |
| 3 | `references/owasp-urls.json` | 51-60 | ten `LLM0x:2025` entries | Delete; add `LLM01:2026`..`LLM10:2026` (see schema below) |
| 3 | `references/owasp-urls.json` | 10 | `"llm_top10_2025": "https://genai.owasp.org/llm-top-10/"` | Rename key to `llm_top10_2026`, value `https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/`. NOT in CONTEXT's list and NOT caught by the roadmap grep; it still points at a page that shows 2025. Recommend including. |
| 4 | `references/agentic.md` | 29 | `` (and `LLM01`-`LLM10` for`` | `` (and `LLM01:2026`-`LLM10:2026` for`` |
| 4 | `references/agentic.md` | 254 | `AG01 ... \| LLM01 Prompt Injection; related ASI01` | `LLM01:2026 Prompt Injection; related ASI01` |
| 4 | `references/agentic.md` | 255 | `AG02 ... Folded into LLM01 / LLM05` | `Folded into LLM01:2026 / LLM10:2026` |
| 4 | `references/agentic.md` | 256 | `AG03 ... LLM05 Improper Output Handling` | `LLM10:2026 Improper Output Handling` |
| 4 | `references/agentic.md` | 257 | `AG04 ... LLM04 Data and Model Poisoning` | `LLM05:2026 Data and Model Poisoning` |
| 4 | `references/agentic.md` | 258 | `AG05 ... LLM10 Unbounded Consumption` | `LLM06:2026 Unbounded Consumption` |
| 4 | `references/agentic.md` | 259 | `AG06 ... LLM06 Excessive Agency; ASI02; ASI03` | `LLM03:2026 Excessive Agency; ASI02; ASI03` |
| 4 | `references/agentic.md` | 260 | `AG07 ... LLM02 Sensitive Information Disclosure` | `LLM02:2026 Sensitive Information Disclosure` |
| 4 | `references/agentic.md` | 261 | `AG08 ... LLM06 Excessive Agency` | `LLM03:2026 Excessive Agency` |
| 4 | `references/agentic.md` | 262 | `AG09 ... Not OWASP LLM/Agentic. Closest: web A09` | no LLM code; leave |
| 4 | `references/agentic.md` | 263 | `AG10 ... LLM03 Supply Chain; ASI04` | `LLM04:2026 Supply Chain; ASI04` |
| 4 | `references/agentic.md` | ~267-270 | prose "resolve to `LLM0X` codes in `references/llm.md`" | Generic placeholder, not a stale code; optionally write `LLM0X:2026`. Judgment call for the planner (D-01 says bare `LLM0x` is no longer used). |
| 5 | `references/vulnerable-patterns.md` | 25 | `\| Python \| LLM01/LLM05/LLM06/LLM10 \|` | `LLM01:2026/LLM10:2026/LLM03:2026/LLM06:2026` (order follows D-02 literal; keep table column width tidy) |
| 6 | `assets/examples/prompt-injection.txt` | 1 | `# OWASP LLM Top 10: Prompt Injection & ...` | no edition string; fine |
| 6 | `assets/examples/prompt-injection.txt` | 5 | `Status: Final - verified against OWASP LLM Top 10 (2025) and Agentic Apps Top 10 (2026)` | Not matched by the Phase 7 grep but is a 2025 LLM edition claim in a file this phase already edits. Recommend `(2026)`. |
| 6 | `assets/examples/prompt-injection.txt` | 8 | `## LLM01:2025 Prompt Injection - Direct and Indirect Attacks` | `## LLM01:2026 ...` |
| 6 | `assets/examples/prompt-injection.txt` | 81 | `## LLM05:2025 Improper Output Handling - Data Leakage` | `## LLM10:2026 Improper Output Handling - Data Leakage` (see Open Question 2) |
| 6 | `assets/examples/prompt-injection.txt` | 132 | `## LLM06:2025 Excessive Agency - Unauthorized Plugin/Tool Access (see also ASI02..., ASI03...)` | `## LLM03:2026 Excessive Agency - ...` |
| 6 | `assets/examples/prompt-injection.txt` | 215 | `## LLM10:2025 Unbounded Consumption - Token Exhaustion / Denial of Service` | `## LLM06:2026 Unbounded Consumption - ...` |
| 7 | `SKILL.md` | 175 | `` `A01`, `API2:2023`, `LLM05:2025`, `` | `` `LLM10:2026` `` (LLM05:2025 was Improper Output Handling; topic-correct 2026 code is LLM10:2026) |

**Not to touch in Phase 7 (prose, Phase 10 / SWEEP-02):** `SKILL.md:3` (frontmatter description) and `SKILL.md:395` ("OWASP LLM Top 10 (2025)"), `README.md:45` and `:172`, `docs/SKILL-STRUCTURE.md:41`. `SKILL.md:395` will say 2025 while `llm.md` says 2026 until Phase 10; this transient mismatch is accepted by D-04. `skills/secure-coding-practices/references/owasp-urls.json:55` has an unversioned `llm_top_10` project link with no code or edition: no change needed.

**Tooling checked:** `scripts/lint_skill_md.py` and `scripts/check_version_drift.py` contain no LLM/owasp-urls references (grep, zero hits), so they neither validate nor break on this phase.

## Standard Stack

No external packages are installed or recommended. This phase edits Markdown, one JSON file, one `.txt`, one Python regex table.

| Tool | Version | Purpose | Why |
|------|---------|---------|-----|
| python3 | present (used for `py_compile` this session) | `python3 -m py_compile` on `quick_scan.py`; `json.load` on `owasp-urls.json` | Repo convention: "Syntax validation via `python3 -m py_compile`" (CLAUDE.md Conventions) |
| grep | system | roadmap criterion #3 check | Success criterion is literally a grep |
| gh CLI | present | re-fetch official source at execution time if retrieval date must be re-stamped | Used for this research; no auth beyond default needed for public repo |

### Alternatives Considered
| Instead of | Could Use | Tradeoff |
|------------|-----------|----------|
| GitHub per-item markdown as the source | genai.owasp.org PDF | The "Get the publication" download is gated (`/download/56857/` redirects 302 to `/no-access/download-id/56857/`), so it is not a stable fetchable citation URL [VERIFIED: curl -I]. GitHub markdown is the official canonical source and is fetchable. |
| Pin to commit SHA in URLs | link to `main` | A SHA pin guarantees the cited text does not drift; `main` URLs are friendlier but can change after errata. Recommend SHA pin in `llm.md` Source lines and `owasp-urls.json`. |

**Package Legitimacy Audit:** Not applicable. No external packages are installed in this phase. Packages removed (SLOP): none. Packages flagged (SUS): none.

## Architecture Patterns

### Data-flow of a cited code (what the sweep must keep consistent)

```
 prompt/LLM code under review
        |
        v
 SKILL.md routing table ----> references/llm.md  (headers LLM0x:2026, per-item guidance)
        |                          ^
        |                          | cross-refs by code (LLM01:2026 ...)
        v                          |
 scripts/quick_scan.py  --emits--> "LLM01:2026" / "LLM10:2026"   (standard field)
        |
        v
 auditor report cites code --> SKILL.md line ~175: "resolve each code via references/owasp-urls.json"
        |                              |
        |                              v
        |                     owasp-urls.json key "LLM10:2026" -> {title, edition "2026", url, retrieval_date, confidence}
        v
 legacy translation: agentic.md AG## table --> LLM0x:2026   ;  examples/vulnerable-patterns index row --> prompt-injection.txt headers
```

Invariant: every `LLM0x:2026` string emitted or cited anywhere must exist as a key in `owasp-urls.json`, and its title must equal the title in the matching `llm.md` header.

### Recommended per-item shape in `llm.md` (unchanged from 2025 file)
```
## LLM0X:2026 - <Title>

Source: <per-item official URL>

<1 paragraph summary; paraphrased>

**Detection signals**
- ...

**Mitigations**
```python
<snippet only where one exists and is still supported>
```
- ...
```
Header punctuation: the 2025 file uses an em dash (`## LLM01:2025 — Prompt Injection`). Keep the same separator so `grep '^## LLM'` style checks stay uniform. Use the same escape for the dash the file already uses.

### `owasp-urls.json` entry schema (existing, keep)
[VERIFIED: skills/owasp-security-audit/references/owasp-urls.json lines 51-60 and `_meta`] Existing line shape and the only two confidence labels in use (52 `verified`, 8 `index-fallback`):
```json
"LLM01:2025": {"title": "Prompt Injection", "edition": "2025", "url": "https://genai.owasp.org/llmrisk/llm01-prompt-injection/", "retrieval_date": "2026-07-22", "confidence": "verified"},
```
New entry shape: `"LLM08:2026": {"title": "Hidden Context Exposure", "edition": "2026", "url": "<per-item official URL>", "retrieval_date": "<fetch day>", "confidence": "verified"},`.

IMPORTANT correction to CONTEXT.md D-12: it names a confidence label `index-only`. The label that actually exists in this file is `index-fallback` (8 uses; CONTEXT also says "Exact confidence label spelling ... consistent with labels already in owasp-urls.json" under Claude's Discretion). Use `index-fallback` if any entry ends up on the index URL. With the recommendation below, no LLM entry should need it. Also update `_meta.confidence` text only if it names LLM; it currently does not.

### Anti-Patterns to Avoid
- **Relabeling the 2025 body:** the 2025 `LLM07` "System Prompt Leakage" body kept under an "LLM08:2026 Hidden Context Exposure" header fails LLM-02 and D-09. Every entry needs 2026-specific additions listed above.
- **Index-shift remap:** do not map LLM03->LLM04 by +1 as a rule. The shifts are topic moves (see predecessor table); LLM06 old->LLM03 new is -3, LLM10 old->LLM06 new is -4.
- **Citing the `llm-top-10-2026/llm0X26/` pages as per-item sources:** they are taxonomy archives of vendor posts.
- **Leaving a bare `LLM0x` anywhere under `skills/`:** after the sweep, only the `:2026` form should exist (see Validation check V3).

## Don't Hand-Roll

| Problem | Don't Build | Use Instead | Why |
|---------|-------------|-------------|-----|
| Category names/ranks | Re-deriving from secondary blogs | The OWASP repo README + `2026/final/*.md` headers | Primary source is available and agrees with all secondary sources |
| 2025->2026 predecessor map | Inferring from topic similarity | OWASP's Figure 1 bump chart + Preface | All ten rows are officially stated (no `repo-inferred` needed) |
| Key/ID validation | Manual eyeballing | A 10-line python check that every `LLMxx:2026` string under `skills/` is a key in `owasp-urls.json` (see Validation) | The invariant is mechanical and no repo script enforces it |
| Mitigation text | Inventing "best practices" | Official Prevention and Mitigation lists, paraphrased | Per project constraint "every OWASP ... control ID must be verified against official OWASP sources" |

**Key insight:** this phase is a fidelity task, not a design task. The risk is drift between the ten per-item files and the ~39 citation sites, not technical complexity.

## Runtime State Inventory

Not a rename/migration of runtime systems; it is a content-edition refresh of static Markdown/JSON. For completeness, categories answered explicitly:

| Category | Items Found | Action Required |
|----------|-------------|------------------|
| Stored data | None. The skill is stateless (CLAUDE.md "No persistent state"). | None |
| Live service config | None. | None |
| OS-registered state | None. `install.sh` symlinks the skills directory; symlinked content updates in place. | None |
| Secrets/env vars | None. | None |
| Build artifacts / installed packages | Possible stale installed copies of the skill in users' `~/.claude/skills` if installed by copy rather than symlink (not verifiable here). Also `docs/SKILL-STRUCTURE.md` is a mirror of SKILL.md frontmatter (Phase 10). | None for Phase 7 |

## Common Pitfalls

### Pitfall 1: Citing a per-item URL that does not exist or is not a per-item page
**What goes wrong:** Using STATE.md's `genai.owasp.org/llmrisk/llm0X2026-...` pattern yields HTTP 404 for all tested variants (`llm012026-prompt-injection`, `llm022026-sensitive-information-disclosure`, `llm032026-excessive-agency`, `llm082026-hidden-context-exposure`, `llm102026-improper-output-handling`, `llm032026-supply-chain`, `llm042026-supply-chain`) [VERIFIED: curl]. The real-looking `llm-top-10-2026/llm0X26/` pages return 200 but are archives (LLM08:26 lists a vendor product post "TrustTest"; LLM06:26 says "We can't find what you're looking for") [VERIFIED: curl + parse]. Note: `llm01-prompt-injection` still returns 200, but it is the 2025 page.
**Why it happens:** the 2025 URL scheme was assumed to carry over; the genai.owasp.org per-risk pages for 2026 were not published as risk pages.
**How to avoid:** cite the official GitHub per-item file (Open Question 1), and record the finding in the banner (D-08 requires noting lower-confidence/missing pages in the banner).
**Warning signs:** a 200 response with `<title>LLM0X:26 Archives</title>`.

### Pitfall 2: Treating the live `/llm-top-10/` index as the 2026 index
**What goes wrong:** that page shows the 2025 edition on 2026-10-02. Citing it as the 2026 index (in the banner, `_indexes`, or an `index-fallback` entry) re-introduces a wrong edition claim.
**How to avoid:** use `https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/` as the 2026 index.

### Pitfall 3: Remap by index shift / forgetting the exec-on-output rule
**What goes wrong:** `llm-exec-on-output` is `LLM05` today; a +1 or "same number" shift would label it LLM05:2026 (Data and Model Poisoning), a wrong topic. Same trap for `prompt-injection.txt` section 5 and SKILL.md's example.
**How to avoid:** use the Citation Inventory table; verify with Validation check V4.

### Pitfall 4: Stale or ambiguous codes surviving the grep
**What goes wrong:** the roadmap grep (`LLM0[0-9]:2025\|LLM10:2025`) does not catch bare codes (`LLM05`), the `llm_top10_2025` index key, the `(2025)` edition prose in `llm.md` line 1 / `prompt-injection.txt` line 5, or `SKILL.md:395`. Bare `LLM05` in `agentic.md` and `vulnerable-patterns.md` would pass the roadmap grep while being wrong.
**How to avoid:** add Validation checks V3/V5/V6 (below) beyond the roadmap grep.

### Pitfall 5: Copying OWASP text verbatim into an MIT-licensed repo
**What goes wrong:** OWASP's repo is licensed CC BY-SA 4.0 (README badge "License: CC BY-SA 4.0") [VERIFIED: README badge]; this repo's LICENSE is MIT [VERIFIED: LICENSE:1, README.md:195]. Verbatim long passages would carry ShareAlike obligations. The existing 2025 file paraphrases and cites.
**How to avoid:** paraphrase (as in the digest above), keep any short quoted phrase to a few words (e.g. the LLM08 assumption sentence) with attribution, cite the source, and keep the Source line. Whether a short quote creates a licensing issue is a legal judgement `[ASSUMED]` (A3).

### Pitfall 6: LLM08 treated as a pure rename
**What goes wrong:** keeping "system prompt" as the whole scope. Official scope includes retrieved policy text, tool/function schemas, and developer instructions, with explicit exclusions. D-09 requires the first paragraph to say renamed + broadened.

### Pitfall 7: Mixing ASI and LLM boundaries
**What goes wrong:** official 2026 entries delegate agent-specific amplifications to the Agentic list. Pull in ASI cross-refs only where the official text does: LLM03 -> ASI02/ASI03/ASI08; LLM04 -> ASI04; LLM09 -> ASI06; LLM01 -> ASI04. All five resolve to existing sections in `agentic.md` [VERIFIED: agentic.md headings ASI02,03,04,06,08].

### Pitfall 8: Date inconsistency in the banner
**What goes wrong:** writing "2026-08-03" from one source and "2026-08-04" elsewhere. Use `2026-08-04` (OWASP's own README/2026 README and the page's machine-readable `datePublished`).

## Code Examples

Snippets the 2025 file carried that remain supported by 2026 text (reuse in the matching 2026 entry; each is repo-authored, not OWASP text):

```python
# LLM01:2026 - role-separated messages (partial control; official #6 caveat: non-adaptive tests only)
messages = [
    {"role": "system", "content": SYSTEM_PROMPT},
    {"role": "user",   "content": user_input},
]
retrieved_block = f"<retrieved_context>\n{doc}\n</retrieved_context>"
```
```python
# LLM10:2026 - parameterize; never interpolate model output into SQL (official Prevention #5)
cursor.execute("SELECT * FROM orders WHERE id = %s", (parsed_id,))
```
```python
# LLM03:2026 - tool allowlist (supports official #3 / #7 complete mediation)
ALLOWED_TOOLS = {"search_docs", "summarize"}
def dispatch(tool: str, args: dict):
    if tool not in ALLOWED_TOOLS:
        raise PermissionError(tool)
```
```python
# LLM06:2026 - agent iteration cap (official #9 agentic circuit breakers)
MAX_ITERS = 8
for _ in range(MAX_ITERS):
    step = agent.step()
    if step.done: break
else:
    raise RuntimeError("agent loop cap reached")
```
`LLM02:2026` keeps the `redact()` regex snippet but must add that regex alone is insufficient (official #5). Optional new snippet (author's choice) for the invisible-character strip in LLM01:2026, using the official code-point ranges `U+E0000-E007F`, `U+FE00-FE0F`, `U+200B/200C/200D/2060`.

`quick_scan.py` after edit (only the code strings change; regexes and notes untouched):
```python
    ("llm-prompt-fstring", "LLM01:2026",
    ...
    ("llm-exec-on-output", "LLM10:2026",
```
The existing `standard` field already carries colon-qualified values (`"Top10:A04"`, `"K8s:K06"`) [VERIFIED: quick_scan.py lines 68-165 excerpts], so `LLM01:2026` fits the output format with no code change.

## State of the Art

| Old Approach | Current Approach | When Changed | Impact |
|--------------|------------------|--------------|--------|
| 2025 list, judgment-only ranking | 2026 list, ~75% community vote + ~25% incident data (7,714 incidents collected, 6,639 classified) | 2026-08-04 | Rank order moved more than in any past year; Excessive Agency to #3, Unbounded Consumption to #6, Improper Output Handling to #10 |
| "System Prompt Leakage" | "Hidden Context Exposure" | 2026-08-04 | Scope broadened to tool schemas, retrieved policy text, developer instructions |
| Per-item pages at `genai.owasp.org/llmrisk/...` | Canonical per-item markdown in GitHub `2026/final/` plus a downloadable (form-gated) publication on the resource page | 2026 | No genai.owasp.org per-item risk pages for 2026 |
| Prevention via prompt-level guardrails | "Defense is architectural rather than interceptive" (LLM01) | 2026 | Rewrite the 2025 mitigations that implied fencing/role separation is sufficient |
| 2025 file's "No 2026 LLM-specific edition found (2026 work is the separate Agentic project)" | 2026 LLM edition exists | 2026-08-04 | That sentence in `llm.md` is now false and must be removed |

**Deprecated/outdated:** `https://genai.owasp.org/llmrisk/llm0X2025-...` URLs and the 2025 PDF link in `llm.md` (remove from the file; D-11 says no 2025 history in `owasp-urls.json`; D-05 keeps history only as the name+old-rank appendix).

## Assumptions Log

| # | Claim | Section | Risk if Wrong |
|---|-------|---------|---------------|
| A1 | The OWASP project's GitHub `2026/final/` markdown is an acceptable satisfaction of D-12/D-07's "official per-item source", given no genai.owasp.org per-item risk pages exist. OWASP's README itself says "official source repository" and "canonical Markdown source" (that part is VERIFIED); whether the user accepts GitHub URLs in place of genai.owasp.org per-item URLs is a decision, not a fact. | Summary; Open Question 1 | If the user insists on genai.owasp.org-only URLs, entries fall back to the 2026 resource-page URL with `index-fallback` (D-08/D-12 path). Low cost to switch (one JSON edit + Source lines). |
| A2 | Wording of the keep/rewrite/add digest reflects what each official file says; the "Detection signals" bullets are repo-derived readings of the official Common Examples, not OWASP text. | Per-Item Digest | Low: it is a drafting aid; planner/executor re-read the files. |
| A3 | Short attributed quotes plus paraphrase of CC BY-SA 4.0 material in an MIT repo is acceptable practice. | Pitfall 5 | Legal/licensing nuance; if wrong, paraphrase further or add attribution/licence note. Not tool-verifiable. |
| A4 | Four appendix rows (Supply Chain, Data and Model Poisoning, Misinformation, Vector and Embedding Weaknesses) are classified `OWASP-stated` on the strength of the official Figure 1 image alone (the Preface text names only six). | Predecessor map | If the user considers an image insufficient for `OWASP-stated`, mark those four `repo-inferred` or "OWASP-stated (figure)". Rank facts themselves are not in doubt (they agree with the list order and CSA table). |
| A5 | `agentic.md` lines ~267-270 generic `LLM0X` placeholder wording should or should not be converted to `LLM0X:2026` (D-01 reads as "bare codes no longer used"). | Citation Inventory | Cosmetic; either choice passes the roadmap grep. |

## Open Questions

1. **Which per-item URL goes in the Source lines and `owasp-urls.json`?** (resolves D-12 vs reality)
   - What we know: genai.owasp.org has no per-item 2026 risk pages (404 or archive pages). The official per-item text exists at `https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/blob/<sha>/2026/final/LLM0X_<Name>.md`, designated canonical by OWASP's README and the resource page. Index URL for 2026: `https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/`.
   - What's unclear: whether the user accepts GitHub URLs as the per-item source (A1).
   - **Recommendation (default for the plan):** per-item URL = official GitHub blob URL pinned to commit `9253e38ade58e959b531c0c5c9a4842272c9cd0e`, `confidence: "verified"` (the exact file was fetched and read), `retrieval_date` = fetch day; banner states the genai.owasp.org per-item pages do not exist and names the GitHub source. Fallback if rejected: 2026 resource-page URL with `index-fallback` for all ten and a banner note, exactly as D-08 prescribes. Planner should surface this at the first task or checker gate, not silently choose.
   - File names for the ten URLs (exact, from `gh api` listing): `LLM01_PromptInjection.md`, `LLM02_SensitiveInformationDisclosure.md`, `LLM03_ExcessiveAgency.md`, `LLM04_SupplyChain.md`, `LLM05_DataModelPoisoning.md`, `LLM06_UnboundedConsumption.md`, `LLM07_Misinformation.md`, `LLM08_HiddenContextExposure.md`, `LLM09_VectorAndEmbeddingWeaknesses.md`, `LLM10_ImproperOutputHandling.md` (note `DataModelPoisoning`, not "DataAndModelPoisoning").

2. **`prompt-injection.txt` section "LLM05:2025 Improper Output Handling - Data Leakage" has a pre-existing topic blur.**
   - What we know: its title says Improper Output Handling, but its body demonstrates a model emitting PII/API keys and an output sanitizer, which is closer to LLM02:2026 (Sensitive Information Disclosure) than to LLM10:2026's injection/XSS/SQL sinks.
   - Recommendation: follow D-02 literally (header becomes `LLM10:2026 Improper Output Handling - Data Leakage`, as CONTEXT specifies) so the title/code pair stays internally consistent; note the blur to Phase 10 or a future content pass. Do not re-scope the example in this phase.

3. **Where does the optional `ASI` cross-ref text live?** Official entries cross-reference ASI codes. Include them only in `llm.md` entries (Pitfall 7); no `agentic.md` change beyond D-03.

## Environment Availability

| Dependency | Required By | Available | Version | Fallback |
|------------|------------|-----------|---------|----------|
| python3 | py_compile, JSON parse, key-resolution check | yes | 3.x (py_compile and json.load ran) | none needed |
| git | commit of docs | yes | - | - |
| grep | roadmap criterion #3 | yes | - | - |
| gh CLI | optional re-fetch of official source | yes (used) | - | `curl https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-LLM-Top10/<sha>/2026/final/<file>` |
| Network access to github.com / genai.owasp.org | re-stamp retrieval dates | yes | - | - |

No missing dependencies.

## Validation Architecture

(`workflow.nyquist_validation: true` in `.planning/config.json`.) The repo has no test framework; validation is grep + compile + JSON parse, consistent with CLAUDE.md ("Syntax validation via `python3 -m py_compile` ... at review time").

### Test Framework
| Property | Value |
|----------|-------|
| Framework | none (shell + python3 one-liners) |
| Config file | none |
| Quick run command | `cd /Users/mkh/CyberSecurity/OWASP-Security-Skills && grep -rn 'LLM0[0-9]:2025\|LLM10:2025' skills/` (expect no output) |
| Full suite command | all checks V1-V8 below |

### Phase Requirements -> Test Map
| Req ID | Behavior | Test Type | Automated Command | File Exists? |
|--------|----------|-----------|-------------------|-------------|
| LLM-01 / SC#1 | Ten headers LLM01:2026-LLM10:2026 in rank order with confirmed names | grep | V1: `grep -n '^## LLM' skills/owasp-security-audit/references/llm.md` must print exactly 10 lines, codes 01..10 ascending, titles per Confirmed 2026 List (LLM08 = Hidden Context Exposure; LLM03 = Excessive Agency; LLM06 = Unbounded Consumption; LLM10 = Improper Output Handling) | yes |
| LLM-03 / SC#3 | No 2025 LLM code under skills/ | grep | V2: `grep -rn 'LLM0[0-9]:2025\|LLM10:2025' skills/` -> empty | yes |
| LLM-03 (D-01) | No bare LLM code remains | grep | V3: `grep -rnE 'LLM(0[1-9]\|10)([^:0-9]\|$)' skills/` -> only legitimate hits. Expect zero hits except possibly the generic `LLM0X` wording at `agentic.md ~267-270` (A5) and any `LLM0x` prose in llm.md's appendix intro; each remaining hit must be reviewed | yes |
| LLM-03 (D-02) | Topic-correct remaps | grep | V4: `grep -n '"llm-exec-on-output", "LLM10:2026"' skills/owasp-security-audit/scripts/quick_scan.py`; `grep -n 'LLM01:2026/LLM10:2026/LLM03:2026/LLM06:2026' skills/owasp-security-audit/references/vulnerable-patterns.md`; `grep -nE '^## LLM(01\|10\|03\|06):2026' skills/owasp-security-audit/assets/examples/prompt-injection.txt` (4 lines); `grep -n 'LLM10:2026' skills/owasp-security-audit/SKILL.md` | yes |
| LLM-03 | Edition-prose strings tied to this phase | grep | V5: `grep -rn '_2025\|LLM Top 10 (2025)' skills/owasp-security-audit/references/llm.md skills/owasp-security-audit/references/owasp-urls.json skills/owasp-security-audit/assets/examples/prompt-injection.txt` -> empty (SKILL.md:395 is Phase 10) | yes |
| LLM-03 | JSON valid; ten 2026 keys; zero 2025 keys; every cited code resolves | python | V6: `python3 - <<'EOF'` loading `owasp-urls.json`, asserting keys `LLM01:2026..LLM10:2026` exist with `edition == "2026"`, no key matching `LLM\d\d:2025`, `_indexes` has no `llm_top10_2025`; then `re.findall(r'LLM(?:0[1-9]\|10):2026', text)` over every file under `skills/` and assert each is a key. `EOF` | yes |
| LLM-03 | Scanner still compiles and emits resolvable codes | python | V7: `python3 -m py_compile skills/owasp-security-audit/scripts/quick_scan.py`; then run `quick_scan.py` on a scratch file containing `llm.generate(f"... {user_input}")` and `exec(response)` and confirm output contains `[LLM01:2026]` and `[LLM10:2026]` | yes |
| LLM-04 / SC#4 | Banner contents | grep | V8: in `llm.md` first ~30 lines assert presence of: `2026`, `2026-08-04`, `genai.owasp.org/resource/owasp-genai-llm-top-10-2026`, a `Retrieved 2026-` date, `75%`, `25%`; assert absence of `No 2026` and `confirmed current` | yes |
| LLM-02 / SC#2 | Each entry has Source line, summary, Detection signals, Mitigations; 2026-specific content present | grep + manual | V9: `grep -c '^\*\*Detection signals\*\*' llm.md` = 10; `grep -c '^\*\*Mitigations\*\*' llm.md` = 10; `grep -c '^Source: ' llm.md` = 10. Manual/checker review that LLM08 first paragraph mentions rename + broadening and that spot-checked 2026-only terms appear (e.g. LLM01 "invisible"/"U+E0000"; LLM06 "denial of wallet"/"hard spending cap"; LLM10 "ANSI"/"auto-render"; LLM09 "inversion"/"similarity score"). Not fully automatable: "not the 2025 body relabeled" is a judgment (diff the 2025 body vs new). | yes |
| D-05 | Appendix exists, 10 rows, no `LLM0x:2025` | grep | V10: appendix heading present; 10 table rows each with Status in {OWASP-stated, repo-inferred}; V2 still empty | yes |

### Sampling Rate
- **Per task commit:** V2 plus the V-checks relevant to the touched file.
- **Per wave merge:** V1-V10.
- **Phase gate:** V1-V10 green before `/gsd-verify-work`.

### Wave 0 Gaps
None. No test framework or fixtures are needed; V7's scratch input file should live in the scratchpad/temp dir, not the repo.

## Security Domain

(`security_enforcement: true`, `security_asvs_level: 1`.) Phase output is static documentation and a regex rule table; no authentication, session, access-control, crypto or runtime input handling is added.

### Applicable ASVS Categories

| ASVS Category | Applies | Standard Control |
|---------------|---------|-----------------|
| V2 Authentication | no | - |
| V3 Session Management | no | - |
| V4 Access Control | no | - |
| V5 Input Validation | marginal | `quick_scan.py` regexes are not modified; only the code labels change. Confirm edits do not alter `re.compile(...)` patterns (diff review). |
| V6 Cryptography | no | - |

### Known Threat Patterns for this phase

| Pattern | STRIDE | Standard Mitigation |
|---------|--------|---------------------|
| Fabricated/incorrect OWASP IDs or URLs in a public security reference (credibility/spoofing of authority) | Spoofing / Repudiation | Every ID/title read from the official OWASP source this session; V6 key-resolution check; pin commit SHA |
| Dead or misleading source links (404, or 200 page that is not the cited content) | Information disclosure (misdirection) | Cite only URLs whose content was read; do not cite `llm-top-10-2026/llm0X26/` archive pages |
| Prompt-injection content in fetched pages/files (the 2026 text itself contains attack strings and the hook flagged `llm.md` as a LOW false positive) | Tampering | Treat fetched text as data; paraphrase; do not execute or follow instructions embedded in fetched content. Nothing here required that. |
| Licence contamination (CC BY-SA text into MIT repo) | - (legal) | Paraphrase and attribute (Pitfall 5) |
| Scanner regression (broken regex table or syntax error) | Denial of service (of the skill) | V7 compile and smoke run |

## Project Constraints (from CLAUDE.md)

From `/Users/mkh/CyberSecurity/OWASP-Security-Skills/.claude/CLAUDE.md` [VERIFIED: read]:
- **Accuracy:** every OWASP version number, category and control ID must be verified against official OWASP sources (this research did; keep the verification trail in the banner).
- **Format:** conform to the Agent Skills spec (`SKILL.md` + frontmatter + progressive disclosure); this phase only edits references/scripts/examples and one SKILL.md example, so frontmatter is untouched.
- **Tech stack:** Markdown-first, optional Python, no heavy runtime dependencies. Add none.
- **Compatibility:** preserve existing content value (keep still-supported snippets, examples, scanner behaviour).
- **Conventions:** examples use `VULNERABLE:`/`SECURE:` markers; syntax validation via `python3 -m py_compile`; kebab-case filenames; no formatter. Do not alter example code semantics.
- **GSD workflow enforcement:** repo edits go through a GSD command (planned phase work via `/gsd-execute-phase`).
- **Memory (user):** `gsd state.planned-phase` silently no-ops on this STATE.md, so reconcile STATE.md by hand after plan/execute; sequential execute runs here have marked phases complete before verification, so confirm V1-V10 before accepting completion; local `main` is intentionally divergent from public `origin/main`, never push or tag local main.

## Sources

### Primary (HIGH confidence)
- OWASP project repo (official, per its own README), `GenAI-Security-Project/GenAI-LLM-Top10`: `README.md`, `2026/README.md`, `2026/final/LLM00_Preface.md`, `LLM01`..`LLM10` per-item files, `2026/final/report/images/OWASP LLM Top10 2025-2026 Bump Chart.png`; fetched via `gh api` 2026-10-02 from `main` HEAD `9253e38ade58e959b531c0c5c9a4842272c9cd0e`. Base: https://github.com/GenAI-Security-Project/GenAI-LLM-Top10
- OWASP GenAI resource page: https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/ (HTML read via curl: JSON-LD `datePublished` 2026-08-04T05:50:36+00:00; body says August 3, 2026; download gated)
- Legacy repo notice confirming migration and release date: https://github.com/OWASP/www-project-top-10-for-large-language-model-applications (README: "Current release ... published August 4, 2026")
- genai.owasp.org sitemaps: `llm-top-10-2026-sitemap.xml`, `llmrisk-sitemap.xml` (shows only 2025 `llmrisk` URLs); `/llm-top-10/` page (still 2025)
- Zenodo DOI https://doi.org/10.5281/zenodo.22109014 (HTTP 200)
- In-repo files read this session: `llm.md`, `owasp-urls.json`, `quick_scan.py`, `agentic.md`, `vulnerable-patterns.md`, `prompt-injection.txt`, `SKILL.md`, `kubernetes-top10.md` appendix, `.planning/` CONTEXT/REQUIREMENTS/STATE/config, `.planning/research/FEATURES.md`

### Secondary (MEDIUM confidence)
- Cloud Security Alliance research note (publication date, ranked table, 75/25): https://labs.cloudsecurityalliance.org/research/csa-research-note-owasp-llm-top10-2026-incident-weighted-202/
- GenAI Security Project crosswalk page (10 items): https://genai-security-project.github.io/crosswalk/llm-top10/
- Web search results (cybersecuritynews.com, hackerdna.com, Check Point blog, Akamai, Invicti): used only to locate the primary sources, not for any claim above.

### Tertiary (LOW confidence)
- None used for factual claims.

## Metadata

**Confidence breakdown:**
- Standard stack: HIGH, there is no stack; tools confirmed present.
- Names/ranks/IDs/methodology/publish date: HIGH, read from OWASP's own repo and publication page; mutually consistent across README, 2026/README, Preface, per-item headers, Figure 1, and the resource page JSON-LD.
- Per-item content: HIGH for what OWASP says; MEDIUM for the repo-derived "detection signal" framing (A2).
- Citation inventory: HIGH, exhaustive repo grep plus line reads.
- Per-item source URL choice: MEDIUM pending user acceptance (A1, Open Question 1).
- Pitfalls: HIGH (each was observed this session).

**Research date:** 2026-10-02
**Valid until:** 2026-10-16 for URL/state claims (OWASP accepts post-release errata PRs, so the pinned SHA may be superseded; genai.owasp.org `/llm-top-10/` may be re-pointed to 2026 at any time, which would make the Pitfall 2 warning obsolete but not harmful). The ranks and names are stable for the edition's lifetime.
