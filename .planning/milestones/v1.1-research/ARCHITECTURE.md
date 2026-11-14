# Architecture Research

**Domain:** Cross-reference integrity in a citation-heavy Markdown reference system (Claude Code Agent Skill, OWASP standards)
**Researched:** 2026-09-18
**Confidence:** HIGH (every claim below is a direct `grep`/`Read` result against the live repo tree at commit `4857409`, not training-data recall)

## Standard Architecture

### System Overview

This repo has no runtime architecture in the traditional sense — it is a **citation graph**. One skill (`owasp-security-audit`) has a `SKILL.md` router that points to eight `references/*.md` files; each reference file is the single source of truth for a standard's category IDs/names/numbers; and five *other* file classes **quote those IDs by value** rather than by reference. Any edition bump that renumbers or renames a category creates dangling citations in every quoting file until each is updated in lockstep.

```
┌───────────────────────────────────────────────────────────────────┐
│  SKILL.md (router + "Reference file index" + "Link every code")    │
│  frontmatter `description:` also hard-cites every edition inline   │
└───────────────────────────┬──────────────────────────────────────┘
                            │ points to (by filename only — safe)
        ┌───────────────────┼────────────────────┬────────────────────┐
        ▼                   ▼                    ▼                    ▼
  references/llm.md   references/       references/asvs.md   references/masvs.md
  (LLM01-LLM10:2025)  kubernetes-top10.md  (Ch.2..10, V2.1.5)  (MASVS-* groups,
                       (K01-K10, 2022)                          no MASWE yet)
        │                   │                    │                    │
        │ quoted BY VALUE (the actual blast-radius risk) in:          │
        ▼                   ▼                    ▼                    ▼
  owasp-urls.json    owasp-urls.json      SKILL.md frontmatter   SKILL.md
  agentic.md         quick_scan.py        + reference-file-index  (no ID quoted;
  quick_scan.py       k8s-rbac.yaml        text                   only edition
  vulnerable-         (example already                            number 2.1.0)
  patterns.md          MISMATCHES 2022!)
  prompt-injection.txt
  SKILL.md (example
  citation only)

  docs/SKILL-STRUCTURE.md ── byte-for-byte mirrors SKILL.md's frontmatter description (all 4 standards)
  README.md coverage matrix ── independently states each edition + caveat text (all 4 standards)
```

### Component Responsibilities

| Component | Responsibility | Owns the canonical ID/edition? |
|-----------|----------------|------------------------|
| `skills/owasp-security-audit/references/{llm,kubernetes-top10,asvs,masvs}.md` | Canonical definition of category IDs, names, chapter numbers, edition | **Yes** — source of truth |
| `skills/owasp-security-audit/references/owasp-urls.json` | URL + edition lookup table keyed **by the same ID strings** the reference files use | No — mirrors reference files, must be kept in sync |
| `skills/owasp-security-audit/scripts/quick_scan.py` | Regex scanner; tags each hit with a category-ID string (`"K8s:K01"`, `"LLM05"`) baked into a Python tuple | No — hardcodes IDs as string literals |
| `skills/owasp-security-audit/references/agentic.md` | Maps its own `ASI0x` codes AND an old `AG0x` taxonomy to specific `LLM0x` codes | No — the mapping table is a second, independent copy of LLM category assignments |
| `skills/owasp-security-audit/references/vulnerable-patterns.md` | Index table mapping example files to category codes | No — quotes codes in a Markdown table |
| `skills/owasp-security-audit/assets/examples/{k8s-rbac.yaml,prompt-injection.txt}` | Worked examples labeled with category codes in comments/headers | No — quotes codes; **k8s-rbac.yaml is already wrong today** (see Confirmed Stale below) |
| `skills/owasp-security-audit/SKILL.md` | Router + frontmatter `description:` + "Reference file index" section | No — restates edition numbers and one example ID in prose |
| `docs/SKILL-STRUCTURE.md` | Worked-example doc that embeds a **verbatim copy** of `SKILL.md`'s frontmatter | No — must be re-synced whenever `SKILL.md`'s `description:` changes (this is a locked v1.0 decision, see PROJECT.md Key Decisions) |
| `README.md` coverage matrix | Public-facing edition/scope table, independently worded | No — restates edition + caveat prose per standard |

## Per-Target-File Blast-Radius Findings

Confidence tag on every row: **CONFIRMED STALE-RISK** (this file will need a matching edit the moment the reference file's IDs/names/numbers change) vs **CHECKED — NONE FOUND** (searched, no cross-reference exists, safe to leave alone).

### 1. `references/llm.md` (LLM Top 10 2025 → 2026)

| File : Line | Snippet | Status |
|---|---|---|
| `skills/owasp-security-audit/references/owasp-urls.json:51-60` | `"LLM01:2025": {...}` through `"LLM10:2025": {...}` — ten edition-versioned keys | **CONFIRMED STALE-RISK** — if the 2026 edition renumbers/renames *any* category, its key must change from `LLMxx:2025` to `LLMxx:2026` (or a new number entirely); old keys become dead unless intentionally kept as a migration aid |
| `skills/owasp-security-audit/references/owasp-urls.json:15` (`_meta.kubernetes_2025_status`) — *not LLM, see K8s section* | — | — |
| `skills/owasp-security-audit/references/agentic.md:29` | `> ... Use \`ASI01\`–\`ASI10\` only (and \`LLM01\`–\`LLM10\` for the base LLM list in \`references/llm.md\`).` | **CONFIRMED STALE-RISK** only if category *count* changes (currently safe if 2026 keeps 10 categories numbered LLM01-10; re-verify against the real 2026 published list before assuming this) |
| `skills/owasp-security-audit/references/agentic.md:254-263` | Mapping table: `AG01 Prompt Injection → LLM01 Prompt Injection`; `AG03 → LLM05 Improper Output Handling`; `AG04 → LLM04 Data and Model Poisoning`; `AG05 → LLM10 Unbounded Consumption`; `AG06 → LLM06 Excessive Agency; ASI02; ASI03`; `AG07 → LLM02 Sensitive Information Disclosure`; `AG08 → LLM06 Excessive Agency`; `AG10 → LLM03 Supply Chain; ASI04` | **CONFIRMED STALE-RISK** — every one of these 8 mapping-table rows names a specific `LLM0x` code tied to a specific category *name*. If 2026 renumbers e.g. "Excessive Agency" away from LLM06, or merges/splits any category, this table goes silently wrong (it's a translation aid for old `AG##` citations, so a wrong mapping actively misleads future readers) |
| `skills/owasp-security-audit/scripts/quick_scan.py:171` | `("llm-prompt-fstring", "LLM01", ...)` | **CONFIRMED STALE-RISK** — hardcoded string literal `"LLM01"` tags the f-string-prompt pattern as Prompt Injection; stale if LLM01 changes meaning |
| `skills/owasp-security-audit/scripts/quick_scan.py:176` | `("llm-exec-on-output", "LLM05", ...)` | **CONFIRMED STALE-RISK** — hardcoded `"LLM05"` tags the exec/eval-on-output pattern as Improper Output Handling; stale if LLM05 changes meaning |
| `skills/owasp-security-audit/references/vulnerable-patterns.md:25` | `| Python | LLM01/LLM05/LLM06/LLM10 | assets/examples/prompt-injection.txt |` | **CONFIRMED STALE-RISK** — index row names four specific codes for four specific categories (Prompt Injection, Improper Output Handling, Excessive Agency, Unbounded Consumption) |
| `skills/owasp-security-audit/assets/examples/prompt-injection.txt:5` | `Status: Final - verified against OWASP LLM Top 10 (2025) and Agentic Apps Top 10 (2026)` | **CONFIRMED STALE-RISK** — explicit "(2025)" edition literal in the file's own status line |
| `skills/owasp-security-audit/assets/examples/prompt-injection.txt:8` | `## LLM01:2025 Prompt Injection - Direct and Indirect Attacks` | **CONFIRMED STALE-RISK** — section header embeds `LLM01:2025` |
| `skills/owasp-security-audit/assets/examples/prompt-injection.txt:81` | `## LLM05:2025 Improper Output Handling - Data Leakage` | **CONFIRMED STALE-RISK** — section header embeds `LLM05:2025` |
| `skills/owasp-security-audit/assets/examples/prompt-injection.txt:132` | `## LLM06:2025 Excessive Agency - Unauthorized Plugin/Tool Access (see also ASI02 Tool Misuse, ASI03 Identity & Privilege Abuse in references/agentic.md)` | **CONFIRMED STALE-RISK** — section header embeds `LLM06:2025` and cross-cites ASI02/ASI03 by name |
| `skills/owasp-security-audit/assets/examples/prompt-injection.txt:215` | `## LLM10:2025 Unbounded Consumption - Token Exhaustion / Denial of Service` | **CONFIRMED STALE-RISK** — section header embeds `LLM10:2025` |
| `skills/owasp-security-audit/SKILL.md:175` | `` `A01`, `API2:2023`, `LLM05:2025`, `K08`, `ASI03`, and so on `` | **CONFIRMED STALE-RISK** — worked *example* of the citation-linking convention names `LLM05:2025` specifically; if LLM05 is renumbered the example itself becomes a wrong illustration (low severity but should be swept) |
| `skills/owasp-security-audit/SKILL.md:395-397` | `` `references/llm.md` — OWASP LLM Top 10 (2025): prompt injection, sensitive information disclosure, supply chain, data/model poisoning, improper output handling, excessive agency, and more. `` | **CONFIRMED STALE-RISK** — "Reference file index" section restates the edition year and category list in prose |
| `skills/owasp-security-audit/SKILL.md:3` (frontmatter `description:`) | `` ...the OWASP LLM Top 10 (2025) plus Agentic Applications Top 10 (2026)... `` | **CONFIRMED STALE-RISK** — the plugin's activation-trigger description literal names "2025"; this is the field Claude Code reads to decide when to invoke the skill, so it is public-facing and load-bearing |
| `docs/SKILL-STRUCTURE.md:41` | Verbatim copy of the line above | **CONFIRMED STALE-RISK** — this is a locked v1.0 decision (PROJECT.md: "`docs/SKILL-STRUCTURE.md` citations re-synced to the live SKILL.md editions") — it must change in the same commit as `SKILL.md:3`, byte-for-byte, or the two will visibly disagree |
| `README.md:45` | `` | **OWASP LLM Top 10** \| 2025 — [source](https://genai.owasp.org/llm-top-10/), retrieved 2026-07-22 \| Prompt injection, sensitive information disclosure, supply chain, output handling, unbounded consumption, and more \| `` | **CONFIRMED STALE-RISK** — coverage-matrix row states edition, source URL (which itself may point to a superseded page), retrieval date, and category-name summary — all four need re-verification, not just the version number |
| `skills/owasp-security-audit/references/owasp-urls.json:10` | `"llm_top10_2025": "https://genai.owasp.org/llm-top-10/"` (under `_indexes`) | **CONFIRMED STALE-RISK** — the fallback index-URL key name itself is edition-scoped (`llm_top10_2025`); a 2026 bump should add `llm_top10_2026` (and decide whether to keep or retire the old key) |
| `skills/owasp-security-audit/references/agentic.md` (whole file, e.g. line 7 "For non-agent LLM code... `references/llm.md` is usually enough on its own") | Cross-file routing prose, no specific code cited | CHECKED — NONE FOUND (this specific sentence names no `LLM0x` code, so it survives a renumbering unchanged; only the mapping table at 254-263 is at risk) |

### 2. `references/kubernetes-top10.md` (K8s Top 10 2022 → 2025, once Final)

| File : Line | Snippet | Status |
|---|---|---|
| `skills/owasp-security-audit/references/kubernetes-top10.md:587-598` | The file's own "Appendix: 2022 → 2025 cross-reference" section, already present, already hedged with `[?]` | **CONFIRMED STALE-RISK — but self-aware.** This appendix already anticipates the 2025 bump and says explicitly "Confirm against individual 2025 per-item pages before quoting codes." When the 2025 edition is adopted as primary, this whole appendix's direction inverts (it should become "5.0.0/2025 is now primary; here's how 2022 maps to it" or be deleted) |
| `skills/owasp-security-audit/references/owasp-urls.json:40-49` | `"K01"` … `"K10"` keys, each with `"edition": "2022"` | **CONFIRMED STALE-RISK** — ten entries; a 2025-primary switch means either relabeling these `"edition"` fields or adding ten new `K01:2025`-style keys and deciding the fallback order |
| `skills/owasp-security-audit/references/owasp-urls.json:9` | `"kubernetes_top10_2022": "https://owasp.org/www-project-kubernetes-top-ten/2022/en/src/"` (under `_indexes`) | **CONFIRMED STALE-RISK** — edition-scoped index-URL key name |
| `skills/owasp-security-audit/references/owasp-urls.json:15` | `"kubernetes_2025_status": "2025 edition available for community feedback as of 2026-07-22; no formal release/version tag; not cited as primary — see kubernetes-top10.md footnote."` | **CONFIRMED STALE-RISK** — this `_meta` note is the exact place that must be rewritten/removed once the 2025 edition is confirmed Final (it currently asserts "not cited as primary," which becomes false) |
| `skills/owasp-security-audit/scripts/quick_scan.py:144-168` | Six category tags: `"K8s:K01"` (×4 patterns: privileged, runAsUser 0, hostPath, hostNetwork), `"K8s:K10"` (latest-tag), `"K8s:K03"` (wildcard RBAC), `"K8s:K06"` (automount SA), `"K8s:K08"` (plaintext secret) | **CONFIRMED STALE-RISK** — all six string literals assume 2022 numbering. Per the file's own Appendix mapping: 2022 K06→2025 K09, 2022 K08→2025 K03, 2022 K09→2025 K07, 2022 K10→folded into 2025 K07. **If the 2025 numbering is adopted, at minimum the K06, K08, and K10 tags must be renumbered** (K01 and K03 happen to have no clean 1:1 successor named in the appendix — re-verify against the real 2025 per-item pages, don't assume identity) |
| `skills/owasp-security-audit/references/vulnerable-patterns.md:24` | `` | YAML | K01/K03/K08 K8s | `assets/examples/k8s-rbac.yaml` | `` | **CONFIRMED STALE-RISK** — index row names three specific 2022 codes |
| `skills/owasp-security-audit/assets/examples/k8s-rbac.yaml:2` | `# For detailed guidance, see: references/kubernetes-top10.md` (filename reference, not an ID) | CHECKED — NONE FOUND (safe; references by filename, not by ID) |
| `skills/owasp-security-audit/assets/examples/k8s-rbac.yaml:5` | `# - K02: Overly Permissive RBAC (wildcard permissions)` | **CONFIRMED STALE — PRE-EXISTING BUG, independent of the 2025 bump.** The *current* `kubernetes-top10.md` (2022 edition) says K02 = **Supply Chain Vulnerabilities** and K03 = **Overly Permissive RBAC** (see `kubernetes-top10.md:91-99`). This example file already has the wrong code for wildcard RBAC even against the file's *current* 2022 numbering. Flag for fix regardless of the 2025 migration — and note it will need a **second** look after the 2025 renumber too |
| `skills/owasp-security-audit/assets/examples/k8s-rbac.yaml:6` | `# - K01: Insecure Workload Configurations (privileged pods, no resource limits)` | CHECKED — matches current 2022 K01 correctly; will need re-verification only if K01 is renumbered/renamed in 2025 |
| `skills/owasp-security-audit/assets/examples/k8s-rbac.yaml:7` | `# - K03: Secrets Management Failures (unencrypted secrets)` | **CONFIRMED STALE — PRE-EXISTING BUG.** Current 2022 numbering has Secrets Management Failures at **K08**, not K03 (K03 is Overly Permissive RBAC). Same double-error as line 5 — the file's K02/K03/K08 labels are all shifted by one relative to the current reference |
| `skills/owasp-security-audit/assets/examples/k8s-rbac.yaml:10` | `# VULNERABLE: Service account with wildcard permissions (K02)` | **CONFIRMED STALE — PRE-EXISTING BUG** (same as line 5) |
| `skills/owasp-security-audit/assets/examples/k8s-rbac.yaml:35` | `# VULNERABLE: Privileged pod with no resource limits (K01)` | CHECKED — correct against current 2022 K01 |
| `skills/owasp-security-audit/assets/examples/k8s-rbac.yaml:61` | `# VULNERABLE: Secret stored in plaintext YAML (K03)` | **CONFIRMED STALE — PRE-EXISTING BUG** (same as line 7; should be K08) |
| `skills/owasp-security-audit/assets/examples/k8s-rbac.yaml:106` | `# SECURE: Hardened pod configuration (K01)` | CHECKED — correct against current 2022 K01 |
| `skills/owasp-security-audit/SKILL.md:392-394` | `` `references/kubernetes-top10.md` — OWASP Kubernetes Top 10 (2022 edition): pod hardening, RBAC, secrets, network segmentation, policy enforcement, cluster component configuration. `` | **CONFIRMED STALE-RISK** — "Reference file index" prose names the edition |
| `skills/owasp-security-audit/SKILL.md:3` (frontmatter) | `` ...Kubernetes Top 10 (2022)... `` | **CONFIRMED STALE-RISK** — same load-bearing activation-description concern as the LLM entry above |
| `docs/SKILL-STRUCTURE.md:41` | Same verbatim mirror as above | **CONFIRMED STALE-RISK** — must move in lockstep with `SKILL.md:3` |
| `README.md:44` | `` | **OWASP Kubernetes Top 10** \| 2022 (stable) — [source](...), retrieved 2026-07-22 \| **Not** the 2025 draft (feedback-stage only as of retrieval, no formal release). Container/cluster risks — RBAC, secrets, workload config, network policy \| `` | **CONFIRMED STALE-RISK** — this row's entire caveat sentence ("Not the 2025 draft... no formal release") is the thing this milestone is explicitly tasked with flipping once 2025 is confirmed Final; it must be rewritten, not just the version number |
| `skills/owasp-security-audit/references/owasp-urls.json:9` `_indexes.kubernetes_top10_2022` | (duplicate of the row above, listed here for completeness) | **CONFIRMED STALE-RISK** |
| `CONTRIBUTING.md:25-27` | `Ensure adequate examples exist for each standard: OWASP Top 10, ASVS, MASVS, API Security, Kubernetes, LLM, and Agentic Applications.` | CHECKED — NONE FOUND (names the standard generically, no edition/ID cited; safe) |

### 3. `references/asvs.md` (ASVS 5.0.0 V-series remap — chapter numbers change, edition label does not)

| File : Line | Snippet | Status |
|---|---|---|
| `skills/owasp-security-audit/references/asvs.md:17-26` | The file's own "Numbering disclosure" paragraph, which **already documents** the exact remap this milestone must apply (Authentication→V6, Session→V7, Authorization→V8, Cryptography→V11, Configuration→V13, Validation split into V1/V2) | **CONFIRMED STALE-RISK — but self-documenting.** Once the remap is done, this entire paragraph's framing ("chapter numbers... follow the ASVS 4.0.3 taxonomy, not 5.0.0... a full re-mapping... is intentionally deferred") is obsolete and must be replaced with the completed mapping, not just edited in place |
| `skills/owasp-security-audit/references/asvs.md:58,81,104,128,156,179,201,222` | Eight `## Chapter N: <Name>` headers (`Chapter 2: Authentication`, `Chapter 4: Access Control`, `Chapter 6: Cryptography`, `Chapter 5: Input Validation & Encoding`, `Chapter 3: Session Management`, `Chapter 8: Data Protection`, `Chapter 7: Error Handling & Logging`, `Chapter 10: Malicious Code`) | **CONFIRMED STALE-RISK — the core of the remap.** Every header must become the 5.0.0 V-series equivalent (e.g. `Chapter 2: Authentication` → `V6: Authentication`) |
| `skills/owasp-security-audit/references/asvs.md:250-251` | `` V2.1.5 (MFA for sensitive operations) — not met... \`V2.1.5\` here is a **4.0.3 identifier**; under ASVS 5.0.0 the same control lives in the renumbered V6 (Authentication) series. `` | **CONFIRMED STALE-RISK** — this is the file's own worked example of a requirement ID; once the remap lands this passage's framing device (old-ID-with-a-caveat) becomes unnecessary and should cite the real 5.0.0 V6.x ID directly |
| `skills/owasp-security-audit/SKILL.md:402-406` | `` `references/asvs.md` — OWASP ASVS: L1/L2/L3 verification requirements across authentication, access control, cryptography, input validation, session management. ASVS 5.0.0 is the current edition; this summary follows 4.0.3 chapter/requirement numbering (see the file's numbering-disclosure note before citing exact IDs). `` | **CONFIRMED STALE-RISK** — "Reference file index" prose explicitly flags the 4.0.3-vs-5.0.0 gap; once closed, this sentence must be rewritten to stop warning about a gap that no longer exists |
| `skills/owasp-security-audit/SKILL.md:3` (frontmatter) | `` ...ASVS (4.0.3-numbered verification requirements; 5.0.0 is the current edition)... `` | **CONFIRMED STALE-RISK** — the activation description itself states the numbering caveat; must be simplified once the remap lands |
| `skills/owasp-security-audit/SKILL.md:40` | `` For a standard-by-standard compliance review ("check this against ASVS Level 2")... `` | CHECKED — NONE FOUND (no chapter number or requirement ID cited; generic mention, safe) |
| `docs/SKILL-STRUCTURE.md:41` | Verbatim mirror of `SKILL.md:3` | **CONFIRMED STALE-RISK** — must move in lockstep |
| `README.md:41` | `` | **OWASP ASVS** \| 5.0.0 current edition — [source](...), retrieved 2026-07-22 \| This skill's requirement summaries are numbered against the **4.0.3** taxonomy, not 5.0.0 — a full re-mapping to 5.0.0's V-series has not been done; confirm exact requirement IDs against whichever edition you audit against \| `` | **CONFIRMED STALE-RISK** — the entire "Scope / caveat" cell is written *specifically* to describe the not-yet-done state; once done, replace with a "now fully re-mapped to 5.0.0 V-series" statement (this row cannot just have its version number bumped — its whole sentence is the thing being invalidated) |
| `skills/owasp-security-audit/references/owasp-urls.json:73` | `"ASVS": {"title": ..., "edition": "5.0.0", ...}` | CHECKED — NONE FOUND. This is a single generic entry (no chapter/requirement-ID-specific sub-keys), and the edition label itself (5.0.0) is *not* changing in this milestone — only the internal chapter numbering is. Safe to leave as-is |
| `CONTRIBUTING.md:66` | `OWASP edition numbers (e.g. MASVS \`2.1.0\`, ASVS \`5.0.0\`) are never flagged as drift...` | CHECKED — NONE FOUND. This sentence cites the *edition* numbers only (which are not changing), not chapter/requirement IDs, and describes `check_version_drift.py`'s regex scoping — remains accurate after the V-series remap |
| `scripts/check_version_drift.py:17,50` | Code comments citing `MASVS 2.1.0` / `ASVS 5.0.0` as examples of strings the drift-checker must NOT flag | CHECKED — NONE FOUND. Same reasoning: edition numbers, not chapter numbers, and the checker's regex only matches badge/label-shaped tokens — no behavior or comment changes needed |
| `skills/owasp-security-audit/references/top10.md:431` | `Adopt known-good patterns (OWASP ASVS, OAuth 2.1) rather than invent.` | CHECKED — NONE FOUND (generic mention, no ID) |
| `skills/secure-coding-practices/**` (SKILL.md, README.md, references/owasp-urls.json, secure-coding-practices.md) | Generic "related standards" mentions of ASVS (e.g. `secure-coding-practices/references/owasp-urls.json:34-38`, `secure-coding-practices/README.md:128,211`) | CHECKED — NONE FOUND. None cite a chapter number or requirement ID — all are project-name/URL-level references, unaffected by the internal V-series remap |
| Example files: `broken-access-control.py`, `cryptographic-failures.js`, `injection.js`, `security-misconfiguration.py`, `xss.html`, `logging-monitoring-failures.py`, `api-auth-bypass.js` | — | CHECKED — NONE FOUND. Grepped all seven for `ASVS`, `V[0-9]\.[0-9]\.[0-9]`, and `Chapter [0-9]`; zero hits. These examples cite only Top 10 `A0x` and API `APIx:2023` codes (see `vulnerable-patterns.md:17-23`), never ASVS |

### 4. `references/masvs.md` (add MASWE v1.0.0 mention — additive, not a renumbering)

| File : Line | Snippet | Status |
|---|---|---|
| `skills/owasp-security-audit/references/masvs.md` (whole file) | No existing `MASWE` mention anywhere | **CHECKED — NONE FOUND, and that's the gap this milestone fills.** Since MASWE is being *added*, not replacing or renumbering anything, there is no existing citation to go stale — the risk here is the opposite of the other three: under-propagation (adding the mention only in `masvs.md` and forgetting the two places that summarize its scope) |
| `skills/owasp-security-audit/SKILL.md:389-391` | `` `references/masvs.md` — OWASP MASVS v2.1.0: mobile controls across eight groups (Storage, Crypto, Auth, Network, Platform, Code, Resilience, Privacy). `` | **RECOMMEND UPDATING (not "stale" but incomplete)** — this "Reference file index" line is the natural place to add "...; see also MASWE v1.0.0 for weakness-level detail" so the router text matches the richer `masvs.md` content, mirroring how `agentic.md` is cross-mentioned from `llm.md`'s intro |
| `README.md:42` | `` | **OWASP MASVS** \| 2.1.0 — [source](https://mas.owasp.org/MASVS/), retrieved 2026-07-22 \| Mobile app security controls (iOS / Android) \| `` | **RECOMMEND UPDATING (not "stale")** — the public coverage matrix is the second natural place to note the MASWE companion resource, consistent with how the LLM/Agentic rows already cross-reference each other (`README.md:46`: "tracked as its own standard, distinct from the LLM Top 10 row above") |
| `docs/SKILL-STRUCTURE.md:41` | Verbatim mirror of `SKILL.md:3`, which does **not** currently mention MASVS's edition or MASWE at all (frontmatter only names "MASVS" with no version) | CHECKED — NONE FOUND as a *stale* reference, since the frontmatter never cited a MASVS-internal detail to begin with. No forced edit here unless the frontmatter description is separately expanded to mention MASWE |
| `skills/owasp-security-audit/references/owasp-urls.json:74-82` | `"MASVS": {...}` plus eight `"MASVS-*"` group keys, no MASWE key | **RECOMMEND ADDING, not fixing** — if the MASWE mention in `masvs.md` includes a canonical URL, add a `"MASWE"` entry here too so `SKILL.md`'s "Link every code you cite" convention (SKILL.md:173-192) can resolve a MASWE citation the same way it resolves everything else |
| `skills/owasp-security-audit/references/vulnerable-patterns.md:350,364` | `## iOS — Keychain (MASVS-STORAGE)`, `## Android — EncryptedSharedPreferences (MASVS-STORAGE)` | CHECKED — NONE FOUND. These cite the stable `MASVS-STORAGE` group code, which MASWE does not rename or replace; safe regardless of whether MASWE is added |

## Cross-Cutting Pattern: Two Independent "Sync Points" Every Update Must Hit

Every one of the four target files has **two** categories of downstream consumer that behave differently and must both be checked:

1. **Value-citing files** (quote a specific ID/number and go silently wrong if unedited): `owasp-urls.json`, `quick_scan.py`, `agentic.md`'s mapping table, `vulnerable-patterns.md`'s index, the two example files (`k8s-rbac.yaml`, `prompt-injection.txt`), and `SKILL.md`'s one-off illustrative example (`LLM05:2025`, `K08` at SKILL.md:175).
2. **Prose-restating files** (describe the edition/scope in sentence form, always in *three* places that must move together): `SKILL.md`'s frontmatter `description:` (line 3) → `docs/SKILL-STRUCTURE.md`'s verbatim mirror (line 41) → `SKILL.md`'s own "Reference file index" section (lines 384-412) → `README.md`'s coverage matrix (lines 40-47). This four-way echo is the exact "zero stale-reference sweep" pattern the v1.0 milestone already established as a Key Decision ("`docs/SKILL-STRUCTURE.md` citations re-synced to the live SKILL.md editions" — see PROJECT.md) and is why the v1.0 gap-closure phase existed at all.

A roadmap phase for any one of the four target files is incomplete unless its scope includes **both** categories, not just the reference file itself.

## Pre-Existing Defect Found During This Research (independent of the v1.1 scope, but in the blast radius)

`skills/owasp-security-audit/assets/examples/k8s-rbac.yaml` lines 5, 7, 10, and 61 already cite the **wrong** K-codes against the *current, unmodified* 2022 `kubernetes-top10.md` — wildcard RBAC is labeled `K02` (should be `K03`) and the plaintext-secret example is labeled `K03` (should be `K08`). `quick_scan.py` gets these right (`"K8s:K03"` for wildcard RBAC at line 159, `"K8s:K08"` for plaintext secrets at line 165), so the scanner and the example file already disagree with each other today, before any 2025-edition work starts. Recommend fixing this in the same phase that touches `kubernetes-top10.md`, since that phase will already be re-reading every K-code in the repo — fixing it as a separate, later pass means re-doing the same grep sweep twice.

## Files Checked With Zero Cross-References Found (safe to leave untouched for the corresponding update)

- `secure-coding-practices/` skill (SKILL.md, README.md, secure-coding-practices.md, references/*, assets/examples/*) — zero `LLM0x`, `K0x`, `ASI0x`, ASVS chapter/requirement-ID, or MASWE citations anywhere in the skill.
- `scripts/lint_skill_md.py` — frontmatter-spec linter; contains no OWASP edition or category-ID literals.
- `scripts/check_version_drift.py` — its two comments naming `MASVS 2.1.0` / `ASVS 5.0.0` are examples of non-drift-triggering strings, not data; both editions are unchanged by this milestone, so the comments stay accurate.
- `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json` — generic plugin metadata; no standard-specific edition or ID text.
- `CONTRIBUTING.md` — names each standard generically (line 25) and cites only unaffected edition numbers (line 66); no category-ID citations.
- The seven non-K8s, non-LLM example files (`broken-access-control.py`, `cryptographic-failures.js`, `injection.js`, `security-misconfiguration.py`, `xss.html`, `logging-monitoring-failures.py`, `api-auth-bypass.js`) — cite only Top 10 `A0x` and API `APIx:2023` codes, never ASVS chapters, K8s K-codes, or LLM codes.
- `skills/owasp-security-audit/references/top10.md`, `api-top10.md` — mention ASVS and OAuth generically (top10.md:431) with no chapter/requirement ID; otherwise scoped entirely to their own standards, no LLM/K8s/ASVS-chapter citations.

## Implications for Roadmap

- **Each of the four target-file phases needs a "sweep" step, not just a "rewrite the reference file" step.** The reference-file edit is the smallest part of the diff; the prose-echo chain (`SKILL.md` frontmatter → `docs/SKILL-STRUCTURE.md` → `SKILL.md` reference-index → `README.md`) and, for LLM/K8s specifically, the value-citing files (`owasp-urls.json`, `quick_scan.py`, example files, `agentic.md`/`vulnerable-patterns.md` index tables) are where a missed edit becomes a public-facing inconsistency.
- **LLM 2025→2026 has the largest blast radius** of the four: 8 files beyond `llm.md` itself carry specific `LLM0x` citations that must be re-verified against the real 2026 category list (not assumed to keep the same numbers), including a full second copy of the category-to-code mapping inside `agentic.md`.
- **Kubernetes 2022→2025 carries a pre-existing defect** (`k8s-rbac.yaml`'s K02/K03/K08 mixup) that should be fixed in the same phase, plus a `quick_scan.py` renumbering decision that depends on confirming the real 2025 per-item pages (the file's own appendix hedges with `[?]` — don't trust it as authoritative).
- **ASVS 5.0.0 remap is self-contained but still touches 4 files outside `asvs.md`** (`SKILL.md` ×2 locations, `docs/SKILL-STRUCTURE.md`, `README.md`) — all four currently describe the *gap* ("not yet remapped") and must be rewritten to describe the *closure*, not just have a version number swapped.
- **MASWE is additive** — the only real risk is under-propagation (adding it to `masvs.md` but forgetting the `SKILL.md` reference-index line and the `README.md` coverage-matrix row, both of which already follow a "mention the companion standard" convention for the LLM/Agentic pair at `README.md:46`).
- **Recommend one explicit verification checklist item per phase:** "run `grep -rn '<old-ID-pattern>'` across the repo (excluding `.git`) after editing the reference file, and confirm zero unintended hits remain outside the intentionally-updated files." This mirrors the exact method used to produce this research file and is what closed the v1.0 gap-closure phase.

## Sources

- Direct `Read`/`grep` inspection of the live repository tree, 2026-09-18 (all file:line citations above are primary evidence, not summarized from memory).
- `.planning/PROJECT.md` — milestone scope and v1.0 Key Decisions (the "docs/SKILL-STRUCTURE.md re-sync" and "ASVS 4.0.3 numbering disclosure deferred" decisions that this research directly extends).
- `.planning/codebase/ARCHITECTURE.md` and `STRUCTURE.md` — consulted for historical context only; **both are stale** (dated 2026-07-19, predate the v1.0 ship — they still describe a retired `skill.json`/`owasp-css.instructions.md`/root-`examples/` layout that no longer exists in the repo). Not relied upon for any specific claim above; superseded by direct repo inspection.
