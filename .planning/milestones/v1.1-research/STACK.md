# Stack Research

**Domain:** OWASP reference-content refresh (Markdown citation/taxonomy update, no runtime code)
**Researched:** 2026-09-18
**Confidence:** HIGH

## Answer: No stack impact — but real script/data blast radius in `scripts/` and `owasp-urls.json`

All four target updates (LLM 2025→2026, Kubernetes 2022→2025, ASVS V-series remap, MASWE mention)
are **pure content edits** to Markdown reference files. None require a new dependency, package,
runtime, script, or build step. The repo's "stdlib-only Python, no heavy runtime deps" constraint
is unaffected.

However, three of the four updates have a **blast radius beyond the named reference file** —
into `skills/owasp-security-audit/scripts/quick_scan.py` (code) and
`skills/owasp-security-audit/references/owasp-urls.json` (structured data). If a phase touches
only the four named `.md` files, those dependents will silently go stale: they will keep emitting
old-edition category codes/titles/URLs with no test or lint failure to catch it (no CI in this
repo; `check_version_drift.py` and `lint_skill_md.py` do not check OWASP category IDs at all).

## Per-Update Impact

### 1. LLM Top 10: 2025 → 2026 edition

**Stack impact:** None (no new tooling).

**Blast radius if categories/IDs change in the 2026 edition:**

| File | What's hardcoded | Risk if LLM0x codes/titles shift |
|------|-------------------|-----------------------------------|
| `skills/owasp-security-audit/scripts/quick_scan.py:171,176` | Pattern `"llm-prompt-fstring"` tagged `"LLM01"`; pattern `"llm-exec-on-output"` tagged `"LLM05"` | If 2026 renumbers Prompt Injection or Improper Output Handling away from LLM01/LLM05, `quick_scan.py` findings will cite the **wrong OWASP category** with no error raised — it's a bare string literal, not a lookup against `llm.md` |
| `skills/owasp-security-audit/references/owasp-urls.json:51-60` | `LLM01:2025`…`LLM10:2025` keys, each with `"title"`, `"edition": "2025"`, `"url"` | `SKILL.md` resolves citation links through this file (SKILL.md:175-180). Stale entries render **2025 titles/URLs under a report that claims 2026 coverage** — a credibility bug the accuracy constraint explicitly warns against |
| `skills/owasp-security-audit/references/agentic.md:29,254-263` | Crosswalk table maps `AG0x`/`ASI0x` agentic risks to `LLM01`–`LLM10` | If LLM category numbers move, this crosswalk becomes wrong (e.g. "AG03 Insecure Output Handling → LLM05" would misfire) |
| `skills/owasp-security-audit/references/vulnerable-patterns.md:25` | Example-file row cites `LLM01/LLM05/LLM06/LLM10` for `prompt-injection.txt` | Same drift risk — a label row, easy to miss |

**Action for the phase:** Before editing `llm.md`, first confirm from the 2026 source whether
category *numbers* moved or only the *year label* changed (OWASP has renumbered before — LLM Top 10
2025 itself renamed "Insecure Output Handling" to "Improper Output Handling" while keeping LLM05).
If numbers move, `quick_scan.py` (2 pattern tags) and `owasp-urls.json` (10 entries) must be updated
in the same phase, not deferred — otherwise the scanner and the citation-link map diverge from the
prose reference the moment `llm.md` ships.

### 2. Kubernetes Top Ten: 2022 → 2025 edition

**Stack impact:** None (no new tooling).

**Blast radius — this is the highest-risk update of the four.** `kubernetes-top10.md` itself
already documents (Appendix, lines 587-600) that the 2022→2025 K-code mapping is **not a
1:1 renumbering** — several 2022 categories merge or shift position:

- 2022 K06 Broken Authentication ≈ 2025 K09
- 2022 K07 Network Segmentation ≈ 2025 K05
- 2022 K08 Secrets Management ≈ 2025 K03
- 2022 K09 Misconfigured Cluster Components ≈ 2025 K07 (merged with old K10)
- 2022 K10 Vulnerable Components ≈ folded into 2025 K07

`quick_scan.py` hardcodes the **2022** numbering directly in its pattern table (no indirection
through `kubernetes-top10.md` or `owasp-urls.json`):

| Line(s) | Pattern id(s) | Hardcoded code | 2022 meaning | Known 2025 mapping |
|---------|---------------|-----------------|---------------|----------------------|
| `quick_scan.py:144,147,150,153` | `k8s-privileged-true`, `k8s-runasroot`, `k8s-hostpath`, `k8s-hostnetwork` | `"K8s:K01"` | Insecure Workload Configurations | **Not listed in the file's own appendix** — must be re-verified against the 2025 index, don't assume K01 is stable |
| `quick_scan.py:159` | `k8s-wildcard-rbac` | `"K8s:K03"` | Overly Permissive RBAC | 2025 K03 = **Secrets Management** (per appendix) — if left unchanged this pattern's citation would point to the *wrong* category after the remap |
| `quick_scan.py:162` | `k8s-automount-sa-true` | `"K8s:K06"` | Broken Authentication | 2025 K06 is unmapped in the appendix; 2022 K06 maps to 2025 **K09** — leaving `"K8s:K06"` in place is very likely wrong post-remap |
| `quick_scan.py:165` | `k8s-secret-plaintext` | `"K8s:K08"` | Secrets Management | 2025 K08 is unmapped; 2022 K08 maps to 2025 **K03** — same failure mode |

`owasp-urls.json:40-49` hardcodes all ten `K01`–`K10` entries with `"edition": "2022"` and 2022-path
URLs (`.../2022/en/src/K0x-...`). These feed `SKILL.md`'s citation-link renderer (SKILL.md:175-180,
which uses `K08` as its own worked example). A 2025 remap that changes numbering but leaves this
JSON untouched will render **2022 URLs and titles as if they were the cited 2025 codes**.

**Action for the phase:** Treat the K8s update as "remap + re-verify 4 quick_scan.py tags + rewrite
10 owasp-urls.json K-entries + re-check the agentic/vulnerable-patterns crosswalk rows that cite
K01/K03/K08" — not a single-file edit. Confirm every new K0x code against the 2025 per-item pages
individually (the current file's own footnote already flags K01/K02/K04/K05/K10 as unconfirmed by
the appendix — do not guess).

### 3. ASVS 5.0.0 V-series remap

**Stack impact:** None (no new tooling, no script touches ASVS content).

**Blast radius:** Minimal and self-contained. `grep` across the repo found **zero** references to
ASVS chapter numbers or `V`-series requirement IDs outside `asvs.md` itself (its own worked example
at line 250, `V2.1.5`, is illustrative prose, not a machine-read value). `quick_scan.py` has no ASVS
patterns at all. `owasp-urls.json:73` only stores one coarse `"ASVS"` entry (title/edition/URL, no
per-requirement IDs) — a V-series remap doesn't require changing it unless the milestone also wants
per-chapter URLs added (not requested). `check_version_drift.py`'s docstring explicitly cites
`ASVS 5.0.0` as an example of a non-plugin version string its regex must **never** flag
(`check_version_drift.py:17-18`) — this is a comment/design note, not a functional dependency, and
is unaffected by a taxonomy remap (the string `5.0.0` itself doesn't change, only the internal
chapter/V-series mapping inside `asvs.md`'s prose).

**Action for the phase:** This is the safest of the four updates — a self-contained content rewrite
of `asvs.md`'s chapter headers/detection tables into the 5.0.0 V-series, with no other file to
touch for consistency.

### 4. MASWE v1.0.0 mention

**Stack impact:** None.

**Blast radius:** None found. `grep` for `MASVS|MASWE` outside `masvs.md` only matches
`check_version_drift.py`'s docstring (same non-functional comment pattern as ASVS above — MASVS
`2.1.0` cited as an example of a legitimate non-plugin version string). `quick_scan.py` has no
MASVS/MASWE patterns. `owasp-urls.json:74-82` stores MASVS/MASVS-* entries only; adding a short
MASWE mention inside `masvs.md`'s prose doesn't require a new JSON entry unless the phase wants
MASWE to be independently citable as a code (not requested by the milestone scope — it's "a short
mention," not a new checklist section).

**Action for the phase:** Lowest-risk update — append prose to `masvs.md`, no dependent files.

## Existing Script Assumptions Worth Flagging to the Roadmapper

| Script | Assumption found | Citation | Breaks when |
|--------|-------------------|----------|-------------|
| `scripts/owasp-security-audit/scripts/quick_scan.py` (path: `skills/owasp-security-audit/scripts/quick_scan.py`) | 8 pattern tuples hardcode OWASP category codes as bare string literals (`"K8s:K01"`, `"K8s:K03"`, `"K8s:K06"`, `"K8s:K08"`, `"K8s:K10"`, `"LLM01"`, `"LLM05"`, plus 5 `Top10:*` tags already out of this milestone's scope) — no lookup against the reference `.md` files or `owasp-urls.json`, so nothing keeps them in sync | `quick_scan.py:144-176` | Kubernetes 2022→2025 remap (4 of the K-tags are provably wrong post-remap per the file's own appendix) and, conditionally, LLM 2026 renumbering |
| `references/owasp-urls.json` | Per-category title/edition/URL triples hardcoded per K0x and LLM0x:2025 code; consumed by `SKILL.md`'s citation-link renderer | `owasp-urls.json:40-60` | Same two updates — stale entries render wrong titles/URLs even if `kubernetes-top10.md`/`llm.md` prose is correctly updated |
| `references/agentic.md` | Crosswalk table (`AG0x`/`ASI0x` → `LLM0x`) assumes current LLM 2025 numbering | `agentic.md:254-263` | LLM 2026 renumbering, if any |
| `references/vulnerable-patterns.md` | Example-file label row cites `LLM01/LLM05/LLM06/LLM10` | `vulnerable-patterns.md:25` and `K01/K03/K08` at line 24 | Either K8s or LLM renumbering |
| `scripts/check_version_drift.py` | Docstring cites `MASVS 2.1.0` / `ASVS 5.0.0` as examples of non-plugin version strings its regex must ignore — **not a functional risk**, included here only to rule it out explicitly | `check_version_drift.py:17-18` | Nothing in this milestone — the regex is scoped to plugin-version-shaped tokens only (badge/`Version:` label), confirmed safe by design comment |
| `scripts/lint_skill_md.py` | No OWASP-content awareness at all — only checks frontmatter/structure | n/a | Nothing in this milestone |

## What NOT to Do

| Avoid | Why | Do Instead |
|-------|-----|------------|
| Editing `kubernetes-top10.md` or `llm.md` in isolation and calling the update done | The file's own appendix (K8s) and the crosswalk tables (LLM) prove other files carry the same codes | Bundle the reference-file edit with the matching `quick_scan.py` tag fix and `owasp-urls.json` entries in the *same* phase/commit |
| Assuming a "2022→2025" or "2025→2026" edition bump is a pure year-label swap | OWASP K8s Top Ten's 2022→2025 mapping is documented as non-1:1 (merges, reordering) | Verify each new code against the live per-item page before reusing an old code number |
| Adding new stdlib scripts or a YAML/ASVS-CSV parser to "solve" the ASVS remap | Not needed — `asvs.md` is prose-only, no code consumes ASVS chapter/V-IDs | Do the remap as a content edit only |
| Introducing a dependency (e.g. `requests`, `pyyaml`) to fetch/validate OWASP pages automatically | Violates the repo's stdlib-only / no-heavy-deps constraint; not needed for a one-time content refresh | Verify manually against the official source URLs, as `asvs.md`/`llm.md`/`kubernetes-top10.md` already do via retrieval-dated citations |

## Sources

- Direct repo inspection (HIGH confidence — primary source, not inferred):
  `skills/owasp-security-audit/scripts/quick_scan.py`,
  `scripts/check_version_drift.py`, `scripts/lint_skill_md.py`,
  `skills/owasp-security-audit/references/{llm,kubernetes-top10,asvs,masvs,agentic,vulnerable-patterns}.md`,
  `skills/owasp-security-audit/references/owasp-urls.json`,
  `skills/owasp-security-audit/SKILL.md`, `.planning/PROJECT.md`.
- `kubernetes-top10.md`'s own "Appendix: 2022 → 2025 cross-reference" (lines 587-600) — cited as the
  in-repo source of the non-1:1 K-code mapping risk; itself marked `[?]` (unverified) by the prior
  research phase, so the roadmapper should treat the *existence* of drift risk as HIGH confidence
  but the *exact* new K0x mapping as unverified until the phase re-checks OWASP's live 2025 pages.

---
*Stack research for: OWASP Security Skills v1.1 (Edition Refresh)*
*Researched: 2026-09-18*
