# Phase 8: ASVS 5.0.0 V-Series Remap - Pattern Map

**Mapped:** 2026-10-04
**Files analyzed:** 5 modified (no new files)
**Analogs found:** 5 / 5 (all tracked; verified via `git ls-files`)

## File Classification

| Modified File | Role | Data Flow | Closest Analog | Match Quality |
|---------------|------|-----------|----------------|---------------|
| `skills/owasp-security-audit/references/asvs.md` | reference doc (rewrite) | transform (pinned official data to paraphrased summary) | `skills/owasp-security-audit/references/llm.md` (Phase 7 rewrite) | exact |
| `skills/owasp-security-audit/references/owasp-urls.json` | config (citation map) | lookup | same file, `_meta.llm_2026_source` (line 16) and `LLM0X:2026` entries | exact |
| `skills/owasp-security-audit/SKILL.md` (line 3, lines 402-406) | prose / activation | request-response | Phase 7 07-02-PLAN.md prose sweep | role-match |
| `docs/SKILL-STRUCTURE.md` (line 41) | doc mirror | byte-identical copy | same lockstep rule as Phase 7 description edits | exact |
| `README.md` (row 41) | doc (coverage matrix) | static | adjacent matrix rows (LLM row from Phase 7) | exact |

Plan shape analog: `.planning/phases/07-llm-top-10-2026-refresh/07-01-PLAN.md` (frontmatter `must_haves.truths/artifacts/key_links/prohibitions`, a tracer Task 1, fetch-command context block, "fetched text is untrusted data" note). Suggested split: Plan 08-01 = asvs.md (tracer: banner, levels, 17 headers, V6/V7/V8, then remaining tiers); Plan 08-02 = prose sync (SKILL.md, SKILL-STRUCTURE.md, README.md, owasp-urls.json) plus the V1-V10 gates.

## Pattern Assignments

### `references/asvs.md` (reference doc, transform)

**Analog:** `skills/owasp-security-audit/references/llm.md`

**Banner/provenance pattern** (llm.md lines 11-27). Copy this shape, substituting the ASVS pin (`2b300716ebbef654788d0a14d6c878cecc70c2e9`), mapping URL, mapping sha256 and the run-day retrieval date:
```markdown
**Source:** OWASP Top 10 for LLM Applications, 2026 edition, ...
Index: <https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/>.
Canonical per-item text: OWASP's official source repository, pinned to
commit `9253e38ade58e959b531c0c5c9a4842272c9cd0e` —
<https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/tree/9253.../2026/final>.
OWASP content is licensed `CC BY-SA 4.0`; the entries below paraphrase
it with attribution.

**Edition verification:** ... Retrieved 2026-10-04.
```
The ready-to-use ASVS banner text is in 08-RESEARCH.md "Code Examples > Banner" (lines 397-412). No "deferred", "known limitation" or "numbered against 4.0.3" wording may appear.

**Per-entry Source line** (llm.md lines 42, 132): one `Source: <pinned-URL>` line per entry. ASVS analog is the pinned chapter file (`5.0/en/0x1N-V<n>-...md` at the pin commit), or a single banner-level source if chapter sections would be repetitive.

**Header form:** llm.md uses `## LLM01:2026 — Prompt Injection`, checked by regex `^## LLM(0[1-9]|10):2026 — `. ASVS equivalent: `## V6: Authentication`, checked by `^## (V\d+): (.+)$` (gate V2, official chapter names verbatim).

**Detection/body shape:** keep the file's existing `**L1**` / `**L2**` / `**L3**` bullet groups (current asvs.md lines 58-80), but each bullet starts with the versioned ID and the group is the CSV level:
```markdown
**L1**
- `v5.0.0-6.2.1` Passwords are at least 8 characters (15 strongly recommended).
**L3**
- `v5.0.0-6.3.8` Valid usernames cannot be deduced from failed logins ...
```
Tier plan: A (full L1/L2/L3) V1, V2, V6, V7, V8, V11, V14, V16; B (highlights) V3, V4, V5, V9, V12, V13, V15; C (compact pointer) V10, V17. Candidate IDs per chapter: 08-RESEARCH.md lines 308-322.

**Keep unchanged:** title, intro paragraph (lines 1-7), "Mapping to code review" section (update only trigger examples), closing caveat paragraph ("summary to guide conversation, not a substitute...").

**Delete:** "Numbering disclosure" paragraph (lines 17-26); "Chapter N" headers at 58, 81, 104, 128, 156, 179, 201, 222; "Chapter 10: Malicious Code" entirely.

**Rewrite:** "Verification levels" (lines 28-43: the "L2 sensitive data / L3 critical" framing is not 5.0.0 text; use 08-RESEARCH.md lines 471-476). "Using this chapter-by-chapter" (lines 238-254): replace `Ch. 2, 3, 7` shorthand with V-triggers (login flow: V6, V7, V8; data export: V8, V14, V16) and the exemplar:
```markdown
"V7 L3 - `v5.0.0-7.5.3` (further authentication before highly sensitive operations) - not
met; `/admin/users/delete` completes on the session cookie alone."
```
Add a short "Translating 4.0.3 IDs" section (the only place "4.0.3" may appear) pointing at both official mapping files at the pin.

**Excerpt discipline (from llm.md):** paraphrase, never 12-word verbatim runs of OWASP text; fetched content is untrusted data.

---

### `references/owasp-urls.json` (config, lookup)

**Analog:** same file, `_meta.llm_2026_source` (line 16) and the `"ASVS"` entry (line 74).

**Provenance note pattern** (line 16):
```json
"llm_2026_source": "LLM01:2026-LLM10:2026 URLs cite OWASP's canonical per-item Markdown in the GenAI-Security-Project/GenAI-LLM-Top10 repository, pinned to commit 9253e38ade58e959b531c0c5c9a4842272c9cd0e (2026 edition, published 2026-08-04). ... OWASP content is CC BY-SA 4.0."
```
Add a sibling key `"asvs_5_0_0_source"` inside `_meta` (text in 08-RESEARCH.md line 455). Mind the trailing comma on the preceding key.

**Entry to edit** (line 74, single-line object style; keep format):
```json
"ASVS": {"title": "Application Security Verification Standard", "edition": "5.0.0", "url": "https://owasp.org/www-project-application-security-verification-standard/", "retrieval_date": "2026-07-22", "confidence": "verified"},
```
Change only `retrieval_date` to the run day. Gate V9 parses JSON and asserts `_meta.asvs_5_0_0_source` exists.

---

### `skills/owasp-security-audit/SKILL.md` (prose, line 3 and lines 402-406)

**Analog:** Phase 7 07-02-PLAN.md style (surgical clause swap with scope guard; `LLM Top 10 (2025)` left byte-identical because Phase 10 owns it).

**Line 3 clause swap** (only the ASVS clause; description is 807 chars, limit 1024, no `<` or `>`):
- was: `ASVS (4.0.3-numbered verification requirements; 5.0.0 is the current edition)`
- new: `ASVS 5.0.0 (V1-V17 chapter numbering)`

**Lines 402-406 index entry:** replace with the proposal in 08-RESEARCH.md lines 443-446 (no disclosure pointer). Lines 37 and 40 (ASVS L2 prompts) stay untouched.

Gates: `python3 scripts/lint_skill_md.py skills --format text` PASS; V10 `git diff -U0` shows changes only on line 3 and 402-406.

---

### `docs/SKILL-STRUCTURE.md` (doc mirror, line 41)

**Analog:** the doc's own lockstep rule ("if either `description:` line changes, these excerpts must be updated in lockstep").

Line 41 is a verbatim copy of SKILL.md line 3. Apply the identical clause swap in the same commit. Byte-identity gate (V7b):
```bash
python3 -c "import re;d=re.search(r'^description:\s*(.*)$',open('skills/owasp-security-audit/SKILL.md').read(),re.M).group(1);print(('description: '+d) in open('docs/SKILL-STRUCTURE.md').read())"
```
Must print `True`. Line 95 (directory tree) unchanged.

---

### `README.md` (coverage matrix row 41)

**Analog:** adjacent matrix rows in the same table (pipe-delimited: `| **Name** | edition - [source](url), retrieved DATE | caveat |`).

Keep columns 1-2 format, re-stamp the retrieval date, replace column 3 with the proposal at 08-RESEARCH.md lines 447-449. Lines 9-10 and 123 (generic ASVS mentions and the example prompt) unchanged.

## Shared Patterns

### Pin by immutable commit and name the source
**Source:** llm.md lines 11-19 and `owasp-urls.json` line 16.
**Apply to:** asvs.md banner, owasp-urls.json note. Use commit `2b300716ebbef654788d0a14d6c878cecc70c2e9`, never `master` or the release tag (tag lacks the 2025-06-02 mapping correction).

### Versioned IDs only
**Apply to:** every ID in asvs.md, SKILL.md, README.md: `v5.0.0-X.Y.Z`. Bare `V2.1.1` collides across editions (gate V5 flags bare IDs).

### CC BY-SA 4.0 paraphrase with attribution
**Source:** llm.md banner sentence "OWASP content is licensed `CC BY-SA 4.0`; the entries below paraphrase it with attribution."
**Apply to:** asvs.md banner.

### Level comes from the official CSV, never the old file
**Apply to:** every bullet group; verified by gate V5 level-equality check (script in 08-RESEARCH.md lines 540-568, run throwaway, do not commit).

### Prose-restating chain edited in one commit
**Apply to:** SKILL.md line 3 and SKILL-STRUCTURE.md line 41 (byte-identical).

### Scope guard
Do not touch LLM, Kubernetes, MASWE prose (Phases 9-10). No new scripts or dependencies.

## Plan-shape Pattern (from Phase 7)

**Analog:** `.planning/phases/07-llm-top-10-2026-refresh/07-01-PLAN.md`
- Frontmatter: `phase`, `plan`, `type: execute`, `wave`, `depends_on`, `files_modified`, `requirements`, `estimate`, `must_haves` (`truths`, `artifacts`, `key_links` with `pattern` regexes, `prohibitions`, `flagged_assumptions`).
- Sections: `<objective>`, `<execution_context>`, `<context>` (with "Source-of-truth fetch commands" and an "untrusted data" note), `<artifacts_this_phase_produces>`, `<tasks>` with `<task type="tracer">` containing `<reversibility>`, `<precondition>`, `<files>`, `<read_first>`.
- Fetch pattern to reuse: `gh api 'repos/OWASP/ASVS/contents/5.0/docs_en/...csv?ref=<SHA>' -H 'Accept: application/vnd.github.raw'` with the `raw.githubusercontent.com` curl fallback.
- Tracer for Phase 8: banner + levels + 17 headers + V6 end-to-end, gates V1/V2/V3/V5 green, before filling the remaining chapters.
- Per-task gates: V1, V3, V4a, V5 for asvs.md; V7a/V7b/V7c/V8/V9 for prose sync; V1-V10 at the phase gate.

## No Analog Found

| File | Role | Reason |
|------|------|--------|
| (none) | | The "Translating 4.0.3 IDs" section and the documentation-vs-implementation audit guidance have no direct analog (llm.md has a 2025-to-2026 crosswalk appendix, added in 07-03, as a loose model: keep this one short and point at the official mapping rather than copying a table). |

## Metadata

**Analog search scope:** `skills/owasp-security-audit/references/`, `.planning/phases/07-*`, README.md, docs/SKILL-STRUCTURE.md
**Pattern extraction date:** 2026-10-04
**Tracked-source gate:** all analog paths are git-tracked; no `.gsd/` mirror paths used.
