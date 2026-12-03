# Phase 11: Pre-Baseline Debt Paydown - Research

**Researched:** 2026-11-14
**Domain:** Markdown reference-content debt (ASVS 5.0.0 enumeration), skill-instruction wording, repo packaging hygiene, baseline-SHA bookkeeping. No runtime code, no external packages.
**Confidence:** HIGH (every count, line anchor and gate result below was produced or read this session)

> No CONTEXT.md exists for this phase (user chose to continue without discuss-phase), so there is no `<user_constraints>` block. The binding inputs are ROADMAP.md Phase 11 success criteria and REQUIREMENTS.md DEBT-01..04, copied in `<phase_requirements>` below.

<phase_requirements>
## Phase Requirements

| ID | Description | Research Support |
|----|-------------|------------------|
| DEBT-01 | `asvs.md` enumerates ASVS 5.0.0 V10 and V17 as versioned `v5.0.0-X.Y.Z` bullets at their CSV levels, sourced from the pinned OWASP/ASVS commit, so every chapter is complete | Exact shortfall (V10: 33 distinct IDs short, V17: 12; 48 bullets missing), full ID/level inventory, CSV format, verification script, bullet style, checker pitfalls |
| DEBT-02 | Audit `SKILL.md` no longer says "read end-to-end" for ASVS; points to chapter-scoped reading | Exact lines 39-42 quoted, replacement wording, lint/mirror mechanics (description untouched) |
| DEBT-03 | Nine deferred nits each fixed or closed with a reason | Per-nit current-state audit: 2 already resolved (close with commit), 7 still open (fix), with file/line and suggested text |
| DEBT-04 | `tests/` ships publicly (recipe pathspec + README tree) and CONTRIBUTING documents `python3 -B -m unittest discover` | Locations of recipe, README tree, CONTRIBUTING insertion points; clean-clone run passes; NOTICE gap in the recipe |
</phase_requirements>

## Summary

This is a content-and-bookkeeping phase with no new libraries. The one large piece of work is DEBT-01: `asvs.md` currently holds 300 distinct `v5.0.0-` IDs against 345 in the pinned CSV. Chapters V1-V9 and V11-V16 already match the CSV exactly (verified per chapter below). The entire gap is V10 (36 requirements, only 3 IDs appear, all incidentally in a range sentence and the translation notes) and V17 (12 requirements, none appear). That is 48 bullets to write (45 new distinct IDs). The pinned CSV is fetchable from `raw.githubusercontent.com` at commit `2b300716...` and I fetched it; its per-level totals (70/183/92) agree with the chapter table already in `asvs.md`.

DEBT-02 is a three-sentence edit at `SKILL.md` lines 39-42 (body only). The frontmatter `description` stays untouched, so the `docs/SKILL-STRUCTURE.md` mirror stays byte-identical. DEBT-03: of nine nits, two are already resolved by later commits and can be closed with a named commit (Phase 7 IN-04 by `3d5d59c`; Phase 7 IN-02 by `1716d77` and `3d5d59c`, leaving only a cosmetic table-width remainder), and seven remain open as small wording edits (Phase 6 IN-01, Phase 7 IN-03, Phase 8 IN-01/02, Phase 9 IN-01/02/03). DEBT-04 is three doc edits plus one decision: the recipe pathspec lives only in archived `10-03-SUMMARY.md` and in prose in ROADMAP.md, and it is also missing `NOTICE`, a product file added after the recipe was written.

All four gates (`lint_skill_md.py`, `check_edition_consistency.py`, `check_version_drift.py`, `unittest discover`) pass today at HEAD `f6435b8`, including from a fresh `git clone` of the repo. Phase 11 must keep them green and then record a baseline SHA. Because a commit cannot contain its own hash, the SHA recorded in STATE.md must be the last product-file commit, recorded in a later `.planning/`-only commit.

**Primary recommendation:** Three sequential plans: (01) ASVS V10/V17 enumeration plus the two asvs.md nits and an offline count test; (02) SKILL.md chapter-scoped wording plus the remaining nits and the disposition table; (03) `tests/` packaging docs, recipe pathspec fix, closing gates, baseline SHA record. Sequential because README.md is touched by all three.

## Architectural Responsibility Map

This is a markdown/script repo with no client/server tiers. Responsibility is by file role.

| Capability | Primary owner | Secondary | Rationale |
|------------|---------------|-----------|-----------|
| ASVS requirement text and IDs | `skills/owasp-security-audit/references/asvs.md` | `owasp-urls.json`, README ASVS row (edition/date only) | Reference layer is the single lookup index; the pinned CSV is the upstream source of truth |
| Auditor reading strategy (chapter-scoped) | `skills/owasp-security-audit/SKILL.md` body | `asvs.md` "Using this chapter-by-chapter" | Workflow lives in SKILL.md; `asvs.md` already documents the chapter-by-chapter procedure |
| Description mirror guard | `scripts/check_edition_consistency.py` | `scripts/lint_skill_md.py` | Mirror check compares SKILL.md `description:` to `docs/SKILL-STRUCTURE.md` byte for byte |
| Regression tests | `tests/` (unittest) | `scripts/` guards | Stdlib only; public release must carry them |
| Release pathspec | `.planning/` recipe notes (planning-only) | README tree (public) | The recipe is operator procedure, never shipped; the README tree is the public description |
| Baseline SHA | `.planning/STATE.md` line 39 | later `benchmark/RESULTS.md` (Phase 14) | Frozen pointer the Phase 14 harness stages with `git archive` |

## Project Constraints (from CLAUDE.md)

Extracted from `/Users/mkh/CyberSecurity/OWASP-Security-Skills/.claude/CLAUDE.md` and the user's global `CLAUDE.md`:

- **Accuracy:** every OWASP version number, category and control ID must be verified against official OWASP sources. Do not invent requirement IDs or thresholds. This is the original reason ASVS V10/V17 were deferred.
- **Format:** conform to the Agent Skills spec (`SKILL.md` + frontmatter + progressive disclosure). Chapter-scoped reading (DEBT-02) is exactly the progressive-disclosure intent.
- **Tech stack:** Markdown first, optional stdlib Python; no heavy runtime dependencies. A unittest, not pytest.
- **Compatibility:** preserve existing content value; this is a refresh.
- **Surgical changes:** every changed line must trace to a DEBT item; do not "improve" adjacent text; mention unrelated dead code rather than delete it.
- **Goal-driven:** state verifiable success criteria (see Validation Architecture).
- **GSD workflow:** file edits go through a GSD workflow; STATE.md verbs no-op on this prose STATE.md, so update it by hand.
- **Project memory (binding):** never push or tag local `main`; local `main` is intentionally divergent from public `origin/main`; `.planning/` is gitignored but tracked, so new planning files need `git add -f`; sequential `gsd-execute-phase` runs here have marked phases complete before verification, so reconcile tracking by hand.
- **Licensing split (NOTICE):** `skills/*/references/` is CC BY-SA 4.0; everything else MIT. New ASVS bullets are adaptations: paraphrase, keep the license header (asvs.md line 3) and the Source line. CONTRIBUTING: do not copy OWASP text into MIT paths.
- **Example placeholders / installer:** `install.sh` asserts exactly 9 files in `assets/examples/` (ROADMAP note); add nothing there.

## DEBT-01: ASVS V10 / V17 enumeration

### Source and format of the pinned CSV

[VERIFIED: fetched this session] `https://raw.githubusercontent.com/OWASP/ASVS/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv` returned a 345-row file, sha256 `98c8fe911b9edb403af8ee05d3ce8201ecac2659e313b053890a62847cdcf680` (record this in the plan so the executor can confirm a re-fetch is the same bytes; a raw URL pinned to a commit SHA is immutable).

Header line, quoted verbatim:

```
chapter_id,chapter_name,section_id,section_name,req_id,req_description,L
```

- Level column is named `L` and holds a bare integer `1`, `2` or `3` (not `L1`). Each requirement carries exactly one level, the lowest at which it applies (matches `asvs.md` lines 38-47).
- `req_id` is `V<chapter>.<section>.<req>` (for example `V10.4.1`). The `asvs.md` form is `v5.0.0-` plus `req_id` with the leading `V` dropped (`v5.0.0-10.4.1`).
- 345 rows, 345 distinct `req_id`s; levels `{'1': 70, '2': 183, '3': 92}`.
- `req_description` is quoted CSV text with embedded commas; parse with `csv.DictReader`, never `split(",")`.

### Per-chapter counts: CSV versus `asvs.md` (distinct `v5.0.0-X.Y.Z` IDs)

[VERIFIED: computed this session with `/…/scratchpad/count.py` from the fetched CSV and the repo file at HEAD `f6435b8`]

| Chapter | Name | CSV count | CSV L1/L2/L3 | `asvs.md` distinct IDs | Short by |
|---------|------|-----------|--------------|------------------------|----------|
| V1 | Encoding and Sanitization | 30 | 8/19/3 | 30 | 0 |
| V2 | Validation and Business Logic | 13 | 4/7/2 | 13 | 0 |
| V3 | Web Frontend Security | 31 | 8/11/12 | 31 | 0 |
| V4 | API and Web Service | 16 | 2/8/6 | 16 | 0 |
| V5 | File Handling | 13 | 4/5/4 | 13 | 0 |
| V6 | Authentication | 47 | 13/22/12 | 47 | 0 |
| V7 | Session Management | 19 | 6/12/1 | 19 | 0 |
| V8 | Authorization | 13 | 4/3/6 | 13 | 0 |
| V9 | Self-contained Tokens | 7 | 4/3/0 | 7 | 0 |
| **V10** | **OAuth and OIDC** | **36** | **5/24/7** | **3** | **33** |
| V11 | Cryptography | 24 | 3/11/10 | 24 | 0 |
| V12 | Secure Communication | 12 | 3/6/3 | 12 | 0 |
| V13 | Configuration | 21 | 1/12/8 | 21 | 0 |
| V14 | Data Protection | 13 | 2/7/4 | 13 | 0 |
| V15 | Secure Coding and Architecture | 21 | 3/10/8 | 21 | 0 |
| V16 | Security Logging and Error Handling | 17 | 0/16/1 | 17 | 0 |
| **V17** | **WebRTC** | **12** | **0/7/5** | **0** | **12** |
| **Total** | | **345** | 70/183/92 | **300** | **45** |

Notes the planner must not trip on:

- The three V10 IDs already counted (`10.4.1`, `10.4.5`, `10.4.9`) appear only as range endpoints in the compact paragraph (asvs.md V10 section, "`v5.0.0-10.4.1` to `v5.0.0-10.4.5`") and in the "Structural notes" (`v5.0.0-10.4.9`). Zero V10 requirements are real bullets today. Bullet-level check: 297 bullets exist, 48 are missing (36 + 12). Distinct-ID check: 300 present, 45 missing. Both views point at the same two chapters.
- No chapter has extra (non-CSV) IDs; `extra` is empty everywhere.
- The chapter table in `asvs.md` (lines 59-82) and the "Verification levels" paragraph (345; 70/183/92) already carry the correct totals; they need no change for DEBT-01.

### The 48 requirements to enumerate (ID and CSV level only; text must be fetched from the CSV)

[VERIFIED: fetched CSV, rows for chapters V10 and V17]

**V10 OAuth and OIDC** (Sections as already listed in asvs.md: 10.1 Generic OAuth and OIDC Security; 10.2 OAuth Client; 10.3 OAuth Resource Server; 10.4 OAuth Authorization Server; 10.5 OIDC Client; 10.6 OpenID Provider; 10.7 Consent Management)

- **L1 (5):** 10.4.1, 10.4.2, 10.4.3, 10.4.4, 10.4.5
- **L2 (24):** 10.1.1, 10.1.2, 10.2.1, 10.2.2, 10.3.1, 10.3.2, 10.3.3, 10.3.4, 10.4.6, 10.4.7, 10.4.8, 10.4.9, 10.4.10, 10.4.11, 10.5.1, 10.5.2, 10.5.3, 10.5.4, 10.5.5, 10.6.1, 10.6.2, 10.7.1, 10.7.2, 10.7.3
- **L3 (7):** 10.2.3, 10.3.5, 10.4.12, 10.4.13, 10.4.14, 10.4.15, 10.4.16

**V17 WebRTC** (17.1 TURN Server; 17.2 Media; 17.3 Signaling)

- **L1 (0):** none. Do not write an `**L1**` heading for V17 (V16's section sets the precedent: only levels that have requirements get a heading).
- **L2 (7):** 17.1.1, 17.2.1, 17.2.2, 17.2.3, 17.2.4, 17.3.1, 17.3.2
- **L3 (5):** 17.1.2, 17.2.5, 17.2.6, 17.2.7, 17.2.8

Within each level, order bullets by ID (V16 section shows this).

### Existing file shape to match

[VERIFIED: Read `asvs.md` lines 747-800, 1153-1230 this session]

Each enumerated chapter follows: `## V<n>: Name` heading, a one-to-two sentence scope paragraph, `Source: <blob URL pinned to the commit>`, `Sections: …` line, then `**L1**` / `**L2**` / `**L3**` headings (bold, on their own line, no `#`), each followed by bullets of the form:

```
- `v5.0.0-16.2.1` Each log entry has the metadata (when, where, who, what)
  needed to reconstruct the timeline of an event in detail.
```

Hard-wrapped near 80 columns with a two-space continuation indent, followed by `---` before the next chapter. The V10 and V17 sections keep their existing heading, scope paragraph, `Source:` and `Sections:` lines; replace only the trailing "The chapter has N requirements … Open the Source chapter …" paragraph with the level-grouped bullets. Remove that paragraph rather than leaving "Open the Source chapter" fetch-instruction prose, since the point of DEBT-01 is that the file is self-sufficient offline.

V10 and V17 Source URLs already in the file (do not change): `…/5.0/en/0x19-V10-OAuth-and-OIDC.md` and `…/5.0/en/0x26-V17-WebRTC.md` at the pinned commit.

Paraphrase rule: bullets are CC BY-SA 4.0 adaptations in the file's own words; keep every number, threshold, algorithm name and RFC reference exactly as the CSV states (the Phase 8 review compared every number per bullet against the CSV and found no unexplained differences, and Phase 11 should hold the same bar).

### Other edits in `asvs.md` that DEBT-01 triggers (and ones it does not)

- Needed: none of the chapter-table counts change. The V10 "Its five L1 requirements" sentence disappears with the compact paragraph.
- Optional, one-line, in the same file: "Using this chapter-by-chapter" step 3 says "Remember that V16 has no L1 requirements." V17 also has none (the table note under the chapter table already says "V16 and V17 have no L1 requirements"). Leave it unless the planner wants parity. Not required by any success criterion. Planner choice: Plan 01 Task 1 Step B2 adds V17 to that sentence, since enumerating V17 is what leaves it incomplete.
- Retrieval date (decision, see Open Questions Q1): the banner ends "… Retrieved 2026-10-04." The V10/V17 rows are being read on 2026-11-14.

### Checker coupling pitfalls (read before touching the banner)

[VERIFIED: Read `scripts/check_edition_consistency.py` lines 142-160]

`check_readme_matrix` does `re.findall(r"Retrieved (\d{4}-\d{2}-\d{2})", <asvs.md>)` and compares the FIRST match (`banner[0]`) with the date after `retrieved ` in the README ASVS row cell (README.md line 72, currently `retrieved 2026-10-04`). Consequences:

1. If the banner date is bumped, README row 72 must be bumped in the same commit or the checker fails.
2. Never add a new capitalised "Retrieved YYYY-MM-DD" earlier in the file than the banner.
3. `owasp-urls.json` line 76 (`"ASVS": … "retrieval_date": "2026-10-04"`) is not checked by the script, but should move with the other two or the three drift apart.
4. Stale-pattern rules scan every tracked text line, including new V10/V17 bullets. The relevant rules: `asvs-4.0.3` (`4\.0\.3`), `asvs-4-edition` (`ASVS\s*v?4(?:\.\d)?\b`), `masvs-level` (`MASVS[ -]L[123]\b`). V10/V17 content must not contain `4.0.3` outside the existing allow-listed "Translating 4.0.3 IDs" section, and must not write "ASVS v4".

### Verification script for DEBT-01 (run once by the executor, not shipped)

[VERIFIED: ran this session against HEAD; reports `csv 345 bullets 297 missing 48 extra [] dupes [] misfiled {}` and V10 0/36, V17 0/12 today, exit 1; expected after the work: `bullets 345 missing 0`, exit 0]

```python
# python3 -I verify_asvs.py <csv> <asvs.md>   (scratch dir, not the repo)
import csv, re, sys
csv_path, md_path = sys.argv[1], sys.argv[2]
want = {r["req_id"][1:]: (r["chapter_id"], "L" + r["L"])
        for r in csv.DictReader(open(csv_path, newline="", encoding="utf-8"))}
got, dupes, chapter, level = {}, [], None, None
for line in open(md_path, encoding="utf-8"):
    m = re.match(r"## (V\d+): ", line)
    if m: chapter, level = m.group(1), None; continue
    if line.startswith("## "): chapter = None; continue
    m = re.match(r"\*\*(L[123])\*\*\s*$", line)
    if m: level = m.group(1); continue
    m = re.match(r"- `v5\.0\.0-(\d+\.\d+\.\d+)`", line)
    if m and chapter:
        if m.group(1) in got: dupes.append(m.group(1))
        got[m.group(1)] = (chapter, level)
bad = {i: (got[i], want[i]) for i in got if i in want and got[i] != want[i]}
missing, extra = sorted(set(want) - set(got)), sorted(set(got) - set(want))
print("csv", len(want), "bullets", len(got), "missing", len(missing), "extra", extra, "dupes", dupes, "misfiled", bad)
sys.exit(0 if not (missing or extra or dupes or bad) else 1)
```

This checks ID set, chapter, and level heading placement. It is stricter than the success-criterion wording (count of distinct IDs per chapter equals CSV), so it implies it. The simple success-criterion form is `len(set(re.findall(r"v5\.0\.0-(\d+\.\d+\.\d+)", text)))` per chapter prefix, equal to the table in this document.

### Optional offline guard (recommended, in `tests/`)

A `tests/test_asvs_chapters.py` unittest can embed the 17 per-chapter counts (the CSV table above, plus the L1/L2/L3 splits) and assert, offline, that `asvs.md` bullets under each `## V<n>:` heading equal them and that each `**L#**` group count matches. That makes SC1 a permanent regression check and gives DEBT-04's `tests/` something more to ship. It must not contain the strings `4.0.3` or `ASVS v4` (the stale scan reads `tests/*.py`; verified `tests/test_quick_scan.py` currently passes the scan). Treat as discretionary; the success criteria do not require it. [ASSUMED: planner may prefer to keep this phase to docs only.] RESOLVED (A1): accepted by the orchestrator; Plan 01 Task 3 adds the test.

## DEBT-02: chapter-scoped ASVS reading in the audit SKILL.md

[VERIFIED: Read `skills/owasp-security-audit/SKILL.md` lines 1-60 and 380-422; `grep -n "end-to-end"` over the file returns only line 40]

Current text, `SKILL.md` lines 39-42, verbatim:

```
For a standard-by-standard compliance review ("check this against
ASVS Level 2"), read the reference file end-to-end and walk through
each relevant requirement. Otherwise, treat the reference as a lookup
index — grep for the categories the code triggers.
```

Problem: the sentence is generic over all references but `asvs.md` is now 1,291 lines (the next largest is `kubernetes-top10.md`/`top10.md` at 656; MASVS 360). After DEBT-01 it will be ~1,450 lines. Phase 8 WR-02 already described the conflict with `asvs.md`'s own "Using this chapter-by-chapter" (lines ~1229-1255), which says to identify chapters first.

Suggested replacement (keep it to the same 4-5 lines so the body stays near 418 lines; the lint limit is 500):

```
For a standard-by-standard compliance review of a small reference
("is this MASVS-compliant?"), read the whole reference and walk
through each relevant requirement. For ASVS, do not read
`references/asvs.md` start to finish: map the code under review to V-chapters
using the chapter table, then read only those chapters (see "Using
this chapter-by-chapter" in the file). Otherwise, treat the references as
lookup indexes: grep for the categories the code triggers.
```

Requirements on the wording:
- The phrase "end-to-end" must not remain in an instruction to read `asvs.md` (SC2). Simplest check: `grep -n "end-to-end" skills/owasp-security-audit/SKILL.md` returns nothing, because the whole sentence is rewritten. [ASSUMED: if the planner wants to keep "end-to-end" for the non-ASVS references, the grep check must instead assert no ASVS-adjacent hit.] RESOLVED (A2): the phrase is dropped entirely, so the check is a grep count of 0 (Plan 02 Task 1).
- Must say "map the code under review to V-chapters and read those chapters" in substance.
- Do not touch lines 1-4 (frontmatter) at all.

### Lint and mirror mechanics

[VERIFIED: ran all three guards at HEAD; Read `scripts/lint_skill_md.py` and `scripts/check_edition_consistency.py`]

- `scripts/lint_skill_md.py <path> [--format text]` extracts the leading `---`…`---` block by regex (`FRONTMATTER_RE`), checks name, description length (limit 1024; audit description is 831), no `<`/`>` in frontmatter, body line count (limit 500 "guidance", advisory-style but reported as a check; audit body is 418 lines), and that only `references`, `scripts`, `assets` subdirectories exist next to `SKILL.md`. Exit 0 pass, 1 fail, 2 bad path.
- `check_mirror` in `check_edition_consistency.py` finds each `skills/*/SKILL.md` `description:` line (single line, `^description:.*$`) and requires it to occur exactly once, byte for byte, in `docs/SKILL-STRUCTURE.md` (that file's line 41). Editing only the body cannot break it. Run it after the edit anyway.
- A body edit must not introduce `<` or `>` into the frontmatter (not applicable to a body edit) and must keep the body under 500 lines.

Out of scope, mention only: `skills/secure-coding-practices/SKILL.md` line 73 also says "read the reference end-to-end" for its own checklist reference. DEBT-02 targets the audit skill and `asvs.md` only; leave line 73 alone. [VERIFIED: grep]

## DEBT-03: the nine deferred nits, current state and recommended disposition

Source: the nits are recorded in `.planning/milestones/v1.1-phases/0{6,7,8,9}-*/0N-REVIEW.md` (Read this session). Line numbers in those reviews have drifted; the table gives the current anchors, checked at HEAD. "Fixed in" cites a commit found with `git blame`/`git log` this session. Each disposition below must be written to a recorded artifact (recommendation: a table in the Plan 02 SUMMARY, plus updating the STATE.md "Deferred Items" row for wording nits); SC3 wants either a named commit or a one-line reason.

| # | Nit | Review text (short) | Current state at HEAD `f6435b8` | Recommended disposition | Touches |
|---|-----|--------------------|---------------------------------|-------------------------|---------|
| 1 | Phase 6 IN-01 | Heading "2025 category descriptions" silently omits K06/K08 | Still open. `kubernetes-top10.md:645` heading has no note; K06/K08 are in the "New in 2025" table just above (the "K06/K08 boundary" paragraph sits between) | FIX. Add one line under line 645: "(K06 and K08 are net-new in 2025 and are described in the 'New in 2025' table above, not repeated here.)" | `references/kubernetes-top10.md` |
| 2 | Phase 7 IN-02 | Overlong LLM09 line; `vulnerable-patterns.md` index row too wide and non-numeric code order | Partly fixed. LLM09 paragraph re-wrapped (`llm.md` lines ~527-540, all <= 70 cols; blame `1716d77`). Code order is now numeric `LLM01/02/03/06` (blame `3d5d59c`). Remaining: the row at `vulnerable-patterns.md:25` is 106 chars wide against an 88-char header, but data rows at lines 18-24 (7 of 9) are already 89-94 chars, so the table was never aligned | CLOSE with reason: "line wrap fixed in 1716d77, code order fixed in 3d5d59c; remaining width mismatch is cosmetic and pre-existing in 7 of 9 rows, markdown renders identically". (Realigning the whole 9-row table is the alternative; not recommended under surgical-changes.) | none (or `vulnerable-patterns.md` if realigned) |
| 3 | Phase 7 IN-03 | LLM01 first snippet "never string concatenation" overclaims; only the second block carries the NOTE | Still open. `llm.md:85` reads `# Role-separated messages API, never string concatenation`; the NOTE is in the second block | FIX. Append one comment line to the first block, ASCII only: `# NOTE: role separation reduces non-adaptive attacks only; it does not solve injection.` (keep ASCII: `llm.md` was the subject of the invisible-character fix 6c3f1d8, avoid any literal non-ASCII) | `references/llm.md` |
| 4 | Phase 7 IN-04 | `prompt-injection.txt` sections out of numeric order (01, 10, 03, 06) | Fixed incidentally. Sections now `LLM01:2026` (line 8), `LLM02:2026` (81), `LLM03:2026` (132), `LLM06:2026` (215), numeric | CLOSE: "fixed in 3d5d59c (relabel to LLM02:2026 made the order 01/02/03/06)" | none |
| 5 | Phase 8 IN-01 | "about 70%" understates L1+L2 (253/345 = 73.3%) | Still open. `asvs.md:43-44` "L1 plus L2 together make up / about 70% of the standard." | FIX. Replace with "about three quarters (253 of 345)" (70 + 183 = 253, verified from the CSV) | `references/asvs.md` |
| 6 | Phase 8 IN-02 | Two list items break the 80-col wrap | Still open at `asvs.md:833` (95 cols, V11.2.2 bullet) and `asvs.md:1029` (100 cols, V14.3.1 bullet). Line numbers shift by +/- the DEBT-01 insertion; locate by text ("cryptographic break can be answered", "authenticated is wiped from client storage") | FIX. Re-wrap those two bullets to ~80 cols, content unchanged. Do this before or after DEBT-01 consistently (same file, same plan) | `references/asvs.md` |
| 7 | Phase 9 IN-01 | "namely" reads as exhaustive profile list; attribution differs from OWASP wording | Still open. `masvs.md` Structure intro (lines ~19-27): "…moved them to the MAS Testing Profiles (<…/Profiles/>), namely the security profiles MAS-L1 …" | FIX the exhaustiveness part. Verified on mas.owasp.org/Profiles/ this session: "In addition to the default L1, L2, R and P profiles, OWASP MAS also provides specialized profiles … MAS-EUDIW - EU Digital Identity Wallet". Reword: "…the default profiles are the security profiles MAS-L1 (Essential Security), MAS-L2 (Advanced Security) and MAS-R (Resilient Security) and the privacy profile MAS-P (Baseline Privacy); specialized profiles such as MAS-EUDIW also exist." CLOSE the attribution half with reason: the "moved them to the MAS Testing Profiles" claim is supported by the Phase 9 research (v2.0.0 release body) and the Profiles page; the reviewer judged it "defensible but not OWASP's phrasing" (the v2.0.0 announcement says "We are moving the levels to the MASTG tests") and proposed rewording, so a closing reason must quote both halves. Do not write "MASVS L1"/"MASVS-L1": rule `masvs-level` (`MASVS[ -]L[123]\b`) fails the checker | `references/masvs.md` |
| 8 | Phase 9 IN-02 | MASWE-0001's single group cell hides its second MASVS mapping | Still open: the MASWE table (masvs.md, two rows MASWE-0001, MASWE-0026) has no note. Verified on the MASWE-0001 page this session: `MASVS V2: MASVS-STORAGE-1 , MASVS-STORAGE-2 , MASVS-CRYPTO-2` | FIX. Add one sentence under the table: "The group column gives the group in each weakness's URL. A weakness can also map to controls in other groups; MASWE-0001 also maps to MASVS-CRYPTO-2." (it also maps to MASVS-STORAGE-1 and -2; wording per reviewer is accurate) | `references/masvs.md` |
| 9 | Phase 9 IN-03 | "weakness catalogue" overstates what the skill ships (2 of 78 IDs) | Still open. `SKILL.md:391-392` "…companion MASWE v1.0.0 weakness catalogue." and `README.md:73` "The companion OWASP MASWE v1.0.0 weakness catalogue ([source](https://mas.owasp.org/MASWE/), retrieved 2026-11-09) is tracked separately…". The frontmatter description already says "weakness enumeration" (Phase 10 decision) | FIX both. SKILL.md body: "…companion MASWE v1.0.0 weakness enumeration (two of its 78 IDs are listed there)." README: "enumeration" in place of "catalogue", optionally "(external; two IDs cited in the skill)". Keep the README MASVS row's `retrieved 2026-11-09` text exactly: `check_readme_matrix` reads the MASWE date from the row's second cell. SKILL.md edit is body-only (line 391-392), frontmatter untouched | `SKILL.md`, `README.md` |

Tally: seven nits need a small edit (#1, #3, #5, #6, #7, #8, #9) and two are closeable with a named earlier commit (#2, #4). #7 and #2 each also carry a half that is closed with a reason.

Edits all land in files that are in the Phase 11 closing tree, so the baseline skill measures them. None changes the frontmatter. Files touched by DEBT-03 fixes: `kubernetes-top10.md`, `llm.md`, `asvs.md`, `masvs.md`, `SKILL.md` (body), `README.md` (one cell).

Other Phase 8/9/10 review items (Phase 7 WR-01/02, Phase 8 WR-03, Phase 9 WR-01..03, IN-04) are not in the nine and were handled by Phase 10 (`cc924c1`, `24db097`, `fffd3b2`); not part of this phase.

## DEBT-04: `tests/` ships publicly

### Where each piece lives

[VERIFIED: Read README.md 154-181, CONTRIBUTING.md in full, `git ls-files`, 10-03-SUMMARY.md lines 235-270, ROADMAP.md lines 205-225, qo3 SUMMARY lines 76-83]

1. **README "Repository structure" tree:** README.md lines 154-181, a fenced block. It lists `.claude-plugin/`, `skills/`, `docs/`, `scripts/` (three files), `LICENSE`, `NOTICE`, `README.md`, `CONTRIBUTING.md`, `install.sh`. No `tests/`. Add after the `scripts/` block, matching the existing two-column style:
   ```
   tests/
     test_quick_scan.py                   quick_scan.py regression tests
   ```
   (`tests/__init__.py` exists and is tracked; the tree need not list it.)
2. **CONTRIBUTING:** no mention of `unittest`. Add a short "Running the tests" paragraph with the exact command and include it in "Cutting a release" step 3 (which currently runs the three guards: `check_version_drift.py`, `lint_skill_md.py skills`, `check_edition_consistency.py`):
   ```bash
   python3 -B -m unittest discover
   ```
   Run from the repo root. Mention that `-B` suppresses bytecode files (the test module also sets `sys.dont_write_bytecode`). The checker scans CONTRIBUTING.md and README.md for stale strings, so the new text must not contain `4.0.3`, `LLM01:2025`-style codes, etc.
3. **Release recipe pathspec:** the only literal copy is in the archived `.planning/milestones/v1.1-phases/10-cross-cutting-consistency-sweep/10-03-SUMMARY.md` ("Ship recipe", steps 3 and 5):
   - step 3: `git diff <PORT_SHA> main -- skills docs scripts README.md CONTRIBUTING.md`
   - step 5: `git diff --stat HEAD main -- skills docs scripts README.md CONTRIBUTING.md .claude-plugin install.sh`

   The recipe is also referenced in prose by ROADMAP.md "Release recipe" note (line 216): "…and add `benchmark/` and `tests/` to the product pathspec." and by the quick-task note (qo3 SUMMARY follow-up (a)) that names the pathspec `skills docs scripts README.md CONTRIBUTING.md`.
4. **Clean-checkout run:** [VERIFIED: ran `git clone . <scratch>/repo` then `python3 -B -m unittest discover`] output: `Ran 2 tests in 0.002s` / `OK`, exit 0. The three guards also exit 0 in the clone. Note that a clone contains only committed state, so SC4's "from a clean checkout" is meaningful only after the DEBT edits are committed (so re-run it at the closing commit).

### Recipe gaps found (flag to planner)

- `tests` missing (the DEBT-04 requirement).
- `NOTICE` is also missing. `NOTICE` was added in `149aa7d` (quick task 261114-qxw, after the recipe was recorded) and the README tree and CONTRIBUTING reference it. A recipe built from the old pathspec would ship a README pointing at a file the public release lacks. [VERIFIED: `git ls-files` shows `NOTICE` at repo root; recipe pathspecs do not list it]
- `.gitignore` is a product file (memory note lists it) but is in neither step. It changes in Phase 12 (benchmark transcripts), so add it to the recipe now to avoid rediscovering it.
- Suggested corrected pathspec (union of steps 3 and 5 plus the gaps): `skills docs scripts tests README.md CONTRIBUTING.md NOTICE .claude-plugin install.sh .gitignore`, with `benchmark` appended in Phase 12 (ROADMAP note already says so). [ASSUMED: LICENSE is unchanged since v1.0, so omitting it from a diff-based patch is correct; include it if the recipe is ever used with `git checkout main --`.] RESOLVED (A3): accepted; LICENSE stays out of the diff-based pathspec (Plan 03 Task 2).

Where to make the recorded change: edit the ROADMAP.md "Release recipe" note to spell out the pathspec literally (it is the living, non-archived home), and amend steps 3 and 5 in `10-03-SUMMARY.md` (or add a dated addendum line) so the literal recipe lists `tests`. SC4 verification is then a grep for `tests` in the pathspec line(s). Never actually run the recipe in this phase (never push or tag local `main`).

## Baseline SHA bookkeeping (SC5)

[VERIFIED: Read STATE.md and ROADMAP Roadmap Notes]

- `STATE.md` line 39 currently reads, verbatim: `Baseline SHA: not yet recorded (set at Phase 11's closing commit; see ROADMAP.md Roadmap Notes)`. Replace that line with, for example, `Baseline SHA: <40-char SHA> (Phase 11 closing commit, recorded 2026-MM-DD; all four gates green at this commit; no tag, never tag local main)`. The frontmatter also has `state_head:`; it is a different field and should not be reused for the baseline.
- A commit cannot contain its own hash. Therefore: let C be the last commit that changes product files (all gates green at C), then make a separate `.planning/`-only commit D that writes C into STATE.md. Prove D adds nothing to the product tree: `git diff --quiet C D -- . ':(exclude).planning' ':(exclude).claude'` exits 0. Phase 14 stages `git archive C` without `.planning/`, `.claude/`, `benchmark/`, so D is irrelevant to the measured skill. State this explicitly in the plan so the verifier does not read it as a gap. [CITED: ROADMAP.md Roadmap Notes "The baseline SHA is Phase 11's closing commit"]
- STATE.md is prose: `gsd state.planned-phase`-type verbs silently no-op (project memory), so edit by hand. Also reconcile by hand after execution: tick DEBT-01..04 in REQUIREMENTS.md (checkboxes and Traceability rows), mark Phase 11 in the ROADMAP progress table and phase list, update the STATE.md Deferred Items rows (lines 148-149: WR-01/02 and the wording nits) and the Current Position block. Project memory warns that sequential executors have marked a phase complete before verification: do not tick anything until the verifier passes.
- Files under `.planning/` are gitignored but tracked: new plan/summary files need `git add -f` (or the GSD commit verb, which is documented to handle `.planning`).

## Standard Stack

No external libraries. Everything is Python 3 stdlib plus git.

| Tool | Version | Purpose | Notes |
|------|---------|---------|-------|
| Python | 3.14.6 (`python3 --version`) | guards, tests, verification script | [VERIFIED: ran] |
| `unittest` | stdlib | test runner for `tests/` | `python3 -B -m unittest discover` |
| `git` | system | clone check, `git archive` later | |
| `csv`, `re` | stdlib | ASVS cross-check | |

**Installation:** none. **Package Legitimacy Audit:** not applicable; the phase installs no external packages. No `slopcheck`/registry lookup was needed.

## Architecture Patterns

### Recommended plan structure (sequential; README.md is shared)

```
11-01  DEBT-01 (+ asvs.md nits #5, #6)   files: asvs.md, owasp-urls.json, README.md (ASVS row date if bumped), tests/test_asvs_chapters.py (optional)
11-02  DEBT-02 + DEBT-03 rest            files: SKILL.md (body), kubernetes-top10.md, llm.md, masvs.md, README.md (row 73); disposition table in SUMMARY
11-03  DEBT-04 + closing                 files: README.md (tree), CONTRIBUTING.md, recipe notes (ROADMAP.md + 10-03-SUMMARY.md), STATE.md; all gates; baseline SHA
```

Plans 01 and 02 touch disjoint product files except `README.md`; run sequentially (project runs sequential executors anyway) so the three README edits (row 72 date, row 73 wording, tree) never conflict. One commit per logical change so each nit disposition can cite a named commit.

### Pattern: record dispositions as you go
Each DEBT-03 fix is its own small commit (`fix(11-02): …`); the SUMMARY table lists nit id, disposition, commit SHA or reason. Closed items cite the earlier fixing commit (`3d5d59c`, `1716d77`).

### Anti-patterns
- **Do not read ASVS "end-to-end" in the plan itself** to verify DEBT-01; use the script.
- **Do not copy CSV text verbatim.** Paraphrase (CC BY-SA adaptation, CONTRIBUTING rule) while preserving all numbers and named values.
- **Do not edit the frontmatter `description`** (SC2); the mirror check would fail and Phase 15's SKL-01 depends on it being byte-unchanged.
- **Do not tag or push local `main`.**

## Don't Hand-Roll

| Problem | Don't build | Use instead | Why |
|---------|-------------|-------------|-----|
| Parsing the ASVS CSV | `split(",")` | `csv.DictReader` | `req_description` contains commas and quotes |
| Proving ID/level correctness | reading by eye | the verification script above | Phase 8 caught defects only because a script compared everything |
| Mirror check | manual diff | `check_edition_consistency.py` | already byte-compares description lines |
| Baseline staging | custom file copy | `git archive <SHA>` (Phase 14) | later phases rely on a SHA, so record a SHA, not a file list |

## Common Pitfalls

### Pitfall 1: Bumping the ASVS retrieval date in one place only
**What goes wrong:** `check_edition_consistency.py` fails (`readme-matrix`).
**Why:** it compares the first `Retrieved YYYY-MM-DD` in `asvs.md` with README row 72.
**Avoid:** change asvs.md banner, README row 72 and `owasp-urls.json` line 76 in one commit, or change none. **Detect:** run the checker.

### Pitfall 2: Counting IDs that are really prose mentions
**What goes wrong:** the distinct-ID count looks nearly right while V10 has zero real requirement bullets (3 incidental IDs).
**Avoid:** run the bullet-level script, not only the distinct-ID count; also ensure no ID bullet is duplicated.

### Pitfall 3: Level taken from the wrong column or form
**What goes wrong:** writing `L1`/`L2` from an `L` column that holds `1`/`2`/`3`; or filing V10 L1 bullets under L2.
**Avoid:** CSV `L` is a bare integer: `1` -> `**L1**`. V10's five L1 items are all in 10.4; V17 has no L1.

### Pitfall 4: Triggering stale-edition rules with new text
**What goes wrong:** the new V10/V17 text, README or CONTRIBUTING lines trip `masvs-level` or `asvs-4.0.3`.
**Avoid:** write "MAS-L1", never "MASVS L1"; no `4.0.3` outside the Translating section; no "ASVS v4".

### Pitfall 5: Editing SKILL.md frontmatter by accident
**What goes wrong:** mirror check fails; Phase 15 SKL-01 premise breaks.
**Avoid:** edit only lines 39-42 and 391-392. Verify with `git diff -U0 -- skills/owasp-security-audit/SKILL.md | grep '^@@'` showing only hunks at those lines, and `sed -n 3p` of before and after identical.

### Pitfall 6: A "closing commit" that contains its own SHA
**Avoid:** two-step (product commit C, planning-only commit D). Gates must be re-run at C, and `git diff --quiet C D -- . ':(exclude).planning' ':(exclude).claude'` shown to pass.

### Pitfall 7: Marking tracking complete before verification
Project memory: executors here have flipped phase status early. Reconcile REQUIREMENTS/ROADMAP/STATE by hand only after the verifier passes.

### Pitfall 8: Clean-checkout claim checked on a dirty tree
`unittest discover` passes in the working tree trivially. SC4 requires a fresh clone of committed state, taken after the last product commit.

## Code Examples

### Run every gate (verified exit 0 at HEAD `f6435b8`)
```bash
cd /Users/mkh/CyberSecurity/OWASP-Security-Skills
python3 -B scripts/lint_skill_md.py skills --format text
python3 -B scripts/check_edition_consistency.py --format text
python3 -B scripts/check_version_drift.py --format text
python3 -B -m unittest discover
```
(`lint_skill_md.py` takes a path and finds `SKILL.md` files recursively; both skills pass. Version drift reports canonical `1.1.0`. Do not bump the version in this phase.)

### Clean-checkout test
```bash
D=$(mktemp -d); git clone -q . "$D/repo" && (cd "$D/repo" && python3 -B -m unittest discover)
```
[VERIFIED: ran at HEAD; `Ran 2 tests ... OK`]

### Description-unchanged proof
```bash
git show <start-sha>:skills/owasp-security-audit/SKILL.md | sed -n 3p > /tmp/a   # use the scratch dir
sed -n 3p skills/owasp-security-audit/SKILL.md | diff - /tmp/a && echo description unchanged
```

## State of the Art

| Old approach | Current approach | Impact |
|--------------|------------------|--------|
| ASVS V10/V17 summarised and "open the Source chapter" | all 345 requirements enumerated, offline-complete | The auditor can cite real IDs for OAuth/OIDC and WebRTC without a network fetch |
| "read the reference end-to-end" | map code to chapters, read only those | Progressive disclosure; keeps the audited code in context |

## Assumptions Log

| # | Claim | Section | Risk if wrong | Status |
|---|-------|---------|---------------|--------|
| A1 | Adding `tests/test_asvs_chapters.py` is welcome scope for this phase | DEBT-01 optional guard | Low: planner may drop it; success criteria do not require it | RESOLVED: accepted by the orchestrator; Plan 01 Task 3 adds the test |
| A2 | The replacement SKILL.md wording may drop "end-to-end" entirely (grep for 0 hits) | DEBT-02 | Low: if the maintainer wants to keep "end-to-end" for small non-ASVS references, the verification grep must change | RESOLVED: accepted; Plan 02 Task 1 drops the phrase, the SC2 check is a grep count of 0, and non-ASVS references keep whole-file reading worded as "read the whole reference file" |
| A3 | `LICENSE` need not be in a diff-based recipe pathspec because it is unchanged | DEBT-04 recipe gaps | Low | RESOLVED: accepted; Plan 03 Task 2 leaves LICENSE out of the pathspec and records why in the 10-03-SUMMARY.md correction line |
| A4 | Realigning the vulnerable-patterns index table is not worth doing (close #2 with reason) | DEBT-03 | Low: a maintainer who wants a perfect table can realign | RESOLVED: accepted; Plan 02 Task 3 closes Phase 7 IN-02 with a reason citing 1716d77 and 3d5d59c |

## Open Questions (RESOLVED)

1. **Q1: Bump the ASVS retrieval date to 2026-11-14?** — RESOLVED
   - Known: V10/V17 rows were read on 2026-11-14; banner says `Retrieved 2026-10-04`; three places carry the date (asvs.md banner, README row 72, `owasp-urls.json:76`), and the checker enforces the first two agree.
   - Unclear: maintainer preference between accuracy-of-date and churn.
   - Recommendation: bump all three atomically in Plan 01 (accuracy constraint), and add to the banner that V10/V17 were enumerated from the same pinned commit. The pinned SHA is unchanged, so the content provenance is identical either way.
   - RESOLVED (orchestrator decision Q1): the date becomes 2026-11-14 in the asvs.md banner, README row 72 and `owasp-urls.json:76`, changed atomically in one commit (Plan 01 Task 1). The banner gets the date change only: its existing sentence that IDs and levels were read from the pinned CSV and chapter files already covers V10/V17, so no banner sentence is added. If the executor's fetch runs on another calendar date, that date is used in all three places and recorded in the SUMMARY.

2. **Q2: Where should the nit dispositions be recorded?** — RESOLVED
   - Recommendation: a table in the Plan 02 SUMMARY (with commit SHAs) and a one-line update of STATE.md Deferred Items. No new artifact type needed.
   - RESOLVED (orchestrator decision Q2): the nine-row table goes in `11-02-SUMMARY.md` under `## Nit dispositions (DEBT-03)`, and the Status cells of STATE.md Deferred Items rows 148-149 point to it (Plan 02 Task 3).

3. **Q3: Should the live recipe be a new file?** — RESOLVED
   - Recommendation: no; correct the pathspec in ROADMAP.md "Release recipe" and amend 10-03-SUMMARY steps 3 and 5. A new `RELEASE-RECIPE.md` would be a third copy.
   - RESOLVED (orchestrator decision Q3): no new file. The pathspec is corrected in place in the ROADMAP.md `Release recipe` note and in 10-03-SUMMARY.md ship-recipe steps 3 and 5, as `skills docs scripts tests README.md CONTRIBUTING.md NOTICE .claude-plugin install.sh .gitignore` (adding `tests`, `NOTICE` and `.gitignore`), with a dated correction line in 10-03-SUMMARY.md (Plan 03 Task 2).

## Environment Availability

| Dependency | Required by | Available | Version | Fallback |
|------------|-------------|-----------|---------|----------|
| python3 | guards, tests, verification script | yes | 3.14.6 | none needed |
| git | clone check, SHA record | yes | system | none needed |
| curl / network to raw.githubusercontent.com | fetching the pinned CSV | yes (fetched this session) | n/a | none; the CSV bytes are identified by sha256 above |
| mas.owasp.org | re-verify nits #7/#8 wording if the executor wants | yes | n/a | reviewer text plus this document's verified quotes |

No missing dependencies.

## Validation Architecture

### Test Framework
| Property | Value |
|----------|-------|
| Framework | stdlib `unittest`, Python 3.14.6 |
| Config file | none (discovery from repo root; `tests/__init__.py` present) |
| Quick run command | `python3 -B -m unittest discover` (about 0.002s now) |
| Full suite command | the four gate commands in Code Examples |

### Phase Requirements -> Test Map
| Req ID | Behavior | Test type | Automated command | Exists? |
|--------|----------|-----------|-------------------|---------|
| DEBT-01 | 345 `v5.0.0-` IDs, per-chapter counts equal CSV, IDs under correct level heading, no duplicates | script (one-off) + optional unit | `python3 -I <scratch>/verify_asvs.py <csv> skills/owasp-security-audit/references/asvs.md` (exit 0); optional `python3 -B -m unittest tests.test_asvs_chapters` | script yes (scratch); unit test Wave 0 (optional) |
| DEBT-01 | CC BY-SA header kept | grep | `sed -n 3p skills/owasp-security-audit/references/asvs.md \| grep -F 'CC BY-SA 4.0'` | yes |
| DEBT-01 | edition/date coherence | guard | `python3 -B scripts/check_edition_consistency.py --format text` ends `RESULT: PASS` | yes |
| DEBT-02 | no end-to-end ASVS instruction | grep | `! grep -n "end-to-end" skills/owasp-security-audit/SKILL.md` | yes |
| DEBT-02 | chapter mapping instruction present | grep | `grep -n "V-chapters" skills/owasp-security-audit/SKILL.md` | yes |
| DEBT-02 | lint passes, description unchanged | guard | `python3 -B scripts/lint_skill_md.py skills --format text` (`RESULT: PASS`); mirror check inside edition checker; `git diff <start> -- skills/owasp-security-audit/SKILL.md` has no hunk in lines 1-4 | yes |
| DEBT-03 | each of 9 nits has a disposition | doc check | SUMMARY table has 9 rows each with a commit SHA (resolvable by `git cat-file -e`) or a reason; fixed nits verified by targeted greps (e.g. `grep -n "three quarters" asvs.md`, `grep -c "weakness catalogue" SKILL.md README.md` = 0) | table Wave 0 (written in Plan 02) |
| DEBT-04 | README tree lists `tests/` | grep | `grep -n "^tests/" README.md` | yes |
| DEBT-04 | CONTRIBUTING documents the command | grep | `grep -n "python3 -B -m unittest discover" CONTRIBUTING.md` | yes |
| DEBT-04 | recipe pathspec lists `tests` | grep | `grep -n "tests" <ROADMAP.md recipe line> <10-03-SUMMARY.md steps 3 and 5>` | yes |
| DEBT-04 | suite passes from clean checkout | clone | clean-checkout command in Code Examples | yes |
| SC5 | gates green at closing commit; SHA recorded | guard + doc | four gate commands at C; `grep -n "^Baseline SHA: [0-9a-f]\{40\}" .planning/STATE.md`; `git cat-file -e <sha>^{commit}`; `git diff --quiet C D -- . ':(exclude).planning' ':(exclude).claude'` | yes |

### Sampling Rate
- **Per task commit:** `python3 -B -m unittest discover` plus the guard closest to the file edited (`check_edition_consistency.py` for any asvs/README/masvs/llm/k8s/SKILL edit, `lint_skill_md.py skills` for any SKILL.md edit).
- **Per wave/plan merge:** all four gates plus the DEBT-01 script after Plan 01.
- **Phase gate:** all four gates green at C, clean-clone unittest green, baseline SHA recorded, before `/gsd-verify-work`.

### Wave 0 Gaps
- [ ] `tests/test_asvs_chapters.py`: optional offline per-chapter and per-level count guard (embed the table above). Not required by a success criterion.
- [ ] `verify_asvs.py` kept in the scratch dir (not the repo); the planner should name its path in the plan so the executor can re-create it from this document.
- [ ] 9-row nit disposition table created during Plan 02.
- No framework install needed.

## Security Domain

`security_enforcement` is enabled (absent or true in `.planning/config.json`, `security_asvs_level: 1`, `security_block_on: high`). This phase edits documentation and one test file; it adds no code path that parses untrusted input or handles secrets.

### Applicable ASVS Categories
| ASVS Category | Applies | Standard control |
|---------------|---------|------------------|
| V2 Authentication / V3 Session / V4 Access control | no | no runtime surface |
| V5 Input validation | marginal | the optional test and verification script read local files only; treat the downloaded CSV as untrusted data: parse with `csv`, run Python with `-I`, store it in its own scratch directory, never execute content |
| V6 Cryptography | no | sha256 is used only as an integrity pin for the CSV |
| V14 Configuration / supply chain | yes (light) | the fetched CSV is pinned by commit SHA and sha256; no new dependencies |

### Known Threat Patterns
| Pattern | STRIDE | Mitigation |
|---------|--------|------------|
| Fabricated requirement IDs or thresholds in a public security reference (the original reason for the v1.0 deferral) | Tampering / reputation | generate bullets from the pinned CSV, verify with the script, compare every number |
| Description drift desynchronising the mirror | Tampering | mirror check, description untouched |
| Leaking `.planning/` or `.claude/` through the release recipe | Information disclosure | pathspec lists product paths only; never `read-tree main`; never push or tag local `main` |
| Hidden characters in reference files (the Phase 7 WR-05 class) | Tampering | keep new text ASCII where possible; the invisible-character scan from 261114-qo3 is the guard |

## Sources

### Primary (HIGH confidence)
- OWASP/ASVS pinned commit CSV fetched this session: `https://raw.githubusercontent.com/OWASP/ASVS/2b300716ebbef654788d0a14d6c878cecc70c2e9/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv` (sha256 `98c8fe91…cdcf680`; 345 rows; 70/183/92)
- https://mas.owasp.org/Profiles/ (default L1/L2/R/P profiles plus specialized MAS-EUDIW) and https://mas.owasp.org/MASWE/MASVS-STORAGE/MASWE-0001/ (`MASVS V2: MASVS-STORAGE-1 , MASVS-STORAGE-2 , MASVS-CRYPTO-2`), fetched this session
- Repo files Read this session: `.planning/{REQUIREMENTS,STATE,ROADMAP}.md`, `skills/owasp-security-audit/SKILL.md`, `references/asvs.md`, `masvs.md`, `llm.md`, `kubernetes-top10.md`, `vulnerable-patterns.md`, `assets/examples/prompt-injection.txt`, `README.md`, `CONTRIBUTING.md`, `scripts/lint_skill_md.py`, `scripts/check_edition_consistency.py`, `tests/test_quick_scan.py`, the four `0N-REVIEW.md` files under `.planning/milestones/v1.1-phases/`, `10-03-SUMMARY.md`, and the qo3 SUMMARY
- Guards run this session at HEAD `f6435b8`: all exit 0; clean-clone unittest `OK`

### Secondary (MEDIUM)
- `.planning/milestones/v1.1-phases/09-*/09-RESEARCH.md` for the "levels moved to MAS Testing Profiles from the v2.0.0 release body" claim (not re-fetched this session)

### Tertiary (LOW)
- none

## Metadata

**Confidence breakdown:**
- Standard stack: HIGH (stdlib only, run this session)
- ASVS counts and ID inventory: HIGH (computed from the fetched CSV and the repo file)
- Nit state and dispositions: HIGH for current-state anchors (git blame, file reads); MEDIUM for recommended wording (maintainer may prefer different phrasing)
- Recipe and baseline mechanics: HIGH for locations; the NOTICE and `.gitignore` gaps are read from `git ls-files` and the archived recipe

**Research date:** 2026-11-14
**Valid until:** 2026-12-14, or until any commit lands on `main` that touches `asvs.md`, `SKILL.md`, README or CONTRIBUTING (re-check the line anchors, which are given by text where possible)
