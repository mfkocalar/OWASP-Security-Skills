---
phase: 07-llm-top-10-2026-refresh
reviewed: 2026-10-04T16:10:00Z
depth: standard
files_reviewed: 7
files_reviewed_list:
  - skills/owasp-security-audit/references/llm.md
  - skills/owasp-security-audit/scripts/quick_scan.py
  - skills/owasp-security-audit/references/owasp-urls.json
  - skills/owasp-security-audit/SKILL.md
  - skills/owasp-security-audit/references/agentic.md
  - skills/owasp-security-audit/references/vulnerable-patterns.md
  - skills/owasp-security-audit/assets/examples/prompt-injection.txt
findings:
  critical: 0
  warning: 6
  info: 4
  total: 10
status: issues_found
---

# Phase 7: Code Review Report

**Reviewed:** 2026-10-04
**Depth:** standard
**Files Reviewed:** 7
**Status:** issues_found

## Summary

Reviewed the diff `1682240..c65a4f6 -- skills/`. The OWASP facts hold up: all ten `LLM01:2026`..`LLM10:2026` codes, titles and rank order match the pinned official files at commit `9253e38`, which I re-fetched and compared. The 2025-to-2026 crosswalk matches Figure 1 (the bump-chart PNG, viewed directly). The CVE, ATLAS, ASI and Souly/Hubinger citations, the 7,714/6,639 incident figures and the 75/25 weighting were each checked against source. The banner claim that genai.owasp.org `/llm-top-10/` still lists 2025 is still true today. `owasp-urls.json` parses; it has 60 code entries and all ten LLM keys, and every `LLM..:2026` string under `skills/` resolves to a key. `quick_scan.py` compiles. No bare `LLMnn` or `:2025` code remains outside the crosswalk prose. The 8-word-run overlap check found no long verbatim copying (see IN-01).

No critical issues. The warnings are one remaining factual mislabel, stale 2025 edition claims left in SKILL.md, a licensing gap, scanner false positives, and two defects in the new `INVISIBLE_RE` snippet.

## Warnings

### WR-01: prompt-injection.txt section labeled LLM10:2026 demonstrates LLM02:2026

**File:** `skills/owasp-security-audit/assets/examples/prompt-injection.txt:81-130` (and the index row at `skills/owasp-security-audit/references/vulnerable-patterns.md:25`)
**Issue:** The header is `## LLM10:2026 Improper Output Handling - Data Leakage`. The body shows a model that leaks PII and API keys it saw in training data, filtered by an output redactor. That is Sensitive Information Disclosure (`LLM02:2026`). Improper Output Handling in 2026 is about downstream sinks: XSS, SQLi, `exec`, Markdown-image exfiltration and terminal control sequences. The mechanical remap (D-02) carried over an old mislabel. A reviewer using this example would cite the wrong code, and `vulnerable-patterns.md` repeats the claim. 07-02-SUMMARY noted the blur but deferred it, so the shipped state is wrong.
**Fix:** Retitle the section `## LLM02:2026 Sensitive Information Disclosure - Data Leakage`. Change the index row to `LLM01:2026/LLM02:2026/LLM03:2026/LLM06:2026`, or add a real LLM10:2026 sink example (for example `innerHTML = llm_output`, or text-to-SQL by string formatting).

### WR-02: SKILL.md still states "OWASP LLM Top 10 (2025)" while the reference is 2026

**File:** `skills/owasp-security-audit/SKILL.md:3` and `:395` (mirrored in `docs/SKILL-STRUCTURE.md:41`, `README.md:45`)
**Issue:** The frontmatter `description` is what drives triggering and what the skill listing shows. It says "OWASP LLM Top 10 (2025)". Line 395 says the same about `references/llm.md`, which now documents 2026. The same `description` in `docs/SKILL-STRUCTURE.md:41` and the README row link to the 2025 index `genai.owasp.org/llm-top-10/`. D-04 accepted this as transient, but it is a shipped factual contradiction in the skill's primary entry file. The project constraint is "every OWASP version number must be verified".
**Fix:** Change both SKILL.md strings to "OWASP LLM Top 10 (2026)". Confirm Phase 10 explicitly owns `docs/SKILL-STRUCTURE.md` and the README rows (the README link should become the 2026 resource page). If Phase 10 slips, do this one-line fix now.

### WR-03: CC BY-SA 4.0 adaptation inside an MIT-licensed repo with no notice

**File:** `skills/owasp-security-audit/references/llm.md:17-18` (also `owasp-urls.json:16`, `LICENSE`, `README.md:195`)
**Issue:** `llm.md` says OWASP content is CC BY-SA 4.0 and that the entries "paraphrase it with attribution". Paraphrase is still an adaptation. BY-SA requires adaptations to be shared under BY-SA (or a compatible license), plus a change notice. The repo is MIT (`LICENSE`, README) and nothing else mentions CC BY-SA. The entries closely follow OWASP's structure and wording, and some sentences are near-verbatim (see IN-01). Attribution alone does not satisfy ShareAlike. This is a compliance risk for a repo meant for public marketplace distribution. Whether it binds is a legal judgement, so flag it for the maintainer.
**Fix:** Either (a) add a NOTICE or README section stating that `references/llm.md` (and any other OWASP-derived reference) is adapted from OWASP GenAI Security Project material under CC BY-SA 4.0 and is itself offered under CC BY-SA 4.0, with "adapted/paraphrased" noted; or (b) get a legal read and rewrite the text further from the source.

### WR-04: `llm-exec-on-output` scanner rule has no word boundary and fires on non-exec calls

**File:** `skills/owasp-security-audit/scripts/quick_scan.py:176-179`
**Issue:** The regex `(?:exec|eval)\s*\([^)]*(?:response|completion|llm_out)` is unanchored. I ran it: it matches `self.retrieval(response)` (substring `eval(`), `medieval(completion)` and `re.exec(response)` (a JS RegExp). It misses `eval(resp.choices[0].message.content)` because none of its keywords appear. The module docstring promises "low false-positive rate". The rule is pre-existing and Phase 7 changed only the code string, but the finding now carries the new `LLM10:2026` citation, so wrong hits become wrong 2026 citations.
**Fix:**
```python
re.compile(r"(?<![\w.])(?:exec|eval)\s*\([^)]*(?:response|completion|llm_out|message\.content|\.content)",
           re.IGNORECASE),
```
Add a negative lookbehind for `\w` and `.` so method calls named `*eval` and `re.exec` are excluded, and widen the keyword set.

### WR-05: `INVISIBLE_RE` snippet is stored with literal invisible characters

**File:** `skills/owasp-security-audit/references/llm.md:101-103`
**Issue:** The tag-block range is written as `\U000E0000-\U000E007F`, but the rest of the character class contains raw U+FE00, U+FE0F, U+200B, U+200D and U+2060 bytes (`xxd` of line 102 shows `ef b8 80`, `ef b8 8f`, `e2 80 8b`, `e2 80 8d` and `e2 81 a0`). In the file they are invisible, so a reader cannot review them. They are easily lost or altered by editors, normalizers and the very `strip_invisible` the snippet teaches. They also trip the harness's invisible-Unicode injection scanner whenever a model loads this reference. This is a security reference that teaches invisible-character hygiene while containing hidden characters itself.
**Fix:**
```python
INVISIBLE_RE = re.compile(
    "[\U000E0000-\U000E007F\uFE00-\uFE0F\u200B-\u200D\u2060]"
)
```
The escaped form is behaviorally identical (the range U+200B-U+200D already includes U+200C), so coverage does not change.

### WR-06: `strip_invisible` snippet silently corrupts legitimate text

**File:** `skills/owasp-security-audit/references/llm.md:96-107`
**Issue:** The snippet strips U+FE0F (emoji presentation selector), U+200D (ZWJ, joins emoji sequences) and U+200C (ZWNJ, required for correct Persian, Urdu and several Indic scripts). OWASP's text says to strip these at ingest and render boundaries, but applying the snippet globally breaks multilingual and emoji content with no warning. A developer copying it into an ingest path will mangle user data. The `NOTE` caveats on the neighboring snippet do not cover this one.
**Fix:** Add a comment such as `# Trade-off: removes ZWJ/ZWNJ/VS16, which are legitimate in emoji sequences and Persian/Indic text. Apply to model-bound and rendered text, or normalize per-script (strip only tag-block and unexpected VS ranges outside emoji contexts).` and consider limiting the default to the tag block plus U+200B and U+2060.

## Info

### IN-01: A few near-verbatim OWASP sentences remain despite the paraphrase claim

**File:** `skills/owasp-security-audit/references/llm.md:516-519` (LLM09), `:283-284` (LLM04), `:179-180` (LLM02), `:552-553`
**Issue:** An 8-word-run overlap check against the pinned sources found few and short overlaps. The closest are the LLM09 "poisoning leaves the system wrong, inversion makes it leak, jamming leaves it silent, weak access control makes retrieval indiscriminate" contrast (OWASP: "poisoning makes the system wrong, inversion makes it leak, jamming makes it silent, and access-control failure makes it indiscriminate"), LLM04 "Treat scanners and safe-loader flags as defense-in-depth layers" (11 words), and LLM09 "agent memory attacks that do not rely on embedding geometry" (11 words). This bears on WR-03.
**Fix:** Reword these three or put the LLM09 contrast in quotes with attribution.

### IN-02: Unwrapped overlong line in LLM09 and loose table formatting

**File:** `skills/owasp-security-audit/references/llm.md:519`; `skills/owasp-security-audit/references/vulnerable-patterns.md:25`
**Issue:** Line 519 runs the "seven named risks" sentence onto the end of the previous paragraph's wrapped line (about 110 characters, the rest of the file wraps near 72). The index row in `vulnerable-patterns.md` now exceeds the column width, which breaks the table's visual alignment, and its codes are in a non-numeric order (`01/10/03/06`).
**Fix:** Re-wrap line 519. Widen or realign the table, and order the codes numerically or by the example's section order.

### IN-03: LLM01 first snippet states "never string concatenation" without the caveat

**File:** `skills/owasp-security-audit/references/llm.md:84-95`
**Issue:** The role-separated messages snippet is framed as a mitigation. The entry's own summary says no reliable prevention exists, and only the second snippet carries the "does not solve injection" NOTE. A reader who stops at the first block gets an overclaim.
**Fix:** Move the NOTE above both snippets, or add one line: "Role separation reduces non-adaptive attacks only."

### IN-04: prompt-injection.txt section order no longer follows any numeric order

**File:** `skills/owasp-security-audit/assets/examples/prompt-injection.txt:8,81,132,215`
**Issue:** Sections now run LLM01, LLM10, LLM03, LLM06. This is allowed by CONTEXT (Claude's discretion), but readers scanning for a code cannot predict the order, and it is a leftover of the 2025 numbering (01, 05, 06, 10).
**Fix:** Reorder to 01, 03, 06, 10, or keep the order and add a short index comment at the top of the file.

---

_Reviewed: 2026-10-04T16:10:00Z_
_Reviewer: Claude (gsd-code-reviewer)_
_Depth: standard_
