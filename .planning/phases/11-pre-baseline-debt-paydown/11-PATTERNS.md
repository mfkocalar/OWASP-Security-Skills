# Phase 11: Pre-Baseline Debt Paydown - Pattern Map

**Mapped:** 2026-11-14
**Files analyzed:** 10 (docs-heavy; 1 optional new file)
**Analogs found:** 10 / 10 (all tracked source, no mirror paths)

## File Classification

| New/Modified File | Role | Data Flow | Closest Analog | Match |
|---|---|---|---|---|
| `skills/owasp-security-audit/references/asvs.md` (V10, V17 sections) | reference doc | transform (CSV to bullets) | same file, V16 section (lines 1153-1213) | exact |
| `tests/test_asvs_chapters.py` (optional) | test | batch/file-I/O | `tests/test_quick_scan.py` | role-match |
| `skills/owasp-security-audit/SKILL.md` (body lines 39-42, 391-392) | skill instructions | n/a | same file | exact |
| `references/{kubernetes-top10,llm,masvs}.md` nit edits | reference doc | n/a | in-place edits per RESEARCH table | exact |
| `README.md` (tree, rows 72/73) | doc | n/a | README tree lines 154-181 | exact |
| `CONTRIBUTING.md` ("Cutting a release", tests paragraph) | doc | n/a | CONTRIBUTING lines 98-108 | exact |
| `.planning/ROADMAP.md` release-recipe note (line 216) | planning doc | n/a | 10-03-SUMMARY "Ship recipe" | exact |
| `10-03-SUMMARY.md` steps 3 and 5 (archived) | planning doc | n/a | itself | exact |
| `.planning/STATE.md` line 39 | planning doc | n/a | itself | exact |
| `owasp-urls.json` line 76 (date, only if bumped) | config | n/a | itself | exact |

## Pattern Assignments

### asvs.md V10 and V17 (reference, CSV to bullets)

**Analog:** `skills/owasp-security-audit/references/asvs.md`, V16 section, lines 1153-1213.

Keep the existing heading, scope paragraph, `Source:` and `Sections:` lines. Delete only the trailing "The chapter has N requirements ... Open the Source chapter ..." paragraph (V10 lines 793-796, V17 lines 1223-1224) and replace it with level groups. Chapter ends with `---`.

**Bullet and level format** (V16, lines 1162-1171):
```
**L2**
- `v5.0.0-16.1.1` An inventory documents the logging at each layer of the
  technology stack: which events are logged, the formats, where logs are
  stored, how they are used, how access is controlled and how long they are
  kept (a documentation check).
- `v5.0.0-16.2.1` Each log entry has the metadata (when, where, who, what)
  needed to reconstruct the timeline of an event in detail.
```
Rules: bold `**L#**` on its own line, no blank line before the first bullet, no `#`. Hard-wrap near 80 cols with two-space continuation indent. Order by ID within a level. Only levels with requirements get a heading, so V17 has no `**L1**` (same as V16). V10 has L1 (5: 10.4.1-10.4.5), L2 (24), L3 (7). V17 has L2 (7), L3 (5). The ID and level inventory is in RESEARCH.md lines 110-120. Paraphrase CSV text, keep every number and RFC reference. Use "MAS-L1", never "MASVS L1". Do not write `4.0.3` or "ASVS v4".

**Date coupling** (if Q1 is accepted): bump the banner `Retrieved`, README row 72, and `owasp-urls.json:76` in one commit. The checker compares the first `Retrieved YYYY-MM-DD` in asvs.md with README row 72.

**Nits #5, #6 in the same file:** locate by text, not line number (lines 43-44 "about 70%"; the V11.2.2 and V14.3.1 bullets over 80 cols).

---

### `tests/test_asvs_chapters.py` (optional; test, file-I/O)

**Analog:** `tests/test_quick_scan.py`

**Header and imports pattern** (lines 1-22):
```python
"""Regression test for ... (docstring explaining why, and run commands)

Run from the repo root:
    python3 -m unittest discover
"""

import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
```
**Path pattern** (lines 24-27):
```python
SCANNER_PATH = (
    Path(__file__).resolve().parents[1]
    / "skills" / "owasp-security-audit" / "scripts" / "quick_scan.py"
)
```
Use the same `Path(__file__).resolve().parents[1] / "skills/owasp-security-audit/references/asvs.md"`.

**Test shape** (module-level constants, a `unittest.TestCase` class, `self.subTest(...)` loops, `if __name__ == "__main__": unittest.main()`):
```python
class LlmExecOnOutputRuleTest(unittest.TestCase):
    def test_ignores_method_and_substring_calls(self):
        for line in SHOULD_NOT_MATCH:
            with self.subTest(line=line):
                self.assertEqual(rule_findings(line), [])
```
For the new test, embed the 17-chapter count and L1/L2/L3 table (RESEARCH lines 79-98) as a dict. Parse bullets with `re.match(r"- \`v5\.0\.0-(\d+\.\d+\.\d+)\`", line)`, tracking `## V<n>:` and `\*\*(L[123])\*\*` headings, one `subTest` per chapter. Stdlib only. The file must not contain `4.0.3` or `ASVS v4` (stale scan reads `tests/*.py`).

---

### README.md "Repository structure" tree

**Analog:** README.md lines 154-181 (fenced block, name padded to a description column).
```
scripts/
  check_edition_consistency.py         OWASP edition and stale-ID drift check
  check_version_drift.py               Version single-source-of-truth check
  lint_skill_md.py                      SKILL.md frontmatter linter
LICENSE
```
Insert after the `scripts/` block, before `LICENSE`:
```
tests/
  test_quick_scan.py                   quick_scan.py regression tests
```
Keep the ASVS row 72 text `retrieved YYYY-MM-DD` format. For nit #9 on row 73 keep the MASVS `retrieved 2026-11-09` cell text exactly (the checker reads it).

---

### CONTRIBUTING.md

**Analog:** lines 98-108, "Cutting a release", numbered list with backticked commands:
```
3. Run `python3 scripts/check_version_drift.py --format text`,
   `python3 scripts/lint_skill_md.py skills --format text` and
   `python3 scripts/check_edition_consistency.py --format text` — all three
   must pass.
```
Add `python3 -B -m unittest discover` (from the repo root) to step 3 and adjust "all three" to match. Add a short "Running the tests" paragraph near "Guidelines" or "Maintenance & versioning" (headings at lines 16, 63) with the same command in a fenced bash block. Avoid stale strings (`4.0.3`, `LLM01:2025`).

---

### Release recipe pathspec (DEBT-04)

**Source text** (archived `.planning/milestones/v1.1-phases/10-cross-cutting-consistency-sweep/10-03-SUMMARY.md`, "Ship recipe"):
```
3. `git diff deda05869b23647a1d8884b77ec5637c5138d31a main -- skills docs scripts README.md CONTRIBUTING.md > "$SCRATCH/phase10.patch"`
5. Confirm `git diff --stat HEAD main -- skills docs scripts README.md CONTRIBUTING.md .claude-plugin install.sh` prints nothing.
```
**Living note** (`.planning/ROADMAP.md` line 216): "...and add `benchmark/` and `tests/` to the product pathspec." Replace with the literal pathspec: `skills docs scripts tests README.md CONTRIBUTING.md NOTICE .claude-plugin install.sh .gitignore` (add `benchmark` in Phase 12). Amend steps 3 and 5 in 10-03-SUMMARY.md, or append a dated addendum line. Preserve the rules line: never push local main, never `read-tree main`, never tag local main.

---

### STATE.md line 39 (baseline SHA)

Replace `Baseline SHA: not yet recorded (set at Phase 11's closing commit; ...)` with `Baseline SHA: <40-char SHA> (Phase 11 closing commit, recorded <date>; all four gates green; no tag)`. Record the last product commit C in a later `.planning/`-only commit D. Prove it with `git diff --quiet C D -- . ':(exclude).planning' ':(exclude).claude'`.

## Shared Patterns

### Gate commands (run after every task or plan)
```bash
python3 -B scripts/lint_skill_md.py skills --format text
python3 -B scripts/check_edition_consistency.py --format text
python3 -B scripts/check_version_drift.py --format text
python3 -B -m unittest discover
```

### Stale-string rules (apply to all edited text, including tests/ and README/CONTRIBUTING)
No `4.0.3` outside the asvs.md "Translating" section, no `ASVS v4`, no `MASVS L1/L2/L3` (write `MAS-L1`), no `LLM01:2025`-style codes. ASCII only in `llm.md`.

### SKILL.md edits
Body only: lines 39-42 and 391-392. The frontmatter `description` (line 3) stays byte-identical, since it is mirrored in `docs/SKILL-STRUCTURE.md`. Body stays under 500 lines.

### Planning-file commits
`.planning/` is gitignored but tracked, so use `git add -f`. Never push or tag local main.

## No Analog Found

None. The V10/V17 bullets, tests, and docs all have in-repo analogs.

## Metadata

**Analog search scope:** `skills/owasp-security-audit/references/asvs.md`, `tests/`, `README.md`, `CONTRIBUTING.md`, archived 10-03-SUMMARY.md, ROADMAP.md.
**Files scanned:** 7 (plus RESEARCH.md). All analog paths are git-tracked (`tests/` verified by `git ls-files`).
**Pattern extraction date:** 2026-11-14
