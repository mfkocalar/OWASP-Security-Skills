# Phase 10: Cross-Cutting Consistency Sweep - Pattern Map

**Mapped:** 2026-11-09
**Files analyzed:** 14 (1 new, 13 modified)
**Analogs found:** 14 / 14 (all analogs git-tracked)

## File Classification

| New/Modified File | Role | Data Flow | Closest Analog | Match Quality |
|-------------------|------|-----------|----------------|---------------|
| `scripts/check_edition_consistency.py` (new) | utility (checker) | batch / transform (file scan) | `scripts/check_version_drift.py` + `scripts/lint_skill_md.py` | exact (role + flow) |
| `skills/owasp-security-audit/SKILL.md` (:3, :396) | config (activation prose) | transform | itself; mirror `docs/SKILL-STRUCTURE.md` | exact |
| `docs/SKILL-STRUCTURE.md` (:41) | doc (verbatim mirror) | transform | SKILL.md:3 (byte-identical) | exact |
| `README.md` (:45 LLM row, :55-58 Top 10 labels, scripts list ~144-146) | doc | transform | README matrix rows 40-47; banners in references | exact |
| `CONTRIBUTING.md` (~57-94) | doc | transform | the `check_version_drift.py` paragraph | exact |
| `skills/owasp-security-audit/references/masvs.md` | doc (reference) | transform | its own banner/intro (lines 14-26) | exact |
| `skills/owasp-security-audit/references/kubernetes-top10.md` (:14-18, :318-326, :606-607) | doc (reference) | transform | its own Appendix Source line | exact |
| `skills/owasp-security-audit/references/asvs.md` (:1239, :1283-1286) | doc (reference) | transform | its own "Translating 4.0.3 IDs" section | exact |
| `skills/owasp-security-audit/references/owasp-urls.json` | config (JSON map) | lookup | `_meta._indexes` `masvs` line (:13) | exact |
| `skills/secure-coding-practices/references/owasp-urls.json` (:39-43) | config (JSON map) | lookup | audit skill's `_indexes.masvs` | exact |

## Pattern Assignments

### `scripts/check_edition_consistency.py` (utility, batch scan)

**Analogs:** `scripts/check_version_drift.py` (primary, dataclass + `_emit`), `scripts/lint_skill_md.py` (frontmatter regexes, line 41/43).

**Module docstring + imports** (check_version_drift.py 1-45): shebang, docstring with "Checks performed / Design rules / Usage", then:
```python
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
```
Design rules to restate in docstring: stdlib only, each check soft (append a result, never raise), JSON default, `--format text`, exit 0 all pass / 1 any fail.

**Result dataclass** (check_version_drift.py 60-65):
```python
@dataclass
class DriftResult:
    file: str
    check: str
    passed: bool
    message: str
```
Use the same four fields (name it `CheckResult`).

**Frontmatter regexes to copy** (lint_skill_md.py 41-43):
```python
FRONTMATTER_RE = re.compile(r"^---\n(.*?)\n---\n", re.DOTALL)
DESC_RE = re.compile(r"^description:\s*(.*)$", re.MULTILINE | re.DOTALL)
```
Caution: lint's `DESC_RE` uses DOTALL (fine there because description is the last matched line). For the byte-identity check use the research version: `re.search(r"^description:.*$", fm, re.M).group(0)` and pass iff `docs_text.count(desc) == 1`.

**Soft read-error pattern** (check_version_drift.py 164-171):
```python
try:
    text = path.read_text(encoding="utf-8")
except OSError as exc:
    results.append(DriftResult(file_str, "scan-target-readable", False,
                               f"could not read file: {exc}"))
    return results
```

**Emit + exit pattern** (check_version_drift.py 243-265): copy verbatim, changing only the header line.
```python
def _emit(results, files_scanned, fmt, any_failed) -> int:
    if fmt == "json":
        json.dump({"files_scanned": files_scanned,
                   "results": [asdict(r) for r in results],
                   "passed": not any_failed}, sys.stdout, indent=2)
        print()
    else:
        print(f"Scanned {files_scanned} target file(s) ...")
        for r in results:
            mark = "PASS" if r.passed else "FAIL"
            print(f"  [{mark}] {r.file} :: {r.check} — {r.message}")
        if any_failed:
            print("\nRESULT: FAIL — one or more checks failed.")
        else:
            print("\nRESULT: PASS — all checks passed.")
    return 1 if any_failed else 0
```
`--format` arg (lines 216-219): `choices=("json","text"), default="json"`. `RESULT: PASS` prints only in text mode, so every verification command must use `--format text | grep -E '^RESULT: PASS'`. Entry: `if __name__ == "__main__": sys.exit(main())`.

**Rule set / allow-list** (no analog; take from 10-RESEARCH.md "Checker skeleton", lines 420-438): per-line `(name, regex)` list; walk repo pruning path components `.git .planning .claude node_modules`; skip the checker itself by path. Allow-list by (file, section-heading or line-regex), never by line number, each entry with a comment. Do NOT use the broad `MASVS ... levels` rule or a same-line `MASVS ... L[123]` rule (SKILL.md:37 false positive). Optional check (c): README matrix edition/date vs first `Retrieved` banner per reference (table at RESEARCH lines 270-280).

**File mode:** 100644 like both siblings.

---

### `skills/owasp-security-audit/SKILL.md` + `docs/SKILL-STRUCTURE.md` (prose sync chain)

**Analog:** upstream `aed22b9` (`git show aed22b9`): `LLM Top 10 (2025)` to `(2026)` on SKILL.md:3. Edit SKILL.md:3, SKILL.md:396 and SKILL-STRUCTURE.md:41 in the same commit. Description must stay free of `<`/`>` and under 1024 chars. Port upstream blobs with `git checkout origin/main -- <files>` as a standalone commit (record the SHA as `$PORT`), then apply the other hits on top.

### `README.md`

**LLM row (:45):** copy the shape of neighbouring rows 40-47, changing edition to `2026`, source to `https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/`, retrieved to `2026-10-04` (llm.md banner). Lines 55-58: replace 2021-era labels with 2025 titles (see RESEARCH.md Open Question 2). Scripts list (144-146) add:
```
  check_edition_consistency.py         OWASP edition/ID drift check
```
(match the existing two-space indent and column alignment of `check_version_drift.py` / `lint_skill_md.py`; do not quote stale strings in this text).

### `CONTRIBUTING.md`

**Analog:** the `check_version_drift.py` paragraph and fenced command (lines 57-67). Add a sibling paragraph plus `python3 scripts/check_edition_consistency.py --format text`, and mention it in "Cutting a release" step 3 and "Keeping OWASP content current" steps 3-4.

### `masvs.md`

Edits: 18 lone `**L1**/**L2**/**L3**` lines to `**Baseline**/**Hardened**/**High-assurance**` (lines 79, 85, 141, 147, 153, 168, 173, 209, 214, 217, 250, 257, 280, 284, 288, 340, 344, 348); header line 304 to `(MAS-R)`; intro lines 24-26 reworded per the verified-width draft in RESEARCH.md (lines 300-304). Leave `MAS-L1`/`MAS-L2` (line ~22) and the Testing Profiles link untouched. Keep prose at or under 80 columns.

### `kubernetes-top10.md`

Port `5fb8919` verbatim (lines 318-326). Line 18 `(see Sources)`: point at the Appendix's shared `Source (...)` line (~600-607) rather than adding a heading. Set one retrieval date (date of the actual re-fetch) in the line 14-15 footnote and Appendix `Retrieved` line; do not touch the line-10 banner.

### `asvs.md`

Port `d8f2e2b` verbatim (line 1239, 84 columns kept for byte-identity). Reword the lines 1283-1286 structural notes using the mapping-file counts in RESEARCH.md (lines 377-385). Only cite IDs verified in the pinned file (sha256 `d92aafd2...`).

### `owasp-urls.json` (both)

Audit skill: insert `"maswe": "https://mas.owasp.org/MASWE/"` in `_meta._indexes` before the `masvs` line (:13) to leave that line unchanged, or accept the added comma. Optional `_meta` key for the per-ID pattern, marked `"confidence": "pattern"`. SCP skill: in the `masvs` entry (lines 39-43) change only `url` to `https://mas.owasp.org/MASVS/`. Gate for both: `json.load` succeeds and every pre-existing key and value is equal against `git show $PORT:<file>`, except the intended `url`.

## Shared Patterns

### Edit pairing (two sync chains)
**Apply to:** every edition edit. SKILL.md description and SKILL-STRUCTURE.md quote block change together (checker check (a)). Value chain (`owasp-urls.json` x2, `quick_scan.py`, examples, `agentic.md`) already matches (LLM `:2026`, K-codes 2022, A-codes 2025). Verify and do not edit.

### Recorded evidence greps
**Apply to:** VERIFICATION.md. Use `git grep -nP ... -- . ':!.planning' ':!.claude'` (PCRE). `git grep -E` does not honor `\b` here and gives false zeros. Capture a positive control before each fix. Full list at 10-RESEARCH.md lines 445-453.

### Gate style
**Apply to:** plan `<automated>` blocks. Phase 9 style: `python3 scripts/lint_skill_md.py skills --format text | grep -E '^RESULT: PASS' && python3 scripts/check_version_drift.py --format text | grep -E '^RESULT: PASS'`, plus `git show <base>:<file>` byte-identity checks (see `.planning/phases/09-maswe-companion-addition/09-01-PLAN.md`).

### Release
**Apply to:** ship plan. Port is a standalone commit (`$PORT`); branch `release/v1.1-phase-10` from `origin/main` (PR #6 already merged); `git diff $PORT main -- skills docs scripts README.md CONTRIBUTING.md` applied with `git apply --check` then `--index`. Never push local `main`; never `read-tree main`.

### Commit hygiene
`.planning/` is gitignored. Commit planning files with `git add -f <path>` and a path-limited `git commit -- <path>`.

## No Analog Found

| File | Role | Data Flow | Reason |
|------|------|-----------|--------|
| (none) | | | The checker's per-line rule/allow-list engine has no in-repo analog (siblings do not scan edition strings). Use the RESEARCH.md skeleton. |

## Metadata

**Analog search scope:** `scripts/`, `README.md`, `CONTRIBUTING.md`, `docs/`, `skills/*/references/`
**Files scanned:** 5 read in full or part (CONTEXT, RESEARCH lines 1-456, check_version_drift.py, lint_skill_md.py grep, CONTRIBUTING/README snippets). Tracked status confirmed via `git ls-files scripts`.
**Pattern extraction date:** 2026-11-09
