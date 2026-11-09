#!/usr/bin/env python3
"""Check that OWASP edition statements agree across the repo (SWEEP-01,
SWEEP-02, D-14).

Checks performed:
- Mirror byte-identity: for every `skills/*/SKILL.md`, the frontmatter
  `description:` line must appear exactly once, byte for byte, in
  `docs/SKILL-STRUCTURE.md`.

Design rules:
- Stdlib only (argparse, json, re, sys, pathlib, dataclasses). No PyYAML,
  no requests, matching this repo's "no heavy runtime dependencies"
  constraint.
- Each check is soft: append a pass/fail result, never raise, so one
  file's failure does not abort the run (mirrors check_version_drift.py).
- Output is JSON to stdout by default; `--format text` prints a human
  summary instead.
- Exit code is 0 when every check passed, 1 when any check failed.
- The script excludes itself from any scan and never executes
  file-derived content (regex only, no eval or exec). Its only
  subprocess, added with the stale-pattern scan, is one fixed-argv
  `git ls-files -z` call with no shell.

Usage:
    python3 scripts/check_edition_consistency.py --format text
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SELF = Path(__file__).resolve()
DOCS_MIRROR = "docs/SKILL-STRUCTURE.md"

FRONTMATTER_RE = re.compile(r"^---\n(.*?)\n---\n", re.DOTALL)
# Single-line on purpose: a DOTALL variant would swallow the closing fence.
DESC_LINE_RE = re.compile(r"^description:.*$", re.MULTILINE)


@dataclass
class CheckResult:
    file: str
    check: str
    passed: bool
    message: str


def check_mirror(root: Path) -> list[CheckResult]:
    """Each SKILL.md description line appears exactly once in the docs mirror."""
    results: list[CheckResult] = []
    try:
        mirror = (root / DOCS_MIRROR).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        mirror = None
        reason = f"cannot read {DOCS_MIRROR}: {type(exc).__name__}"
    for path in sorted(root.glob("skills/*/SKILL.md")):
        rel = path.relative_to(root).as_posix()
        if mirror is None:
            results.append(CheckResult(rel, "mirror-byte-identical", False, reason))
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            results.append(CheckResult(rel, "mirror-byte-identical", False,
                                       f"cannot read file: {type(exc).__name__}"))
            continue
        fm = FRONTMATTER_RE.match(text)
        desc = DESC_LINE_RE.search(fm.group(1)) if fm else None
        if desc is None:
            results.append(CheckResult(rel, "mirror-byte-identical", False,
                                       "no frontmatter description line found"))
            continue
        n = mirror.count(desc.group(0))
        if n == 1:
            msg = "description line appears exactly once, byte for byte, in " + DOCS_MIRROR
        else:
            msg = (f"description line appears {n} time(s) in {DOCS_MIRROR}; "
                   "expected exactly one byte-identical copy")
        results.append(CheckResult(rel, "mirror-byte-identical", n == 1, msg))
    return results


CHECKS = [check_mirror]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--format", choices=["json", "text"], default="json")
    args = parser.parse_args()
    results: list[CheckResult] = []
    for check in CHECKS:
        results.extend(check(REPO_ROOT))
    return _emit(results, args.format)


def _emit(results: list[CheckResult], fmt: str) -> int:
    any_failed = any(not r.passed for r in results)
    if fmt == "json":
        json.dump({"results": [asdict(r) for r in results], "passed": not any_failed},
                  sys.stdout, indent=2)
        print()
    else:
        print(f"Edition consistency: {len(results)} result(s).")
        for r in results:
            mark = "PASS" if r.passed else "FAIL"
            print(f"  [{mark}] {r.file} :: {r.check} — {r.message}")
        if any_failed:
            print("\nRESULT: FAIL — one or more checks failed.")
        else:
            print("\nRESULT: PASS — all checks passed.")
    return 1 if any_failed else 0


if __name__ == "__main__":
    sys.exit(main())
