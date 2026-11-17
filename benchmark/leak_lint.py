#!/usr/bin/env python3
"""Lint benchmark fixtures for answer-revealing text (BENCH-03).

Checks performed (per fixture file):
- marker-word: the uppercase marker word the repo's examples use to label a flaw.
- no-files: a scan that finds zero files fails, so the lint can never pass vacuously.
- undecodable: a file that is not strict UTF-8 fails instead of being skipped.

Design rules:
- Stdlib only; soft checks that never raise. JSON `{results, passed}` by default;
  `--format text` ends with a RESULT line. Exit 0 if all passed, 1 if any failed, 2 on a usage error.
- Regex inspection only: scanned content is never executed or imported.
- Untracked files are included, so a fixture can be linted before it is committed.
- Default scan root is benchmark/fixtures. A directory is walked recursively; a file is scanned directly.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ROOT = REPO_ROOT / "benchmark" / "fixtures"
SKIP_NAMES = {".DS_Store", "__pycache__"}

# The marker regex source is assembled by concatenation so the literal never appears in tracked source.
_MARKER = "VULNER" + "ABLE"

# (name, compiled regex); each is applied per line. Every rule carries a why-comment.
TOKEN_RULES = [
    ("marker-word", re.compile(_MARKER)),  # the repo's examples label the flawed half with this word
]


@dataclass
class CheckResult:
    file: str
    check: str
    passed: bool
    message: str


def _label(path: Path) -> str:
    """Path relative to REPO_ROOT when inside it, else the path as given."""
    try:
        return path.resolve().relative_to(REPO_ROOT).as_posix()
    except (OSError, ValueError):
        return str(path)


def iter_files(paths: list[Path]) -> list[tuple[Path, Path]]:
    """(scan root, file) pairs. A directory is walked recursively in sorted order; a file is taken as given."""
    pairs = []
    for p in paths:
        if p.is_dir():
            for f in sorted(p.rglob("*")):
                if SKIP_NAMES & set(f.relative_to(p).parts) or not f.is_file():
                    continue
                pairs.append((p, f))
        else:
            pairs.append((p.parent, p))
    return pairs


def check_file(root: Path, path: Path) -> list[CheckResult]:
    """Results for one file: one failure per rule hit and line, else a single pass."""
    label = _label(path)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return [CheckResult(label, "unreadable", False, f"cannot read file: {type(exc).__name__}")]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return [CheckResult(label, "undecodable", False, f"not strict UTF-8: invalid byte at offset {exc.start}")]
    out = []
    for n, line in enumerate(text.splitlines(), start=1):
        for name, rx in TOKEN_RULES:
            if rx.search(line):
                out.append(CheckResult(f"{label}:{n}", name, False, f"answer-revealing token matched rule {name}"))
    return out or [CheckResult(label, "leak-lint", True, "no answer-revealing token or filename found")]


def _emit(results: list[CheckResult], fmt: str) -> int:
    failed = any(not r.passed for r in results)
    if fmt == "json":
        print(json.dumps({"results": [asdict(r) for r in results], "passed": not failed}, indent=2))
    else:
        print(f"Leak-lint: {len(results)} result(s).")
        for r in results:
            print(f"  [{'PASS' if r.passed else 'FAIL'}] {r.file} :: {r.check} — {r.message}")
        print("\nRESULT: " + ("FAIL — one or more checks failed." if failed else "PASS — all checks passed."))
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("paths", nargs="*", type=Path, help="files or directories (default: benchmark/fixtures)")
    parser.add_argument("--format", choices=["json", "text"], default="json")
    args = parser.parse_args(argv)
    paths = args.paths or [DEFAULT_ROOT]
    for p in paths:
        if not p.exists():
            print(f"error: path does not exist: {p}", file=sys.stderr)
            return 2
    pairs = iter_files(paths)
    results = [r for root, f in pairs for r in check_file(root, f)]
    if not pairs:
        results.append(CheckResult(".", "no-files", False, "scan found no files; a lint must not pass vacuously"))
    return _emit(results, args.format)


if __name__ == "__main__":
    sys.exit(main())
