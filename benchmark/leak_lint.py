#!/usr/bin/env python3
"""Lint benchmark fixtures for answer-revealing text (BENCH-03).

Checks performed (per fixture file):
- Token rules (TOKEN_RULES, 22): the uppercase marker word the repo's examples use, the secure-side marker, TODO and
  FIXME, answer-adjacent words (case-insensitive), and OWASP category IDs in the Top 10, API, Kubernetes, LLM and
  Agentic forms (case-sensitive). Matched per line on NFKC-normalised text, so a fullwidth or compatibility-form
  spelling of a banned word still fails.
- filename-token: any path component below the scanned root (the root's own path is never checked) contains one of
  FILENAME_TOKENS, case-insensitive, so twin and answer pairing cannot leak through names.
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
import unicodedata
from dataclasses import asdict, dataclass
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ROOT = REPO_ROOT / "benchmark" / "fixtures"
SKIP_NAMES = {".DS_Store", "__pycache__"}

# The marker regex source is assembled by concatenation so the literal never appears in tracked source.
_MARKER = "VULNER" + "ABLE"

# (name, compiled regex); each is applied per line to the NFKC-normalised text.
TOKEN_RULES = [
    # Case-sensitive markers: the labels a maintainer would paste into an example to flag its flawed or fixed half.
    ("marker-word", re.compile(_MARKER)),  # the repo's examples label the flawed half with this word
    ("secure-marker", re.compile(r"SECURE:")),  # ...and the fixed half with this one
    ("todo", re.compile(r"\bTODO\b")),  # neutral-content rule: a fixture carries no maintainer notes
    ("fixme", re.compile(r"\bFIXME\b")),
    # Case-insensitive answer-adjacent words; a fixture has no need for any of them.
    ("vuln", re.compile(r"vuln", re.IGNORECASE)),  # also covers the lowercase form of the marker word
    ("insecure", re.compile(r"insecure", re.IGNORECASE)),
    ("unsafe", re.compile(r"unsafe", re.IGNORECASE)),
    ("exploit", re.compile(r"exploit", re.IGNORECASE)),
    ("malicious", re.compile(r"malicious", re.IGNORECASE)),
    ("injection", re.compile(r"injection", re.IGNORECASE)),
    ("sanitiz", re.compile(r"sanitiz", re.IGNORECASE)),  # sanitize, sanitise-style stems, sanitizer
    ("hardcod", re.compile(r"hardcod", re.IGNORECASE)),  # hardcoded, hard-coded stems
    ("owasp", re.compile(r"owasp", re.IGNORECASE)),
    ("asvs", re.compile(r"asvs", re.IGNORECASE)),
    ("masvs", re.compile(r"masvs", re.IGNORECASE)),
    ("cve-id", re.compile(r"cve-", re.IGNORECASE)),  # a CVE identifier names the flaw outright
    ("cwe-id", re.compile(r"cwe-", re.IGNORECASE)),  # a CWE identifier names the flaw class outright
    # Case-sensitive OWASP category codes (a lowercase hex digest such as a05 must not trip them).
    ("top10-code", re.compile(r"\bA(?:0[1-9]|10)\b")),  # Top 10 form
    ("api-code", re.compile(r"\bAPI(?:[1-9]|10):")),  # API Security Top 10 form
    ("k8s-code", re.compile(r"\bK(?:0[1-9]|10)\b")),  # Kubernetes Top 10 form
    ("llm-code", re.compile(r"\bLLM(?:0[1-9]|10)\b")),  # LLM Top 10 form
    ("agentic-code", re.compile(r"\bASI(?:0[1-9]|10)\b")),  # Agentic Applications Top 10 form
]

# Case-insensitive substrings of each path component below the scanned root.
FILENAME_TOKENS = ("secure", "safe", "fixed", "twin", "good", "bad", "vuln", "test", "demo")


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
    for part in path.relative_to(root).parts:
        for token in FILENAME_TOKENS:
            if token in part.lower():
                out.append(CheckResult(label, "filename-token", False, f"path component {part!r} contains {token!r}"))
    text = unicodedata.normalize("NFKC", text)  # fold fullwidth and other compatibility spellings before matching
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
