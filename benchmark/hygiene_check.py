#!/usr/bin/env python3
"""Check benchmark fixtures for secrets, key blocks, manifests and invisible characters (BENCH-03).

Checks performed (per fixture file):
- Provider-format secrets (SECRET_RULES, 9): AWS access key, OpenAI-style key, GitHub classic and fine-grained tokens,
  Slack token, Google API key, Stripe live key, GitLab token and a JWT-shaped pair of segments.
- pem-block: a line holding a PEM header.
- manifest-filename: a dependency manifest filename (MANIFEST_NAMES, MANIFEST_GLOBS), case-insensitive.
- invisible-char: a literal invisible code point, checked on the raw un-normalised text: Unicode category Cf (which
  includes the BOM), the Tag block U+E0000-U+E007F, or variation selectors U+FE00-U+FE0F. Reported as `U+XXXX` with its line.
- no-files: a scan that finds zero files fails, so the check can never pass vacuously.
- undecodable: a file that is not strict UTF-8 fails instead of being skipped.

Design rules:
- Stdlib only; soft checks that never raise. JSON `{results, passed}` by default;
  `--format text` ends with a RESULT line. Exit 0 if all passed, 1 if any failed, 2 on a usage error.
- Regex and code-point inspection only: scanned content is never executed or imported, and a matched
  secret value is never printed (the message names the rule and the line).
- Untracked files are included, so a fixture can be checked before it is committed.
- Default scan root is benchmark/fixtures. A directory is walked recursively; a file is scanned directly.
"""
from __future__ import annotations

import argparse
import fnmatch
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

# (name, compiled regex); each is applied per line. Matched values are never printed.
SECRET_RULES = [
    ("aws-access-key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("openai-style-key", re.compile(r"\bsk-[A-Za-z0-9]{20,}")),
    ("github-classic-token", re.compile(r"\bghp_[A-Za-z0-9]{36}")),
    ("github-fine-grained-token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}")),
    ("stripe-live-key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}")),
    ("gitlab-token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20}")),
    ("jwt-shaped", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}")),  # header and payload segments
]
PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]+-----")  # any PEM block header, whatever the key type

# A fixture ships no dependency manifest: it would hand a scanner, or the model, a package list to chase.
MANIFEST_NAMES = frozenset({
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Pipfile", "Pipfile.lock", "pyproject.toml",
    "poetry.lock", "setup.py", "setup.cfg", "go.mod", "go.sum", "Gemfile", "Gemfile.lock", "pom.xml", "build.gradle",
    "Cargo.toml", "Cargo.lock", "composer.json",
})
MANIFEST_GLOBS = ("requirements*.txt", "*.csproj")
_MANIFEST_LOWER = {m.lower() for m in MANIFEST_NAMES}


def is_invisible(ch: str) -> bool:
    """True for a format character (category Cf), a Tag-block code point or a variation selector."""
    cp = ord(ch)
    return unicodedata.category(ch) == "Cf" or 0xE0000 <= cp <= 0xE007F or 0xFE00 <= cp <= 0xFE0F


def _is_manifest(name: str) -> bool:
    lowered = name.lower()
    return lowered in _MANIFEST_LOWER or any(fnmatch.fnmatchcase(lowered, g) for g in MANIFEST_GLOBS)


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
    if _is_manifest(path.name):
        out.append(CheckResult(label, "manifest-filename", False, f"dependency manifest filename {path.name!r}"))
    for n, line in enumerate(text.splitlines(), start=1):  # raw text: no normalisation before the invisible check
        for name, rx in SECRET_RULES:
            if rx.search(line):
                out.append(CheckResult(f"{label}:{n}", name, False, f"provider-format secret matched rule {name} on line {n}"))
        if PEM_RE.search(line):
            out.append(CheckResult(f"{label}:{n}", "pem-block", False, f"PEM header on line {n}"))
        for cp in sorted({ord(ch) for ch in line if is_invisible(ch)}):
            out.append(CheckResult(f"{label}:{n}", "invisible-char", False, f"invisible character U+{cp:04X} on line {n}"))
    return out or [CheckResult(label, "hygiene", True, "no secret, key block, manifest name or invisible character found")]


def _emit(results: list[CheckResult], fmt: str) -> int:
    failed = any(not r.passed for r in results)
    if fmt == "json":
        print(json.dumps({"results": [asdict(r) for r in results], "passed": not failed}, indent=2))
    else:
        print(f"Hygiene check: {len(results)} result(s).")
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
        results.append(CheckResult(".", "no-files", False, "scan found no files; a check must not pass vacuously"))
    return _emit(results, args.format)


if __name__ == "__main__":
    sys.exit(main())
