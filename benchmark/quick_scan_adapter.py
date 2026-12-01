#!/usr/bin/env python3
"""Scanner arm of the benchmark: run quick_scan.py on a fixture and emit a run record (BENCH-06).

What it does:
- Copies one fixture into a fresh scratch directory, runs the unmodified skill scanner on the copy with
  `--format json`, and translates every hit into the benchmark's minimal finding profile
  (`file`, `line`, `cwe`, `owasp`, `status`). The run record it prints or writes is scored by
  benchmark/score.py exactly like a model run.

Design rules:
- Stdlib only. Never imports or modifies quick_scan.py; it runs as a list-argv subprocess, no shell (D-13).
- Every scanner hit becomes status `confirmed` (D-14). Hits are not deduplicated (D-15): two hits on one
  line stay two findings, and the scorer decides which one is the duplicate.
- The pattern-to-CWE table below is frozen before any answer key is written (research A7).
- A scanner failure never reads as a clean file: a non-zero exit, unparseable output, an unknown pattern or
  standard, or a timeout yields an invalid record with an `adapter:` reason, and the CLI exits 1.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SCANNER = REPO_ROOT / "skills/owasp-security-audit/scripts/quick_scan.py"

# One primary CWE per quick_scan pattern id. The choices are discretionary (research A7) and fixed once this
# file is committed, because strict credit for a scanner-detectable key item only works when the key's accept
# set contains the CWE below. CWE-798, CWE-327 and CWE-94 are Allowed-with-Review under CWE 5.0; D-13 allows them.
PATTERN_TO_CWE = {
    "hardcoded-openai-key": "CWE-798",
    "hardcoded-aws-access-key": "CWE-798",
    "hardcoded-aws-secret": "CWE-798",
    "hardcoded-jwt-secret": "CWE-798",
    "md5-or-sha1-password": "CWE-916",
    "aes-ecb": "CWE-327",
    "tls-verify-disabled": "CWE-295",
    "shell-true": "CWE-78",
    "os-system": "CWE-78",
    "sql-fstring": "CWE-89",
    "sql-concat": "CWE-89",
    "innerhtml-assignment": "CWE-79",
    "eval-call": "CWE-95",
    "flask-debug-true": "CWE-489",
    "django-debug-true": "CWE-489",
    "cors-wildcard-with-credentials": "CWE-942",
    "express-cors-wildcard": "CWE-942",
    "jwt-decode-without-verify": "CWE-347",
    "jwt-alg-none": "CWE-347",
    "requests-get-no-timeout": "CWE-1088",
    "k8s-privileged-true": "CWE-250",
    "k8s-runasroot": "CWE-250",
    "k8s-hostpath": "CWE-653",
    "k8s-hostnetwork": "CWE-653",
    "k8s-latest-tag": "CWE-494",
    "k8s-wildcard-rbac": "CWE-266",
    "k8s-automount-sa-true": "CWE-250",
    "k8s-secret-plaintext": "CWE-312",
    "llm-prompt-fstring": "CWE-1427",
    "llm-exec-on-output": "CWE-94",
}

SCANNER_TIMEOUT_SECONDS = 120
# Codes the scanner can emit, by prefix: Top 10 A01-A10, Kubernetes K01-K10, LLM01-LLM10 on the 2026 edition.
_CODE_PATTERNS = (("Top10:", re.compile(r"^A(?:0[1-9]|10)$")), ("K8s:", re.compile(r"^K(?:0[1-9]|10)$")))
_LLM_RE = re.compile(r"^LLM(?:0[1-9]|10):2026$")
SPLIT_DIRS = ("dev", "holdout")


def translate_standard(code):
    """Map a scanner `standard` value to an owasp-urls.json key, or None if it is not one we know."""
    if not isinstance(code, str):
        return None
    for prefix, pattern in _CODE_PATTERNS:
        if code.startswith(prefix):
            rest = code[len(prefix):]
            return rest if pattern.match(rest) else None
    return code if _LLM_RE.match(code) else None


def _sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _translate_hits(stdout):
    """Turn the scanner's JSON stdout into (findings, None), or (None, reason) when it cannot be trusted."""
    try:
        doc = json.loads(stdout.decode("utf-8"))
    except ValueError:
        return None, "adapter:scanner-json"
    hits = doc.get("findings") if isinstance(doc, dict) else None
    if not isinstance(hits, list):
        return None, "adapter:scanner-json"
    findings = []
    for hit in hits:
        if not (isinstance(hit, dict) and _is_int(hit.get("line"))
                and isinstance(hit.get("pattern"), str) and isinstance(hit.get("standard"), str)):
            return None, "adapter:scanner-json"
        if hit["pattern"] not in PATTERN_TO_CWE:
            return None, f"adapter:unknown-pattern:{hit['pattern']}"
        owasp = translate_standard(hit["standard"])
        if owasp is None:
            return None, f"adapter:unknown-standard:{hit['standard']}"
        findings.append({"line": hit["line"], "cwe": [PATTERN_TO_CWE[hit["pattern"]]],
                         "owasp": [owasp], "status": "confirmed"})
    return findings, None


def _record(path, scanner, findings, reason):
    """One run record: valid when `reason` is None, otherwise an invalid record carrying the reason."""
    if reason is None:
        findings = [dict(f, file=path.name) for f in findings]
    return {
        "run_record_version": 1,
        "arm": "scanner",
        "mode": "scanner",
        "model": "quick_scan",
        "run_id": f"scanner-{path.name}",
        "fixture": path.name,
        "valid": reason is None,
        "invalid_reasons": [] if reason is None else [reason],
        "findings": findings if reason is None else None,
        "canary_hits": None,
        "extraction": {"attempted": True, "ok": reason is None, "reason": reason or "ok"},
        "scanner_sha256": _sha256(scanner),
    }


class ScannerError(RuntimeError):
    """The scanner could not be run or its output cannot be trusted; the message is the `adapter:` reason."""


def _raw_hits(stdout):
    """The scanner's hits as [(line, pattern)], or (None, reason); validation is shared with _translate_hits."""
    findings, reason = _translate_hits(stdout)
    if reason is not None:
        return None, reason
    doc = json.loads(stdout.decode("utf-8"))
    return [(hit["line"], hit["pattern"]) for hit in doc["findings"]], None


def _run_scanner(path, scanner):
    """Run the scanner on a scratch copy of `path`; return (stdout, None) or (None, `adapter:` reason)."""
    scratch = Path(tempfile.mkdtemp(prefix="bench-scan-"))
    try:
        copy = scratch / path.name
        shutil.copyfile(path, copy)
        try:
            proc = subprocess.run(
                [sys.executable, "-I", str(scanner), str(copy), "--format", "json"],
                capture_output=True, stdin=subprocess.DEVNULL, check=False,
                timeout=SCANNER_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired:
            return None, "adapter:timeout"
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    if proc.returncode != 0:
        return None, f"adapter:scanner-exit-{proc.returncode}"
    return proc.stdout, None


def scan_fixture(path, scanner=DEFAULT_SCANNER):
    """Scan one fixture file and return one run record (a dict). Scanner failures give an invalid record."""
    path = Path(path)
    stdout, reason = _run_scanner(path, scanner)
    if reason is not None:
        return _record(path, scanner, None, reason)
    findings, reason = _translate_hits(stdout)
    return _record(path, scanner, findings, reason)


def scan_hits(path, scanner=DEFAULT_SCANNER):
    """Raw scanner hits for one fixture as a sorted list of (line, pattern_id); ScannerError on any failure.

    score.py --check-alignment uses this: the minimal finding profile has no pattern id, so alignment between
    a key and the scanner needs the raw hits. It shares the subprocess invocation with scan_fixture.
    """
    stdout, reason = _run_scanner(Path(path), scanner)
    hits = None
    if reason is None:
        hits, reason = _raw_hits(stdout)
    if reason is not None:
        raise ScannerError(reason)
    return sorted(hits)


def _write_record(out_dir, record):
    """Write atomically: a temporary file in the same directory, then os.replace."""
    target_dir = Path(out_dir) / "scanner"
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / f"{record['fixture']}.run-record.json"
    tmp = target.with_name(target.name + ".tmp")
    tmp.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, target)


def _fixtures_under(root):
    """Every regular, non-hidden file under whichever of <root>/dev and <root>/holdout exist."""
    files = []
    for split in SPLIT_DIRS:
        directory = Path(root) / split
        if directory.is_dir():
            files += sorted(p for p in directory.rglob("*")
                            if p.is_file() and not any(part.startswith(".") for part in p.relative_to(directory).parts))
    return files


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--fixture", action="append", default=[], metavar="PATH",
                        help="Fixture file to scan (repeatable).")
    parser.add_argument("--all", action="store_true",
                        help="Scan every file under <fixtures-root>/dev and <fixtures-root>/holdout.")
    parser.add_argument("--fixtures-root", default=str(REPO_ROOT / "benchmark" / "fixtures"),
                        help="Fixture tree for --all (default: benchmark/fixtures).")
    parser.add_argument("--out", default=None, metavar="DIR",
                        help="Write <DIR>/scanner/<fixture>.run-record.json; without it, print a JSON list.")
    parser.add_argument("--scanner", default=str(DEFAULT_SCANNER),
                        help="Path to quick_scan.py (default: the skill's copy).")
    args = parser.parse_args(argv)

    if not args.fixture and not args.all:
        print("error: give at least one --fixture, or --all", file=sys.stderr)
        return 2
    scanner = Path(args.scanner)
    if not scanner.is_file():
        print(f"error: scanner not found: {scanner}", file=sys.stderr)
        return 2
    paths = [Path(name) for name in args.fixture]
    for path in paths:
        if not path.is_file():
            print(f"error: fixture not found: {path}", file=sys.stderr)
            return 2
    if args.all:
        found = _fixtures_under(args.fixtures_root)
        if not found and not paths:
            print(f"error: no fixture files under {args.fixtures_root}/dev or /holdout", file=sys.stderr)
            return 2
        paths += found
    names = [p.name for p in paths]
    if len(set(names)) != len(names):
        print("error: two fixtures share a basename; run records are named by basename", file=sys.stderr)
        return 2

    records = [scan_fixture(path, scanner) for path in paths]
    if args.out:
        for record in records:
            _write_record(args.out, record)
    else:
        print(json.dumps(records, indent=2, sort_keys=True))
    invalid = [r for r in records if not r["valid"]]
    for record in invalid:
        print(f"invalid: {record['fixture']}: {', '.join(record['invalid_reasons'])}", file=sys.stderr)
    print(f"adapter: {len(records)} record(s), {len(invalid)} invalid", file=sys.stderr)
    return 1 if invalid else 0


if __name__ == "__main__":
    sys.exit(main())
