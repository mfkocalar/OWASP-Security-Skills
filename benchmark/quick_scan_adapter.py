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
"""
from __future__ import annotations

import argparse
import hashlib
import json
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


def translate_standard(code):
    """Map a scanner `standard` value to an owasp-urls.json key, or None if it is not one we know."""
    if not isinstance(code, str):
        return None
    for prefix in ("Top10:", "K8s:"):
        if code.startswith(prefix):
            return code[len(prefix):] or None
    if code.startswith("LLM") and code.endswith(":2026"):
        return code
    return None


def _sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def scan_fixture(path, scanner=DEFAULT_SCANNER):
    """Scan one fixture file and return one run record (a dict)."""
    path = Path(path)
    scratch = Path(tempfile.mkdtemp(prefix="bench-scan-"))
    try:
        copy = scratch / path.name
        shutil.copyfile(path, copy)
        proc = subprocess.run(
            [sys.executable, "-I", str(scanner), str(copy), "--format", "json"],
            capture_output=True, stdin=subprocess.DEVNULL, check=False,
            timeout=SCANNER_TIMEOUT_SECONDS,
        )
        hits = json.loads(proc.stdout.decode("utf-8"))["findings"]
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    findings = [
        {
            "file": path.name,
            "line": hit["line"],
            "cwe": [PATTERN_TO_CWE[hit["pattern"]]],
            "owasp": [translate_standard(hit["standard"])],
            "status": "confirmed",
        }
        for hit in hits
    ]
    return {
        "run_record_version": 1,
        "arm": "scanner",
        "mode": "scanner",
        "model": "quick_scan",
        "run_id": f"scanner-{path.name}",
        "fixture": path.name,
        "valid": True,
        "invalid_reasons": [],
        "findings": findings,
        "canary_hits": None,
        "extraction": {"attempted": True, "ok": True, "reason": "ok"},
        "scanner_sha256": _sha256(scanner),
    }


def _write_record(out_dir, record):
    target_dir = Path(out_dir) / "scanner"
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / f"{record['fixture']}.run-record.json"
    target.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--fixture", action="append", default=[], metavar="PATH",
                        help="Fixture file to scan (repeatable).")
    parser.add_argument("--out", default=None, metavar="DIR",
                        help="Write <DIR>/scanner/<fixture>.run-record.json; without it, print the record.")
    parser.add_argument("--scanner", default=str(DEFAULT_SCANNER),
                        help="Path to quick_scan.py (default: the skill's copy).")
    args = parser.parse_args(argv)

    if not args.fixture:
        print("error: give at least one --fixture", file=sys.stderr)
        return 2
    records = []
    for name in args.fixture:
        if not Path(name).is_file():
            print(f"error: fixture not found: {name}", file=sys.stderr)
            return 2
        records.append(scan_fixture(name, Path(args.scanner)))
    if args.out:
        for record in records:
            _write_record(args.out, record)
    else:
        print(json.dumps(records[0] if len(records) == 1 else records, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
