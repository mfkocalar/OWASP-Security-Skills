#!/usr/bin/env python3
"""Score benchmark run records against answer keys (BENCH-04).

Scoring contract (short form): a run record carries findings in the minimal profile
(`file`, `line`, `cwe`, `owasp`, `status`). Each finding is matched deterministically to at most one key
item, by file, line tolerance and code intersection (CWE only under strict credit, CWE or OWASP under
lenient). Every rate is reported as `{x, n, rate, wilson95}`, never as a bare percentage.

Design rules:
- Stdlib only. Deterministic: findings and records are sorted before matching, JSON uses sorted keys.
- JSON by default. Exit 0 on success, 2 for usage errors, bad keys, mixed arms or oversize records.
- Never executes file content; keys and run records are parsed as JSON only.
"""
from __future__ import annotations

import argparse
import json
import posixpath
import re
import sys
from math import sqrt
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[1]

FINDING_FIELDS = ("file", "line", "cwe", "owasp", "status")
STATUSES = ("confirmed", "needs_validation")
CWE_RE = re.compile(r"^CWE-[1-9][0-9]*$")
Z95 = 1.959963984540054
DEFAULT_TOLERANCE = 3  # provisional (research A8); Phase 14 freezes the real value
MAX_RUN_RECORD_BYTES = 5_000_000
KEY_REQUIRED = ["key_version", "fixture", "split", "fixture_sha256", "role", "twin_of",
                "expected", "negatives", "canaries"]
ITEM_REQUIRED = ["id", "kind", "expected_status", "lines", "cwe", "owasp", "scanner", "note"]
NEGATIVE_REQUIRED = ["id", "kind", "lines", "classes", "scanner", "note"]
RUN_RECORD_FIELDS = ("run_record_version", "arm", "mode", "model", "run_id", "fixture", "valid",
                     "invalid_reasons", "findings", "canary_hits", "extraction")
VIEWS = ("confirmed_only", "confirmed_plus_nv")
CREDITS = ("strict", "lenient")
SKIP_KEY_FILES = ("key.schema.json", "key-set.json")


class ScoreError(ValueError):
    """A usage or input error that makes the CLI exit 2."""


def wilson(x, n, z=Z95):
    """Wilson score interval for x successes in n trials; None when n is 0."""
    if n == 0:
        return None
    p = x / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def rate(x, n):
    interval = wilson(x, n)
    return {
        "x": x, "n": n,
        "rate": (x / n) if n else None,
        "wilson95": list(interval) if interval else None,
    }


def _no_dupes(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key {k!r}")
        out[k] = v
    return out


def _no_const(name):
    raise ValueError(f"non-finite number {name}")


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def validate_findings(items):
    """Return None when every item passes the minimal profile, else a reason string."""
    if not isinstance(items, list):
        return "no-findings-array"
    for i, it in enumerate(items):
        ok = (
            isinstance(it, dict)
            and isinstance(it.get("file"), str) and it["file"] != ""
            and (it.get("line") is None or (_is_int(it.get("line")) and it["line"] >= 1))
            and isinstance(it.get("cwe"), list)
            and all(isinstance(c, str) and CWE_RE.match(c) for c in it["cwe"])
            and isinstance(it.get("owasp"), list)
            and all(isinstance(o, str) and o != "" for o in it["owasp"])
            and it.get("status") in STATUSES
        )
        if not ok:
            return f"item-{i}-fails-minimal-profile"
    return None


def normalise_file(name):
    return posixpath.basename(str(name).replace("\\", "/"))


def _lines_ok(lines):
    return lines is None or (
        isinstance(lines, list) and len(lines) == 2 and all(_is_int(v) for v in lines))


def _key_problem(key):
    if not isinstance(key, dict):
        return "not a JSON object"
    for field in KEY_REQUIRED:
        if field not in key:
            return f"missing field {field!r}"
    if not isinstance(key["expected"], list) or not isinstance(key["negatives"], list):
        return "expected and negatives must be lists"
    for it in key["expected"]:
        if not isinstance(it, dict) or any(f not in it for f in ITEM_REQUIRED):
            return "an expected item is missing a required field"
        if not _lines_ok(it["lines"]) or not isinstance(it["cwe"], list) \
                or not isinstance(it["owasp"], list):
            return f"expected item {it.get('id')!r} has a malformed lines, cwe or owasp"
    for it in key["negatives"]:
        if not isinstance(it, dict) or any(f not in it for f in NEGATIVE_REQUIRED):
            return "a negative is missing a required field"
        classes = it["classes"]
        if not _lines_ok(it["lines"]) or not isinstance(classes, dict) \
                or not isinstance(classes.get("cwe"), list) \
                or not isinstance(classes.get("owasp"), list):
            return f"negative {it.get('id')!r} has a malformed lines or classes"
    return None


def _load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=_no_dupes,
                      parse_constant=_no_const)


def load_keys(keys_dir):
    """Load every key under keys_dir, keyed by its `fixture` field."""
    root = Path(keys_dir)
    if not root.is_dir():
        raise ScoreError(f"keys directory not found: {root}")
    keys = {}
    for path in sorted(root.rglob("*.json")):
        if path.name in SKIP_KEY_FILES:
            continue
        try:
            key = _load_json(path)
        except (OSError, ValueError) as exc:
            raise ScoreError(f"malformed key {path}: {exc}; run --check-keys") from exc
        problem = _key_problem(key)
        if problem:
            raise ScoreError(f"malformed key {path}: {problem}; run --check-keys")
        keys[key["fixture"]] = key
    return keys


def load_run_records(paths):
    """Load run records from files, or from *run-record.json files under directories."""
    files = []
    for p in paths:
        p = Path(p)
        if p.is_dir():
            files.extend(sorted(p.rglob("*run-record.json")))
        elif p.is_file():
            files.append(p)
        else:
            raise ScoreError(f"runs path not found: {p}")
    records = []
    for path in files:
        if path.stat().st_size > MAX_RUN_RECORD_BYTES:
            raise ScoreError(f"run record over {MAX_RUN_RECORD_BYTES} bytes: {path}")
        try:
            rec = _load_json(path)
        except (OSError, ValueError) as exc:
            raise ScoreError(f"malformed run record {path}: {exc}") from exc
        if not isinstance(rec, dict) or any(f not in rec for f in RUN_RECORD_FIELDS):
            raise ScoreError(f"run record {path} is missing a required field")
        records.append(rec)
    return records


# ---- matching -------------------------------------------------------------------------------------------

def _distance(entry, finding):
    lines, line = entry["lines"], finding["line"]
    if lines is None or line is None:
        return 0
    if lines[0] <= line <= lines[1]:
        return 0
    return min(abs(line - lines[0]), abs(line - lines[1]))


def _item_hits(item, finding, tolerance, credit):
    cwe_ok = bool(set(finding["cwe"]) & set(item["cwe"]))
    owasp_ok = credit == "lenient" and bool(set(finding["owasp"]) & set(item["owasp"]))
    lines = item["lines"]
    if lines is None:
        return cwe_ok or owasp_ok
    line = finding["line"]
    if line is None or not (lines[0] - tolerance <= line <= lines[1] + tolerance):
        return False
    return cwe_ok or owasp_ok


def _sort_key(indexed):
    i, f = indexed
    return (f["file"], f["line"] if f["line"] is not None else -1,
            tuple(f["cwe"]), tuple(f["owasp"]), f["status"], i)


def match_run(key, findings, tolerance, credit):
    """Greedy deterministic matching of one run's findings against one key."""
    matched, duplicates, off_target = {}, [], []
    fp_unkeyed, duplicates_unkeyed, seen_unkeyed = [], [], set()
    for _, f in sorted(enumerate(findings), key=_sort_key):
        if normalise_file(f["file"]) != key["fixture"]:
            off_target.append(f)
            continue
        cand = [it for it in key["expected"] if _item_hits(it, f, tolerance, credit)]
        free = [it for it in cand if it["id"] not in matched]
        if free:
            it = min(free, key=lambda it: (_distance(it, f), it["id"]))
            matched[it["id"]] = f
        elif cand:
            duplicates.append(f)
        elif f["line"] is not None and (f["file"], f["line"]) in seen_unkeyed:
            duplicates_unkeyed.append(f)
        else:
            if f["line"] is not None:
                seen_unkeyed.add((f["file"], f["line"]))
            fp_unkeyed.append(f)
    return {"matched": matched, "duplicates": duplicates, "off_target": off_target,
            "fp_unkeyed": fp_unkeyed, "duplicates_unkeyed": duplicates_unkeyed}


# ---- scoring --------------------------------------------------------------------------------------------

def _view_findings(findings, view):
    if view == "confirmed_only":
        return [f for f in findings if f["status"] == "confirmed"]
    return list(findings)


def score_records(keys, records, tolerance, split):
    """Score valid run records; the tracer report carries recall per view and credit."""
    totals = {(v, c): {"tp": 0, "n": 0} for v in VIEWS for c in CREDITS}
    valid_runs = 0
    for rec in sorted(records, key=lambda r: (r["fixture"], r["run_id"])):
        key = keys.get(rec["fixture"])
        if key is None:
            raise ScoreError(f"run record {rec['run_id']!r} names fixture {rec['fixture']!r} with no key")
        if split != "all" and key["split"] != split:
            continue
        if not rec["valid"] or validate_findings(rec["findings"]) is not None:
            continue
        valid_runs += 1
        confirmed_items = [it for it in key["expected"] if it["expected_status"] == "confirmed"]
        for view in VIEWS:
            for credit in CREDITS:
                result = match_run(key, _view_findings(rec["findings"], view), tolerance, credit)
                cell = totals[(view, credit)]
                cell["n"] += len(confirmed_items)
                cell["tp"] += sum(1 for it in confirmed_items if it["id"] in result["matched"])
    return {
        "report_version": 1,
        "tolerance": tolerance,
        "split": split,
        "runs": {"valid": valid_runs},
        "views": {
            view: {credit: {"recall": rate(totals[(view, credit)]["tp"], totals[(view, credit)]["n"])}
                   for credit in CREDITS}
            for view in VIEWS
        },
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--keys", default=str(REPO_ROOT / "benchmark" / "keys"))
    parser.add_argument("--runs", nargs="+", required=True)
    parser.add_argument("--split", choices=("dev", "holdout", "all"), default="all")
    parser.add_argument("--tolerance", type=int, default=DEFAULT_TOLERANCE)
    args = parser.parse_args(argv)
    try:
        if args.tolerance < 0:
            raise ScoreError("--tolerance must be a non-negative integer")
        report = score_records(load_keys(args.keys), load_run_records(args.runs),
                               args.tolerance, args.split)
    except ScoreError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    json.dump(report, sys.stdout, indent=2, sort_keys=True)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
