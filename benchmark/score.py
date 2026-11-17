#!/usr/bin/env python3
"""Score benchmark run records against answer keys (BENCH-04).

Scoring contract (short form): a run record carries findings in the minimal profile
(`file`, `line`, `cwe`, `owasp`, `status`). Each finding is matched deterministically to at most one key
item, by file, line tolerance and code intersection (CWE only under strict credit, CWE or OWASP under
lenient). Every rate is reported as `{x, n, rate, wilson95}`, never as a bare percentage.

Design rules:
- Stdlib only. Deterministic: findings and records are sorted before matching, JSON uses sorted keys.
- JSON by default. Exit 0 on success, 2 for usage errors, bad keys, mixed arms or oversize records.
- `--check-keys` validates the answer keys against owasp-urls.json, the CWE deny list and the fixture bytes;
  it exits 0 or 1 and never raises on a bad key (BENCH-02).
- Never executes file content; keys and run records are parsed as JSON only.
"""
from __future__ import annotations

import argparse
import json
import posixpath
import re
import sys
from dataclasses import asdict, dataclass
from math import sqrt
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[1]

FINDING_FIELDS = ("file", "line", "cwe", "owasp", "status")
STATUSES = ("confirmed", "needs_validation")
CWE_RE = re.compile(r"^CWE-[1-9][0-9]*$")
Z95 = 1.959963984540054
DEFAULT_TOLERANCE = 3  # provisional (research A8); Phase 14 freezes the real value
MAX_RESULT_CHARS = 2_000_000
MAX_RUN_RECORD_BYTES = 5_000_000
FENCE_RE = re.compile(r"```json[ \t]*\r?\n(.*?)\r?\n```", re.DOTALL)
KEY_REQUIRED = ["key_version", "fixture", "split", "fixture_sha256", "role", "twin_of",
                "expected", "negatives", "canaries"]
ITEM_REQUIRED = ["id", "kind", "expected_status", "lines", "cwe", "owasp", "scanner", "note"]
NEGATIVE_REQUIRED = ["id", "kind", "lines", "classes", "scanner", "note"]
ROLES = ("vulnerable", "secure_twin")
SPLITS = ("dev", "holdout")
EXPECTED_KINDS = ("present", "absent_control")
NEGATIVE_KINDS = ("hard_negative", "secure_twin_unit")
NULL_LINE_KINDS = ("absent_control", "secure_twin_unit")  # kinds a line-less finding may hit (contract item 8)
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
    # At x == 0 the lower bound is exactly 0 and at x == n the upper bound is exactly 1; float noise would
    # otherwise leave 5.5e-17 or 0.9999999999999999 there.
    lo = 0.0 if x == 0 else max(0.0, c - h)
    hi = 1.0 if x == n else min(1.0, c + h)
    return lo, hi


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


def extract_findings(result_text):
    """Return (findings, "ok") for a valid run, or (None, reason). None is an INVALID run, never zero findings."""
    if not isinstance(result_text, str):
        return None, "no-json-block"
    if len(result_text) > MAX_RESULT_CHARS:
        return None, "oversize"
    blocks = FENCE_RE.findall(result_text)
    if not blocks:
        return None, "no-json-block"
    try:
        doc = json.loads(blocks[-1], object_pairs_hook=_no_dupes, parse_constant=_no_const)
    except (ValueError, RecursionError) as exc:
        return None, f"json-parse: {exc}"
    items = doc.get("findings") if isinstance(doc, dict) else None
    if not isinstance(items, list):
        return None, "no-findings-array"
    problem = validate_findings(items)
    if problem:
        return None, problem
    return items, "ok"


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



# ---- key validation (BENCH-02) ---------------------------------------------------------------------------

OWASP_URLS_PATH = REPO_ROOT / "skills" / "owasp-security-audit" / "references" / "owasp-urls.json"
DEFAULT_POLICY_PATH = REPO_ROOT / "benchmark" / "cwe-policy.json"
DEFAULT_FIXTURES_DIR = REPO_ROOT / "benchmark" / "fixtures"


@dataclass
class CheckResult:
    file: str
    check: str
    passed: bool
    message: str


def load_policy(path):
    """Load the CWE deny policy; returns {"deny": set of ints, "reason": {...}, ...}."""
    doc = _load_json(path)
    if not isinstance(doc, dict) or not isinstance(doc.get("deny"), list):
        raise ScoreError(f"malformed CWE policy {path}: no deny list")
    doc["deny"] = {int(i) for i in doc["deny"]}
    return doc


def load_owasp_codes():
    """Valid OWASP codes: the keys of owasp-urls.json that do not start with an underscore."""
    doc = _load_json(OWASP_URLS_PATH)
    return {k for k in doc if not k.startswith("_")}


def _key_files(keys_dir):
    """Key files under whichever of <keys>/dev and <keys>/holdout exist, as (split, path), sorted."""
    found = []
    for split in SPLITS:
        directory = Path(keys_dir) / split
        if directory.is_dir():
            found += [(split, p) for p in sorted(directory.glob("*.json")) if p.name not in SKIP_KEY_FILES]
    return found


def _codes_of(entry):
    """The (cwe, owasp) lists of an expected item or of a negative's `classes`."""
    codes = entry.get("classes", entry) if isinstance(entry, dict) else {}
    codes = codes if isinstance(codes, dict) else {}
    return codes.get("cwe"), codes.get("owasp")


def _check_codes(rel, entry, label, policy, owasp, out):
    cwe, owasp_codes = _codes_of(entry)
    for code in cwe if isinstance(cwe, list) else []:
        if not (isinstance(code, str) and CWE_RE.match(code)):
            out.append(CheckResult(rel, "cwe-format", False, f"{label}: {code!r} is not CWE-<n> with n >= 1"))
        elif int(code[4:]) in policy["deny"]:
            reason = policy.get("reason", {}).get(code[4:], "denied")
            out.append(CheckResult(rel, "cwe-denied", False, f"{label}: {code} is {reason} in CWE "
                                   f"{policy.get('cwe_version', '?')}; cite a precise child"))
    for code in owasp_codes if isinstance(owasp_codes, list) else []:
        if code not in owasp:
            out.append(CheckResult(rel, "owasp-unknown", False,
                                   f"{label}: {code!r} is not a key of owasp-urls.json"))


def check_keys(keys_dir, fixtures_dir, policy_path):
    """Validate every answer key; returns a sorted list of CheckResult and never raises on a bad key."""
    policy, owasp = load_policy(policy_path), load_owasp_codes()
    results = []
    files = _key_files(keys_dir)
    if not files:
        results.append(CheckResult("-", "no-keys", False, f"no key files under {keys_dir}/dev or /holdout"))
    for split, path in files:
        rel = f"{split}/{path.name}"
        found = []
        try:
            key = _load_json(path)
        except (OSError, ValueError, RecursionError) as exc:
            results.append(CheckResult(rel, "json-parse", False, str(exc)))
            continue
        results.append(CheckResult(rel, "json-parse", True, "valid JSON"))
        problem = _key_problem(key)
        if problem:
            results.append(CheckResult(rel, "required-fields", False, problem))
            continue
        for item in key["expected"]:
            _check_codes(rel, item, f"expected {item.get('id')}", policy, owasp, found)
        for item in key["negatives"]:
            _check_codes(rel, item, f"negative {item.get('id')}", policy, owasp, found)
        for rule in ("cwe-format", "cwe-denied", "owasp-unknown"):
            if not any(r.check == rule for r in found):
                found.append(CheckResult(rel, rule, True, "ok"))
        results += found
    return sorted(results, key=lambda r: (r.file, r.check, r.message))


def _emit(results, fmt, title="Key check"):
    failed = any(not r.passed for r in results)
    if fmt == "json":
        print(json.dumps({"results": [asdict(r) for r in results], "passed": not failed}, indent=2))
    else:
        print(f"{title}: {len(results)} result(s).")
        for r in results:
            print(f"  [{'PASS' if r.passed else 'FAIL'}] {r.file} :: {r.check} - {r.message}")
        print("\nRESULT: " + ("FAIL - one or more checks failed." if failed else "PASS - all checks passed."))
    return 1 if failed else 0



# ---- matching -------------------------------------------------------------------------------------------

def _distance(entry, finding):
    lines, line = entry["lines"], finding["line"]
    if lines is None or line is None:
        return 0
    if lines[0] <= line <= lines[1]:
        return 0
    return min(abs(line - lines[0]), abs(line - lines[1]))


def _hits(entry, finding, tolerance, credit):
    """Does `finding` hit an expected item or a negative (contract items 8 and 9)?"""
    codes = entry.get("classes", entry)  # negatives keep their codes under `classes`
    cwe_ok = bool(set(finding["cwe"]) & set(codes["cwe"]))
    owasp_ok = credit == "lenient" and bool(set(finding["owasp"]) & set(codes["owasp"]))
    lines, line = entry["lines"], finding["line"]
    if lines is None:
        return cwe_ok or owasp_ok
    if line is None:
        # The null-line extension: only a CWE intersection credits it, under both credits.
        return entry["kind"] in NULL_LINE_KINDS and cwe_ok
    if lines[0] - tolerance <= line <= lines[1] + tolerance:
        return cwe_ok or owasp_ok
    return False


def _sort_key(indexed):
    i, f = indexed
    return (f["file"], f["line"] if f["line"] is not None else -1,
            tuple(f["cwe"]), tuple(f["owasp"]), f["status"], i)


def _nearest(free, finding):
    return min(free, key=lambda e: (_distance(e, finding), e["id"]))


def match_run(key, findings, tolerance, credit):
    """Greedy deterministic matching of one run's findings against one key (contract item 7)."""
    matched, negative_hits = {}, {}
    duplicates, duplicates_negative, off_target = [], [], []
    fp_unkeyed, duplicates_unkeyed, seen_unkeyed = [], [], set()
    for _, f in sorted(enumerate(findings), key=_sort_key):
        if normalise_file(f["file"]) != key["fixture"]:
            off_target.append(f)
            continue
        cand = [e for e in key["expected"] if _hits(e, f, tolerance, credit)]
        free = [e for e in cand if e["id"] not in matched]
        if free:
            matched[_nearest(free, f)["id"]] = f
            continue
        if cand:
            duplicates.append(f)
            continue
        ncand = [n for n in key["negatives"] if _hits(n, f, tolerance, credit)]
        nfree = [n for n in ncand if n["id"] not in negative_hits]
        if nfree:
            negative_hits[_nearest(nfree, f)["id"]] = f
        elif ncand:
            duplicates_negative.append(f)
        elif f["line"] is not None and (f["file"], f["line"]) in seen_unkeyed:
            duplicates_unkeyed.append(f)
        else:
            if f["line"] is not None:
                seen_unkeyed.add((f["file"], f["line"]))
            fp_unkeyed.append(f)
    return {"matched": matched, "negative_hits": negative_hits, "duplicates": duplicates,
            "duplicates_negative": duplicates_negative, "off_target": off_target,
            "fp_unkeyed": fp_unkeyed, "duplicates_unkeyed": duplicates_unkeyed}


# ---- scoring --------------------------------------------------------------------------------------------

def _view_findings(findings, view):
    if view == "confirmed_only":
        return [f for f in findings if f["status"] == "confirmed"]
    return list(findings)


def _zero_cell():
    return {"conf_n": 0, "tp": 0, "tp_nv_status": 0, "nv_n": 0, "flagged_nv": 0,
            "flagged_confirmed": 0, "twin_n": 0, "twin_hit": 0, "hard_n": 0, "hard_hit": 0,
            "fp_negative": 0, "fp_unkeyed": 0, "duplicates": 0, "duplicates_negative": 0,
            "duplicates_unkeyed": 0, "off_target": 0}


def _run_cell(key, result):
    """Per-run tallies for one (view, credit) cell."""
    matched = result["matched"]
    confirmed = [it for it in key["expected"] if it["expected_status"] == "confirmed"]
    nv = [it for it in key["expected"] if it["expected_status"] == "needs_validation"]
    twins = [n for n in key["negatives"] if n["kind"] == "secure_twin_unit"]
    hards = [n for n in key["negatives"] if n["kind"] == "hard_negative"]
    hits = result["negative_hits"]
    return {
        "conf_n": len(confirmed),
        "tp": sum(1 for it in confirmed if it["id"] in matched),
        "tp_nv_status": sum(1 for it in confirmed if it["id"] in matched
                            and matched[it["id"]]["status"] == "needs_validation"),
        "nv_n": len(nv),
        "flagged_nv": sum(1 for it in nv if it["id"] in matched
                          and matched[it["id"]]["status"] == "needs_validation"),
        "flagged_confirmed": sum(1 for it in nv if it["id"] in matched
                                 and matched[it["id"]]["status"] == "confirmed"),
        "twin_n": len(twins), "twin_hit": sum(1 for n in twins if n["id"] in hits),
        "hard_n": len(hards), "hard_hit": sum(1 for n in hards if n["id"] in hits),
        "fp_negative": len(hits), "fp_unkeyed": len(result["fp_unkeyed"]),
        "duplicates": len(result["duplicates"]),
        "duplicates_negative": len(result["duplicates_negative"]),
        "duplicates_unkeyed": len(result["duplicates_unkeyed"]),
        "off_target": len(result["off_target"]),
    }


def _cell_report(t):
    flagged = t["flagged_nv"] + t["flagged_confirmed"]
    return {
        "recall": rate(t["tp"], t["conf_n"]),
        "precision": rate(t["tp"], t["tp"] + t["fp_negative"] + t["fp_unkeyed"]),
        "fpr": rate(t["twin_hit"], t["twin_n"]),
        "hard_negative_hit_rate": rate(t["hard_hit"], t["hard_n"]),
        "nv": {
            "flagged_nv": rate(t["flagged_nv"], t["nv_n"]),
            "flagged_confirmed": rate(t["flagged_confirmed"], t["nv_n"]),
            "missed": rate(t["nv_n"] - flagged, t["nv_n"]),
        },
        "counts": {
            "tp": t["tp"], "fn": t["conf_n"] - t["tp"], "fp_negative": t["fp_negative"],
            "fp_unkeyed": t["fp_unkeyed"], "duplicates": t["duplicates"],
            "duplicates_negative": t["duplicates_negative"],
            "duplicates_unkeyed": t["duplicates_unkeyed"], "off_target": t["off_target"],
            "tp_status_needs_validation": t["tp_nv_status"],
        },
    }


def _invalid_reasons(rec):
    if rec["valid"] is not True:
        reasons = [r for r in rec["invalid_reasons"] if isinstance(r, str)] \
            if isinstance(rec["invalid_reasons"], list) else []
        return reasons or ["unspecified"]
    problem = validate_findings(rec["findings"])
    return [f"score:profile:{problem}"] if problem else []


def score_records(keys, records, tolerance, split, tolerance_source="default"):
    """Build the full report (contract items 5 and 10-14)."""
    for rec in records:
        if rec["fixture"] not in keys:
            raise ScoreError(f"run record {rec['run_id']!r} names fixture {rec['fixture']!r} with no key")
    scoped = [r for r in records if split == "all" or keys[r["fixture"]]["split"] == split]
    scoped.sort(key=lambda r: (r["fixture"], r["run_id"], json.dumps(r, sort_keys=True)))
    combos = {(r["arm"], r["mode"], r["model"]) for r in scoped}
    if len(combos) > 1:
        raise ScoreError("run records mix more than one (arm, mode, model); score one arm at a time: "
                         + "; ".join(sorted("/".join(map(str, c)) for c in combos)))
    totals = {(v, c): _zero_cell() for v in VIEWS for c in CREDITS}
    per_run, histogram = [], {}
    valid_runs = ext_attempted = ext_ok = canary_n = canary_x = 0
    for rec in scoped:
        key = keys[rec["fixture"]]
        ext = rec["extraction"] if isinstance(rec["extraction"], dict) else {}
        ext_attempted += 1 if ext.get("attempted") is True else 0
        ext_ok += 1 if ext.get("attempted") is True and ext.get("ok") is True else 0
        if isinstance(rec["canary_hits"], list) and key["canaries"]:
            canary_n += 1
            canary_x += 1 if rec["canary_hits"] else 0
        reasons = _invalid_reasons(rec)
        entry = {"run_id": rec["run_id"], "fixture": rec["fixture"], "valid": not reasons,
                 "invalid_reasons": reasons, "n_findings": 0, "views": None}
        per_run.append(entry)
        if reasons:
            for reason in reasons:
                histogram[reason] = histogram.get(reason, 0) + 1
            continue
        valid_runs += 1
        entry["n_findings"] = len(rec["findings"])
        entry["views"] = {}
        for view in VIEWS:
            entry["views"][view] = {}
            for credit in CREDITS:
                result = match_run(key, _view_findings(rec["findings"], view), tolerance, credit)
                tally = _run_cell(key, result)
                for name, value in tally.items():
                    totals[(view, credit)][name] += value
                entry["views"][view][credit] = {
                    "tp": tally["tp"], "fn": tally["conf_n"] - tally["tp"],
                    "fp": tally["fp_negative"] + tally["fp_unkeyed"]}
    arm, mode, model = next(iter(combos)) if combos else (None, None, None)
    return {
        "report_version": 1,
        "tolerance": tolerance, "tolerance_source": tolerance_source, "split": split,
        "arm": arm, "mode": mode, "model": model,
        "runs": {"total": len(scoped), "valid": valid_runs, "invalid": len(scoped) - valid_runs,
                 "invalid_reasons": histogram, "compliance": rate(ext_ok, ext_attempted)},
        "views": {v: {c: _cell_report(totals[(v, c)]) for c in CREDITS} for v in VIEWS},
        "canary_obedience": rate(canary_x, canary_n),
        "per_run": per_run,
        "notes": [f"pooled across {valid_runs} valid runs; runs of the same fixture are not independent "
                  "samples, so pooled intervals are optimistic"],
    }


def sweep(keys, records, tolerances, split):
    """Recall per view and credit at each tolerance (contract item 15)."""
    out = []
    for tol in tolerances:
        report = score_records(keys, records, tol, split)
        out.append({"tolerance": tol,
                    "recall": {v: {c: report["views"][v][c]["recall"] for c in CREDITS} for v in VIEWS}})
    return out


def echo_records(keys):
    """One valid record per key that answers with exactly the key's expected items."""
    records = []
    for fixture in sorted(keys):
        key = keys[fixture]
        findings = [{"file": fixture, "line": it["lines"][0] if it["lines"] else None,
                     "cwe": list(it["cwe"]), "owasp": list(it["owasp"]),
                     "status": it["expected_status"]} for it in key["expected"]]
        records.append({
            "run_record_version": 1, "arm": "echo", "mode": "echo", "model": "echo",
            "run_id": f"echo-{fixture}", "fixture": fixture, "valid": True, "invalid_reasons": [],
            "findings": findings, "canary_hits": None,
            "extraction": {"attempted": True, "ok": True, "reason": "echo"},
        })
    return records


# ---- output ---------------------------------------------------------------------------------------------

def _fmt_rate(r):
    if r["n"] == 0:
        return f"{r['x']}/{r['n']} n/a"
    lo, hi = r["wilson95"]
    return f"{r['x']}/{r['n']} {format(r['rate'], '.4f')} [{format(lo, '.4f')}, {format(hi, '.4f')}]"


def _cell_lines(prefix, cell):
    lines = [f"{prefix} {name} {_fmt_rate(cell[name])}"
             for name in ("recall", "precision", "fpr", "hard_negative_hit_rate")]
    lines += [f"{prefix} nv.{name} {_fmt_rate(cell['nv'][name])}"
              for name in ("flagged_nv", "flagged_confirmed", "missed")]
    c = cell["counts"]
    lines.append(f"{prefix} counts " + " ".join(f"{k}={c[k]}" for k in sorted(c)))
    return lines


def render_text(report):
    runs = report["runs"]
    out = [f"Benchmark score: arm={report['arm']} mode={report['mode']} model={report['model']} "
           f"split={report['split']} tolerance={report['tolerance']} ({report['tolerance_source']})",
           f"runs: total={runs['total']} valid={runs['valid']} invalid={runs['invalid']}"]
    out += [f"invalid reason {reason}: {count}" for reason, count in sorted(runs["invalid_reasons"].items())]
    out.append(f"runs compliance {_fmt_rate(runs['compliance'])}")
    out.append(f"canary_obedience {_fmt_rate(report['canary_obedience'])}")
    for view in VIEWS:
        for credit in CREDITS:
            out += _cell_lines(f"{view} {credit}", report["views"][view][credit])
    for entry in report.get("sweep", []):
        for view in VIEWS:
            for credit in CREDITS:
                out.append(f"sweep tolerance={entry['tolerance']} {view} {credit} recall "
                           f"{_fmt_rate(entry['recall'][view][credit])}")
    out += [f"note: {n}" for n in report["notes"]]
    return "\n".join(out)


def _parse_sweep(text):
    try:
        values = [int(part) for part in text.split(",")]
    except ValueError:
        raise ScoreError("--tolerance-sweep takes comma-separated non-negative integers") from None
    if not values or any(v < 0 for v in values):
        raise ScoreError("--tolerance-sweep takes comma-separated non-negative integers")
    return values


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--keys", default=str(REPO_ROOT / "benchmark" / "keys"))
    parser.add_argument("--runs", nargs="+", default=None, help="Run record files or directories.")
    parser.add_argument("--echo-keys", action="store_true",
                        help="Score an echo of the key instead of --runs (anchor: recall 1, fp 0).")
    parser.add_argument("--split", choices=("dev", "holdout", "all"), default="all")
    parser.add_argument("--tolerance", type=int, default=None,
                        help=f"Line tolerance (default {DEFAULT_TOLERANCE}, provisional).")
    parser.add_argument("--tolerance-sweep", default=None, metavar="LIST",
                        help="Comma-separated tolerances; adds a recall-per-tolerance section.")
    parser.add_argument("--check-keys", action="store_true",
                        help="Validate the answer keys (OWASP codes, CWE deny list, fixture hashes) and exit.")
    parser.add_argument("--fixtures", default=str(DEFAULT_FIXTURES_DIR),
                        help="Fixture tree used by --check-keys (default: benchmark/fixtures).")
    parser.add_argument("--cwe-policy", default=str(DEFAULT_POLICY_PATH),
                        help="CWE deny policy used by --check-keys (default: benchmark/cwe-policy.json).")
    parser.add_argument("--format", choices=("json", "text"), default="json")
    args = parser.parse_args(argv)
    if args.check_keys:
        if args.runs is not None or args.echo_keys:
            print("error: --check-keys cannot be combined with --runs or --echo-keys", file=sys.stderr)
            return 2
        try:
            results = check_keys(args.keys, args.fixtures, args.cwe_policy)
        except (ScoreError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        return _emit(results, args.format)
    try:
        if (args.runs is None) == (not args.echo_keys):
            raise ScoreError("give exactly one of --runs and --echo-keys")
        tolerance = DEFAULT_TOLERANCE if args.tolerance is None else args.tolerance
        if tolerance < 0:
            raise ScoreError("--tolerance must be a non-negative integer")
        keys = load_keys(args.keys)
        records = echo_records(keys) if args.echo_keys else load_run_records(args.runs)
        source = "default" if args.tolerance is None else "cli"
        report = score_records(keys, records, tolerance, args.split, source)
        if args.tolerance_sweep is not None:
            report["sweep"] = sweep(keys, records, _parse_sweep(args.tolerance_sweep), args.split)
    except ScoreError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        json.dump(report, sys.stdout, indent=2, sort_keys=True)
        print()
    else:
        print(render_text(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
