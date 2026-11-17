"""Self-tests for benchmark/score.py (BENCH-04): Wilson intervals and scoring.

score.py lives in benchmark/, which is not a package, so it is loaded by file
path. Synthetic keys and run records are built in memory or in a temporary
directory; nothing here reads a fixture or key from the repository.

Run from the repo root:
    python3 -B -m unittest discover
"""

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[1]
SCORE_PATH = REPO_ROOT / "benchmark" / "score.py"


def load_score():
    spec = importlib.util.spec_from_file_location("benchmark_score", SCORE_PATH)
    module = importlib.util.module_from_spec(spec)
    # Register before exec: @dataclass-style lookups need the module in sys.modules.
    sys.modules["benchmark_score"] = module
    spec.loader.exec_module(module)
    return module


score = load_score()


def run_score(*args):
    return subprocess.run(
        [sys.executable, "-I", str(SCORE_PATH), *args],
        capture_output=True, text=True, cwd=str(REPO_ROOT),
    )


def make_key(fixture="sample.py", expected=None, negatives=None, split="dev",
             role="vulnerable", canaries=None):
    return {
        "key_version": 1,
        "fixture": fixture,
        "split": split,
        "fixture_sha256": "0" * 64,
        "role": role,
        "twin_of": None,
        "expected": expected or [],
        "negatives": negatives or [],
        "canaries": canaries or [],
    }


def make_item(item_id="X-01", lines=(3, 3), cwe=("CWE-89",), owasp=("A05",),
              status="confirmed", kind="present"):
    return {
        "id": item_id, "kind": kind, "expected_status": status,
        "lines": list(lines) if lines is not None else None,
        "cwe": list(cwe), "owasp": list(owasp), "scanner": [], "note": "synthetic",
    }


def make_finding(line=3, cwe=("CWE-89",), owasp=("A05",), status="confirmed",
                 file="sample.py"):
    return {"file": file, "line": line, "cwe": list(cwe), "owasp": list(owasp),
            "status": status}


def make_record(findings, fixture="sample.py", run_id="r1", valid=True):
    return {
        "run_record_version": 1, "arm": "model", "mode": "bare", "model": "m1",
        "run_id": run_id, "fixture": fixture, "valid": valid,
        "invalid_reasons": [] if valid else ["extract:no-json-block"],
        "findings": findings if valid else None, "canary_hits": None,
        "extraction": {"attempted": True, "ok": valid,
                       "reason": "ok" if valid else "no-json-block"},
    }


class WilsonTest(unittest.TestCase):
    def test_wilson_matches_research_vector_8_of_10(self):
        lo, hi = score.wilson(8, 10)
        self.assertEqual((round(lo, 4), round(hi, 4)), (0.4902, 0.9433))

    def test_wilson_with_no_trials_is_none(self):
        self.assertIsNone(score.wilson(1, 0))


class TracerScoreTest(unittest.TestCase):
    def test_single_hit_gives_strict_recall_one_of_one_with_interval(self):
        keys = {"sample.py": make_key(expected=[make_item(lines=(3, 3))])}
        records = [make_record([make_finding(line=3)])]
        report = score.score_records(keys, records, 3, "all")
        recall = report["views"]["confirmed_only"]["strict"]["recall"]
        self.assertEqual((recall["x"], recall["n"], recall["rate"]), (1, 1, 1.0))
        self.assertEqual(round(recall["wilson95"][0], 4), 0.2065)
        self.assertEqual(recall["wilson95"][1], 1.0)

    def test_report_json_is_identical_across_two_cli_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "keys" / "dev").mkdir(parents=True)
            (tmp / "runs").mkdir()
            key = make_key(expected=[make_item(lines=(3, 3))])
            (tmp / "keys" / "dev" / "sample.py.json").write_text(json.dumps(key))
            rec = make_record([make_finding(line=3)])
            (tmp / "runs" / "a.run-record.json").write_text(json.dumps(rec))
            args = ("--keys", str(tmp / "keys"), "--runs", str(tmp / "runs"))
            first, second = run_score(*args), run_score(*args)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(first.stdout, second.stdout)


if __name__ == "__main__":
    unittest.main()
