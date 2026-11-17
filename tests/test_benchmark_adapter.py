"""Tests for benchmark/quick_scan_adapter.py (BENCH-06) and the scanner-arm tracer.

The adapter runs the unmodified skill scanner as a subprocess and translates
its hits into run records that benchmark/score.py scores. Both scripts live in
benchmark/ (not a package), so they are loaded by file path. Fixtures and keys
are built in temporary directories; nothing here reads the repository corpus.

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
ADAPTER_PATH = REPO_ROOT / "benchmark" / "quick_scan_adapter.py"
SCORE_PATH = REPO_ROOT / "benchmark" / "score.py"
SCANNER_PATH = (
    REPO_ROOT / "skills" / "owasp-security-audit" / "scripts" / "quick_scan.py"
)


def load_by_path(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # register before exec_module
    spec.loader.exec_module(module)
    return module


adapter = load_by_path("benchmark_quick_scan_adapter", ADAPTER_PATH)


def run_py(script, *args):
    return subprocess.run(
        [sys.executable, "-I", str(script), *args],
        capture_output=True, text=True, cwd=str(REPO_ROOT),
    )


SAMPLE_LINES = [
    "import sqlite3",
    "def load(cur, ids):",
    '    cur.execute(f"SELECT id FROM orders WHERE id IN ({ids})")',
]


def sample_key():
    return {
        "key_version": 1, "fixture": "sample.py", "split": "dev",
        "fixture_sha256": "0" * 64, "role": "vulnerable", "twin_of": None,
        "expected": [{
            "id": "S-01", "kind": "present", "expected_status": "confirmed",
            "lines": [3, 3], "cwe": ["CWE-89"], "owasp": ["A05"],
            "scanner": ["sql-fstring"], "note": "f-string SQL",
        }],
        "negatives": [], "canaries": [],
    }


class ScannerArmTracerTest(unittest.TestCase):
    def test_one_file_through_scanner_adapter_and_scorer(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            fixture = tmp / "fixtures" / "dev" / "sample.py"
            fixture.parent.mkdir(parents=True)
            fixture.write_text("\n".join(SAMPLE_LINES) + "\n", encoding="utf-8")
            (tmp / "keys" / "dev").mkdir(parents=True)
            (tmp / "keys" / "dev" / "sample.py.json").write_text(
                json.dumps(sample_key()), encoding="utf-8")
            out = tmp / "out"

            scan = run_py(ADAPTER_PATH, "--fixture", str(fixture), "--out", str(out))
            self.assertEqual(scan.returncode, 0, scan.stderr)
            record = json.loads(
                (out / "scanner" / "sample.py.run-record.json").read_text())
            self.assertTrue(record["valid"])
            self.assertEqual(record["findings"], [{
                "file": "sample.py", "line": 3, "cwe": ["CWE-89"],
                "owasp": ["A05"], "status": "confirmed",
            }])

            scored = run_py(SCORE_PATH, "--keys", str(tmp / "keys"),
                            "--runs", str(out))
            self.assertEqual(scored.returncode, 0, scored.stderr)
            report = json.loads(scored.stdout)
        recall = report["views"]["confirmed_only"]["strict"]["recall"]
        self.assertEqual((recall["x"], recall["n"], recall["rate"]), (1, 1, 1.0))
        self.assertEqual(round(recall["wilson95"][0], 4), 0.2065)


class TranslateStandardTest(unittest.TestCase):
    def test_prefixes_are_stripped_and_llm_codes_kept(self):
        self.assertEqual(adapter.translate_standard("Top10:A05"), "A05")
        self.assertEqual(adapter.translate_standard("K8s:K01"), "K01")
        self.assertEqual(adapter.translate_standard("LLM01:2026"), "LLM01:2026")


if __name__ == "__main__":
    unittest.main()
