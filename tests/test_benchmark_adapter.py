"""Tests for benchmark/quick_scan_adapter.py (BENCH-06) and the scanner-arm tracer.

The adapter runs the unmodified skill scanner as a subprocess and translates
its hits into run records that benchmark/score.py scores. Both scripts live in
benchmark/ (not a package), so they are loaded by file path. Fixtures and keys
are built in temporary directories; nothing here reads the repository corpus.

Run from the repo root:
    python3 -B -m unittest discover
"""

import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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
score = load_by_path("benchmark_score", SCORE_PATH)
quick_scan = load_by_path("quick_scan", SCANNER_PATH)
OWASP_URLS = REPO_ROOT / "skills" / "owasp-security-audit" / "references" / "owasp-urls.json"


def file_sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


SCANNER_SHA_AT_IMPORT = file_sha256(SCANNER_PATH)


def tearDownModule():
    # The adapter treats the scanner as a black box (D-13): nothing here may change it.
    assert file_sha256(SCANNER_PATH) == SCANNER_SHA_AT_IMPORT, "quick_scan.py changed during the tests"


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

    def test_every_scanner_standard_translates_to_an_owasp_urls_key(self):
        urls = {k for k in json.loads(OWASP_URLS.read_text(encoding="utf-8")) if not k.startswith("_")}
        for _, standard, _, _ in quick_scan.PATTERNS:
            with self.subTest(standard=standard):
                code = adapter.translate_standard(standard)
                self.assertIsNotNone(code)
                self.assertIn(code, urls)

    def test_unknown_standards_translate_to_none(self):
        for code in ("Top10:A99:2021", "Top10:A11", "K8s:K11", "MASVS-STORAGE", "LLM01:2024", "LLM11:2026", "", None):
            with self.subTest(code=code):
                self.assertIsNone(adapter.translate_standard(code))


class PatternTableTest(unittest.TestCase):
    def test_table_matches_quick_scan_patterns(self):
        self.assertEqual(set(adapter.PATTERN_TO_CWE), {p[0] for p in quick_scan.PATTERNS})
        self.assertEqual(len(adapter.PATTERN_TO_CWE), 30)
        for pattern, cwe in adapter.PATTERN_TO_CWE.items():
            with self.subTest(pattern=pattern):
                self.assertRegex(cwe, r"^CWE-[1-9][0-9]*$")


class PatternTableDenyListTest(unittest.TestCase):
    def test_no_adapter_cwe_is_in_the_cwe_policy_deny_list(self):
        policy = json.loads((REPO_ROOT / "benchmark" / "cwe-policy.json").read_text(encoding="utf-8"))
        deny = set(policy["deny"])
        denied = {p: c for p, c in adapter.PATTERN_TO_CWE.items() if int(c.split("-")[1]) in deny}
        self.assertEqual(denied, {})


def write_stub(directory, name, body):
    path = Path(directory) / name
    path.write_text(body, encoding="utf-8")
    return path


class ScanFixtureTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def fixture(self, name, text):
        path = self.tmp / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_two_scanner_hits_on_one_line_are_kept_and_scored_as_tp_plus_duplicate(self):
        path = self.fixture("cors.js", "const cors = require('cors');\n"
                                       'app.use(cors({ origin: "*", credentials: true }));\n')
        record = adapter.scan_fixture(path)
        self.assertEqual([(f["line"], f["cwe"], f["owasp"]) for f in record["findings"]],
                         [(2, ["CWE-942"], ["A02"])] * 2)
        key = {"key_version": 1, "fixture": "cors.js", "split": "dev", "fixture_sha256": "0" * 64,
               "role": "vulnerable", "twin_of": None, "negatives": [], "canaries": [],
               "expected": [{"id": "C-01", "kind": "present", "expected_status": "confirmed",
                             "lines": [2, 2], "cwe": ["CWE-942"], "owasp": ["A02"],
                             "scanner": ["express-cors-wildcard"], "note": "cors"}]}
        counts = score.score_records({"cors.js": key}, [record], 3, "all")[
            "views"]["confirmed_only"]["strict"]["counts"]
        self.assertEqual((counts["tp"], counts["duplicates"], counts["fp_unkeyed"]), (1, 1, 0))

    def test_a_fixture_with_no_hits_is_a_valid_record_with_empty_findings(self):
        record = adapter.scan_fixture(self.fixture("clean.py", "x = 1\n"))
        self.assertTrue(record["valid"])
        self.assertEqual(record["findings"], [])
        self.assertIsNone(score.validate_findings(record["findings"]))

    def test_record_carries_the_scanner_hash_and_the_contract_fields(self):
        record = adapter.scan_fixture(self.fixture("clean.py", "x = 1\n"))
        self.assertEqual(record["scanner_sha256"], SCANNER_SHA_AT_IMPORT)
        for field in score.RUN_RECORD_FIELDS:
            self.assertIn(field, record)
        self.assertEqual((record["arm"], record["mode"], record["model"]),
                         ("scanner", "scanner", "quick_scan"))

    def invalid_reason(self, stub_body, fixture_text="x = 1\n"):
        stub = write_stub(self.tmp, "stub.py", stub_body)
        record = adapter.scan_fixture(self.fixture("f.py", fixture_text), scanner=stub)
        self.assertFalse(record["valid"])
        self.assertIsNone(record["findings"])
        self.assertFalse(record["extraction"]["ok"])
        self.assertEqual(record["extraction"]["reason"], record["invalid_reasons"][0])
        return record["invalid_reasons"]

    def test_scanner_exit_code_makes_the_record_invalid(self):
        self.assertEqual(self.invalid_reason("import sys\nsys.exit(3)\n"), ["adapter:scanner-exit-3"])

    def test_non_json_stdout_makes_the_record_invalid(self):
        self.assertEqual(self.invalid_reason("print('not json')\n"), ["adapter:scanner-json"])
        self.assertEqual(self.invalid_reason("print('{\"findings\": 5}')\n"), ["adapter:scanner-json"])

    def hit_stub(self, pattern, standard):
        hit = {"file": "x", "line": 1, "standard": standard, "pattern": pattern, "excerpt": "", "note": ""}
        return f"import json\nprint(json.dumps({{'findings': [{hit!r}]}}))\n"

    def test_a_pattern_missing_from_the_table_makes_the_record_invalid(self):
        self.assertEqual(self.invalid_reason(self.hit_stub("brand-new", "Top10:A05")),
                         ["adapter:unknown-pattern:brand-new"])

    def test_a_standard_that_does_not_translate_makes_the_record_invalid(self):
        self.assertEqual(self.invalid_reason(self.hit_stub("sql-fstring", "Top10:A99")),
                         ["adapter:unknown-standard:Top10:A99"])

    def test_a_scanner_timeout_makes_the_record_invalid(self):
        stub = write_stub(self.tmp, "slow.py", "import time\ntime.sleep(10)\n")
        with mock.patch.object(adapter, "SCANNER_TIMEOUT_SECONDS", 1):
            record = adapter.scan_fixture(self.fixture("f.py", "x = 1\n"), scanner=stub)
        self.assertEqual(record["invalid_reasons"], ["adapter:timeout"])

    def test_scratch_directories_are_removed(self):
        before = set(Path(tempfile.gettempdir()).glob("bench-scan-*"))
        adapter.scan_fixture(self.fixture("clean.py", "x = 1\n"))
        self.assertEqual(set(Path(tempfile.gettempdir()).glob("bench-scan-*")), before)


class AdapterCliTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)
        self.root = self.tmp / "fixtures"
        self.out = self.tmp / "out"

    def put(self, split, name, text):
        path = self.root / split / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def records(self):
        return sorted((self.out / "scanner").glob("*.run-record.json"))

    def test_all_scans_every_file_in_dev_and_holdout_and_skips_dotfiles(self):
        self.put("dev", "a.py", SAMPLE_LINES[2] + "\n")
        self.put("holdout", "b.py", "x = 1\n")
        self.put("dev", ".hidden.py", "x = 1\n")
        proc = run_py(ADAPTER_PATH, "--all", "--fixtures-root", str(self.root), "--out", str(self.out))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual([p.name for p in self.records()],
                         ["a.py.run-record.json", "b.py.run-record.json"])
        for path in self.records():
            record = json.loads(path.read_text())
            self.assertIsNone(score.validate_findings(record["findings"]))

    def test_all_works_with_only_a_dev_directory(self):
        self.put("dev", "a.py", "x = 1\n")
        proc = run_py(ADAPTER_PATH, "--all", "--fixtures-root", str(self.root), "--out", str(self.out))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(len(self.records()), 1)

    def test_all_over_a_tree_with_no_files_is_a_usage_error(self):
        (self.root / "dev").mkdir(parents=True)
        proc = run_py(ADAPTER_PATH, "--all", "--fixtures-root", str(self.root), "--out", str(self.out))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("error:", proc.stderr)

    def test_usage_errors_exit_two(self):
        self.assertEqual(run_py(ADAPTER_PATH).returncode, 2)
        missing = run_py(ADAPTER_PATH, "--fixture", str(self.tmp / "nope.py"))
        self.assertEqual(missing.returncode, 2)
        self.assertIn("error:", missing.stderr)
        fixture = self.put("dev", "a.py", "x = 1\n")
        no_scanner = run_py(ADAPTER_PATH, "--fixture", str(fixture), "--scanner", str(self.tmp / "none.py"))
        self.assertEqual(no_scanner.returncode, 2)

    def test_two_fixtures_with_one_basename_are_refused_not_overwritten(self):
        self.put("dev", "a.py", "x = 1\n")
        self.put("holdout", "a.py", "y = 2\n")
        proc = run_py(ADAPTER_PATH, "--all", "--fixtures-root", str(self.root), "--out", str(self.out))
        self.assertEqual(proc.returncode, 2)

    def test_an_invalid_record_makes_the_cli_exit_one_but_still_writes_the_record(self):
        fixture = self.put("dev", "a.py", "x = 1\n")
        stub = write_stub(self.tmp, "stub.py", "import sys\nsys.exit(3)\n")
        proc = run_py(ADAPTER_PATH, "--fixture", str(fixture), "--out", str(self.out),
                      "--scanner", str(stub))
        self.assertEqual(proc.returncode, 1)
        record = json.loads(self.records()[0].read_text())
        self.assertEqual(record["invalid_reasons"], ["adapter:scanner-exit-3"])

    def test_without_out_the_cli_prints_a_json_list_of_records(self):
        fixture = self.put("dev", "a.py", "x = 1\n")
        proc = run_py(ADAPTER_PATH, "--fixture", str(fixture))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        records = json.loads(proc.stdout)
        self.assertEqual([r["fixture"] for r in records], ["a.py"])

    def test_records_are_written_atomically_leaving_no_temporary_files(self):
        fixture = self.put("dev", "a.py", "x = 1\n")
        run_py(ADAPTER_PATH, "--fixture", str(fixture), "--out", str(self.out))
        self.assertEqual([p.name for p in (self.out / "scanner").iterdir()], ["a.py.run-record.json"])

    def test_the_scanner_file_is_unchanged_after_running_the_adapter(self):
        fixture = self.put("dev", "a.py", SAMPLE_LINES[2] + "\n")
        run_py(ADAPTER_PATH, "--fixture", str(fixture), "--out", str(self.out))
        self.assertEqual(file_sha256(SCANNER_PATH), SCANNER_SHA_AT_IMPORT)


class ScanHitsTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def test_scan_hits_returns_sorted_line_and_pattern_pairs(self):
        path = self.tmp / "a.py"
        path.write_text("\n".join(SAMPLE_LINES) + "\nimport os\nos.system('ls')\n", encoding="utf-8")
        self.assertEqual(adapter.scan_hits(path), [(3, "sql-fstring"), (5, "os-system")])

    def test_scan_hits_of_a_clean_file_is_empty(self):
        path = self.tmp / "a.py"
        path.write_text("x = 1\n", encoding="utf-8")
        self.assertEqual(adapter.scan_hits(path), [])

    def test_scan_hits_raises_scanner_error_when_the_scanner_fails(self):
        path = self.tmp / "a.py"
        path.write_text("x = 1\n", encoding="utf-8")
        with self.assertRaises(adapter.ScannerError) as caught:
            adapter.scan_hits(path, scanner=self.tmp / "missing_scanner.py")
        self.assertIn("adapter:scanner-exit-", str(caught.exception))

    def test_scan_fixture_and_scan_hits_agree_on_the_hit_lines(self):
        path = self.tmp / "a.py"
        path.write_text("\n".join(SAMPLE_LINES) + "\n", encoding="utf-8")
        record_lines = sorted(f["line"] for f in adapter.scan_fixture(path)["findings"])
        self.assertEqual(record_lines, [line for line, _ in adapter.scan_hits(path)])


if __name__ == "__main__":
    unittest.main()
